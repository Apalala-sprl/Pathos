//! Directory sign-in for an organisation (spec 016, US4): LDAP / Active
//! Directory (search bind, user bind, groups) and OIDC (authorisation code
//! with PKCE, ID token checked against the issuer's keys). The account is
//! created at the first sign-in and its profiles are recomputed from the
//! group mappings at every sign-in; without a mapped group, no access.
//! Directory passwords are never stored nor logged.

use std::collections::HashMap;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};
use serde::{Deserialize, Serialize};

use crate::crypto::{SecretBox, random_token, sha256_hex};
use crate::db::{sql::Connection, sql::OptionalExtension, sql::params};

const LDAP_SECRET: &str = "directory-ldap";
const OIDC_SECRET: &str = "directory-oidc";
/// An OIDC sign-in must come back within this delay.
const PENDING_TTL: Duration = Duration::from_secs(600);
/// Signing keys of an issuer are fetched again after this delay.
const JWKS_TTL: Duration = Duration::from_secs(3600);

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct LdapConfig {
    /// `ldaps://host:636` or `ldap://host:389` (StartTLS then required).
    pub url: String,
    pub bind_dn: String,
    pub base_dn: String,
    /// `{user}` is replaced by the escaped login.
    #[serde(default = "default_filter")]
    pub user_filter: String,
    /// Active Directory: nested groups through the in-chain rule.
    #[serde(default)]
    pub nested_groups: bool,
}

fn default_filter() -> String {
    "(&(objectClass=person)(|(uid={user})(sAMAccountName={user})(mail={user})))".into()
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct OidcConfig {
    pub issuer: String,
    pub client_id: String,
    /// Claim holding the groups or roles; dotted path for nested claims
    /// (`realm_access.roles` for Keycloak realm roles).
    #[serde(default = "default_groups_claim")]
    pub groups_claim: String,
}

fn default_groups_claim() -> String {
    "groups".into()
}

/// Who the directory says signed in.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Identity {
    /// Stable identifier: the user's DN (LDAP) or `sub` (OIDC).
    pub subject: String,
    pub login: String,
    pub display_name: Option<String>,
    pub email: Option<String>,
    pub groups: Vec<String>,
}

// ── Stored configuration ─────────────────────────────────────────────────

pub struct Stored<T> {
    pub config: T,
    pub has_secret: bool,
    pub enabled: bool,
}

pub fn load<T: for<'de> Deserialize<'de>>(conn: &Connection, org: i64, kind: &str) -> Result<Option<Stored<T>>> {
    let row: Option<(String, Option<String>, i64)> = conn
        .query_row(
            "SELECT config, secret, enabled FROM directories WHERE org_id = ?1 AND kind = ?2",
            params![org, kind],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;
    row.map(|(config, secret, enabled)| {
        Ok(Stored { config: serde_json::from_str(&config)?, has_secret: secret.is_some(), enabled: enabled != 0 })
    })
    .transpose()
}

fn secret(conn: &Connection, secrets: &SecretBox, org: i64, kind: &str) -> Result<Option<String>> {
    let sealed: Option<Option<String>> = conn
        .query_row("SELECT secret FROM directories WHERE org_id = ?1 AND kind = ?2", params![org, kind], |r| r.get(0))
        .optional()?;
    let context = if kind == "ldap" { LDAP_SECRET } else { OIDC_SECRET };
    sealed
        .flatten()
        .map(|s| {
            crate::tenant::blocking(Some(org), || secrets.open(context, &s))
                .map(|b| String::from_utf8_lossy(&b).into_owned())
        })
        .transpose()
}

/// Save a configuration; `secret` `None` keeps the stored one.
pub fn save<T: Serialize>(
    conn: &Connection,
    secrets: &SecretBox,
    org: i64,
    kind: &str,
    config: &T,
    secret: Option<&str>,
    enabled: bool,
) -> Result<()> {
    let context = if kind == "ldap" { LDAP_SECRET } else { OIDC_SECRET };
    let sealed = secret.map(|s| crate::tenant::blocking(Some(org), || secrets.seal(context, s.as_bytes())));
    conn.execute(
        "INSERT INTO directories (org_id, kind, config, secret, enabled) VALUES (?1, ?2, ?3, ?4, ?5)
         ON CONFLICT (org_id, kind) DO UPDATE SET config = excluded.config,
           secret = COALESCE(excluded.secret, directories.secret), enabled = excluded.enabled",
        params![org, kind, serde_json::to_string(config)?, sealed, enabled as i64],
    )?;
    Ok(())
}

pub fn remove(conn: &Connection, org: i64, kind: &str) -> Result<()> {
    conn.execute("DELETE FROM directories WHERE org_id = ?1 AND kind = ?2", params![org, kind])?;
    Ok(())
}

// ── Group mappings and accounts ──────────────────────────────────────────

pub struct Mapping {
    pub id: i64,
    pub kind: String,
    pub group: String,
    pub profile: String,
    pub entity: Option<String>,
}

pub fn mappings(conn: &Connection, org: i64) -> Result<Vec<Mapping>> {
    let mut stmt = conn.prepare(
        "SELECT g.id, g.kind, g.group_name, p.name, e.name
           FROM group_mappings g JOIN profiles p ON p.id = g.profile_id LEFT JOIN entities e ON e.id = g.entity_id
          WHERE g.org_id = ?1 ORDER BY g.kind, g.group_name",
    )?;
    let rows = stmt.query_map([org], |r| {
        Ok(Mapping { id: r.get(0)?, kind: r.get(1)?, group: r.get(2)?, profile: r.get(3)?, entity: r.get(4)? })
    })?;
    Ok(rows.collect::<Result<_, _>>()?)
}

pub fn add_mapping(
    conn: &Connection,
    org: i64,
    kind: &str,
    group: &str,
    profile: i64,
    entity: Option<i64>,
) -> Result<()> {
    let group = group.trim();
    if !matches!(kind, "ldap" | "oidc") || group.is_empty() || group.len() > 256 {
        bail!("groupe invalide");
    }
    let known: Option<i64> = conn
        .query_row("SELECT id FROM profiles WHERE id = ?1 AND (org_id IS NULL OR org_id = ?2)", [profile, org], |r| {
            r.get(0)
        })
        .optional()?;
    if known.is_none() {
        bail!("profil inconnu");
    }
    // Foreign keys ignore row-level security: check the entity is the organisation's.
    if let Some(e) = entity
        && crate::entities::depth(conn, org, e)?.is_none()
    {
        bail!("entité inconnue");
    }
    conn.execute(
        "INSERT INTO group_mappings (org_id, kind, group_name, profile_id, entity_id) VALUES (?1, ?2, ?3, ?4, ?5)
         ON CONFLICT DO NOTHING",
        params![org, kind, group, profile, entity],
    )?;
    Ok(())
}

pub fn delete_mapping(conn: &Connection, org: i64, id: i64) -> Result<()> {
    conn.execute("DELETE FROM group_mappings WHERE id = ?1 AND org_id = ?2", [id, org])?;
    Ok(())
}

/// Profiles (and entity) the groups give, case-insensitively; a group is
/// matched by its full name or, for an LDAP DN, its first `CN`.
pub fn mapped(conn: &Connection, org: i64, kind: &str, groups: &[String]) -> Result<Vec<(i64, Option<i64>)>> {
    let mut names: Vec<String> = Vec::new();
    for g in groups {
        names.push(g.to_lowercase());
        if let Some(cn) =
            g.split(',').next().and_then(|first| first.trim().strip_prefix("CN=").or(first.trim().strip_prefix("cn=")))
        {
            names.push(cn.to_lowercase());
        }
    }
    let mut stmt =
        conn.prepare("SELECT group_name, profile_id, entity_id FROM group_mappings WHERE org_id = ?1 AND kind = ?2")?;
    let rows: Vec<(String, i64, Option<i64>)> =
        stmt.query_map(params![org, kind], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?.collect::<Result<_, _>>()?;
    Ok(rows.into_iter().filter(|(g, _, _)| names.contains(&g.to_lowercase())).map(|(_, p, e)| (p, e)).collect())
}

fn username_for(conn: &Connection, login: &str, org: i64) -> Result<String> {
    let clean: String = login
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '@') { c } else { '_' })
        .take(48)
        .collect();
    let base = if clean.is_empty() { "utilisateur".to_owned() } else { clean };
    let slug: String = conn.query_row("SELECT slug FROM organisations WHERE id = ?1", [org], |r| r.get(0))?;
    for n in 0..100 {
        let candidate = match n {
            0 => base.clone(),
            1 => format!("{base}@{slug}"),
            _ => format!("{base}@{slug}-{n}"),
        };
        let taken: bool =
            conn.query_row("SELECT EXISTS (SELECT FROM users WHERE username = ?1)", [&candidate], |r| r.get(0))?;
        if !taken {
            return Ok(candidate);
        }
    }
    bail!("aucun identifiant libre pour « {login} »")
}

/// Find or create the account of `who`, recompute its directory memberships
/// in `org`; `None` when its groups give no access.
pub fn provision(conn: &Connection, org: i64, kind: &str, who: &Identity) -> Result<Option<i64>> {
    let tx = conn.transaction()?;
    let existing: Option<i64> = tx
        .query_row(
            "SELECT id FROM users WHERE source = ?1 AND source_org = ?2 AND subject = ?3",
            params![kind, org, who.subject],
            |r| r.get(0),
        )
        .optional()?;
    let user = match existing {
        Some(id) => id,
        None => {
            let username = username_for(&tx, &who.login, org)?;
            let now = crate::db::now();
            // No local password: the hash below never verifies.
            tx.query_row(
                "INSERT INTO users (username, password_hash, created_at, password_changed_at, source, source_org, subject)
                 VALUES (?1, '!annuaire', ?2, ?2, ?3, ?4, ?5) RETURNING id",
                params![username, now, kind, org, who.subject],
                |r| r.get(0),
            )?
        }
    };
    tx.execute(
        "UPDATE users SET display_name = ?2, email = ?3 WHERE id = ?1",
        params![user, who.display_name, who.email],
    )?;
    tx.execute("DELETE FROM memberships WHERE user_id = ?1 AND org_id = ?2 AND origin = 'directory'", [user, org])?;
    for (profile, entity) in mapped(&tx, org, kind, &who.groups)? {
        tx.execute(
            "INSERT INTO memberships (user_id, org_id, profile_id, entity_id, origin) VALUES (?1, ?2, ?3, ?4, 'directory')
             ON CONFLICT DO NOTHING",
            params![user, org, profile, entity],
        )?;
    }
    let member: bool =
        tx.query_row("SELECT EXISTS (SELECT FROM memberships WHERE user_id = ?1 AND org_id = ?2)", [user, org], |r| {
            r.get(0)
        })?;
    tx.commit()?;
    Ok(member.then_some(user))
}

/// Organisations offering a directory sign-in: (id, name, kind).
pub fn sign_in_choices(conn: &Connection) -> Result<Vec<(i64, String, String)>> {
    let mut stmt = conn.prepare(
        "SELECT o.id, o.name, d.kind FROM directories d JOIN organisations o ON o.id = d.org_id
          WHERE d.enabled = 1 AND o.status = 'active' ORDER BY o.name, d.kind",
    )?;
    Ok(stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?.collect::<Result<_, _>>()?)
}

// ── LDAP ─────────────────────────────────────────────────────────────────

fn ldap_settings(url: &str, extra_ca: Option<&std::path::Path>) -> Result<ldap3::LdapConnSettings> {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let mut roots = rustls::RootCertStore::empty();
    for cert in rustls_native_certs::load_native_certs().certs {
        let _ = roots.add(cert);
    }
    if let Some(path) = extra_ca {
        let pem = std::fs::read(path).with_context(|| format!("lecture de la CA {}", path.display()))?;
        for cert in rustls_pemfile_certs(&pem)? {
            roots.add(cert).context("CA supplémentaire invalide")?;
        }
    }
    let config = rustls::ClientConfig::builder().with_root_certificates(roots).with_no_client_auth();
    let starttls = if url.starts_with("ldaps://") {
        false
    } else if url.starts_with("ldap://") {
        true
    } else {
        bail!("URL d'annuaire : ldaps://… ou ldap://… (StartTLS)");
    };
    Ok(ldap3::LdapConnSettings::new()
        .set_config(Arc::new(config))
        .set_starttls(starttls)
        .set_conn_timeout(Duration::from_secs(10)))
}

fn rustls_pemfile_certs(pem: &[u8]) -> Result<Vec<rustls::pki_types::CertificateDer<'static>>> {
    use rustls::pki_types::pem::PemObject;
    rustls::pki_types::CertificateDer::pem_slice_iter(pem)
        .collect::<Result<_, _>>()
        .map_err(|e| anyhow!("CA PEM : {e:?}"))
}

/// Look `login` up with the search account; with `password`, also check it
/// by binding as the user. Groups: `memberOf`, plus AD nested groups.
pub async fn ldap_identity(
    cfg: &LdapConfig,
    bind_password: &str,
    login: &str,
    password: Option<&str>,
    extra_ca: Option<&std::path::Path>,
) -> Result<Identity> {
    if password.is_some_and(str::is_empty) {
        // An empty password is an anonymous bind for many servers: never a sign-in.
        bail!("mot de passe vide");
    }
    let settings = ldap_settings(&cfg.url, extra_ca)?;
    let (conn, mut ldap) =
        ldap3::LdapConnAsync::with_settings(settings, &cfg.url).await.context("connexion à l'annuaire")?;
    ldap3::drive!(conn);
    ldap.with_timeout(Duration::from_secs(10))
        .simple_bind(&cfg.bind_dn, bind_password)
        .await?
        .success()
        .context("compte de recherche refusé")?;
    let filter = cfg.user_filter.replace("{user}", &ldap3::ldap_escape(login));
    let (entries, _) = ldap
        .with_timeout(Duration::from_secs(10))
        .search(&cfg.base_dn, ldap3::Scope::Subtree, &filter, vec!["cn", "displayName", "mail", "memberOf"])
        .await?
        .success()
        .context("recherche de l'utilisateur")?;
    let mut found: Vec<ldap3::SearchEntry> = entries.into_iter().map(ldap3::SearchEntry::construct).collect();
    if found.len() != 1 {
        bail!("utilisateur introuvable ou ambigu ({} résultat(s))", found.len());
    }
    let entry = found.remove(0);
    let first = |attr: &str| entry.attrs.get(attr).and_then(|v| v.first()).cloned();
    let mut groups: Vec<String> = entry.attrs.get("memberOf").cloned().unwrap_or_default();
    if cfg.nested_groups {
        let nested = format!("(member:1.2.840.113556.1.4.1941:={})", ldap3::ldap_escape(&entry.dn));
        let (rows, _) = ldap
            .with_timeout(Duration::from_secs(10))
            .search(&cfg.base_dn, ldap3::Scope::Subtree, &nested, vec!["dn"])
            .await?
            .success()
            .context("groupes imbriqués")?;
        for row in rows {
            let dn = ldap3::SearchEntry::construct(row).dn;
            if !groups.contains(&dn) {
                groups.push(dn);
            }
        }
    }
    if let Some(password) = password {
        ldap.with_timeout(Duration::from_secs(10))
            .simple_bind(&entry.dn, password)
            .await?
            .success()
            .map_err(|_| anyhow!("mot de passe refusé par l'annuaire"))?;
    }
    let _ = ldap.unbind().await;
    Ok(Identity {
        subject: entry.dn.to_lowercase(),
        login: login.to_owned(),
        display_name: first("displayName").or_else(|| first("cn")),
        email: first("mail"),
        groups,
    })
}

/// LDAP sign-in for `org`: identity checked, account provisioned.
pub async fn ldap_login(state: &crate::state::AppState, org: i64, login: &str, password: &str) -> Result<Option<i64>> {
    let secrets = state.secrets.clone();
    let (stored, bind) = crate::db::run(&state.pool, move |conn| {
        Ok((load::<LdapConfig>(conn, org, "ldap")?, secret(conn, &secrets, org, "ldap")?))
    })
    .await?;
    let Some(stored) = stored.filter(|s| s.enabled) else { bail!("annuaire LDAP non configuré") };
    let who = ldap_identity(
        &stored.config,
        &bind.unwrap_or_default(),
        login,
        Some(password),
        state.config.extra_ca_file.as_deref(),
    )
    .await?;
    crate::db::run(&state.pool, move |conn| provision(conn, org, "ldap", &who)).await
}

/// Configuration test: the search account, then the user without password.
pub async fn ldap_test(
    state: &crate::state::AppState,
    org: i64,
    login: &str,
) -> Result<(Identity, Vec<(i64, Option<i64>)>)> {
    let secrets = state.secrets.clone();
    let (stored, bind) = crate::db::run(&state.pool, move |conn| {
        Ok((load::<LdapConfig>(conn, org, "ldap")?, secret(conn, &secrets, org, "ldap")?))
    })
    .await?;
    let Some(stored) = stored else { bail!("annuaire LDAP non configuré") };
    let who =
        ldap_identity(&stored.config, &bind.unwrap_or_default(), login, None, state.config.extra_ca_file.as_deref())
            .await?;
    let groups = who.groups.clone();
    let profiles = crate::db::run(&state.pool, move |conn| mapped(conn, org, "ldap", &groups)).await?;
    Ok((who, profiles))
}

// ── OIDC ─────────────────────────────────────────────────────────────────

#[derive(Clone, Debug, Deserialize)]
pub struct Discovery {
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub jwks_uri: String,
}

struct Pending {
    org: i64,
    nonce: String,
    verifier: String,
    redirect_uri: String,
    next: String,
    at: Instant,
}

static PENDING: LazyLock<Mutex<HashMap<String, Pending>>> = LazyLock::new(|| Mutex::new(HashMap::new()));
static JWKS: LazyLock<Mutex<HashMap<String, (Instant, jsonwebtoken::jwk::JwkSet)>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

fn https_only(url: &str) -> Result<()> {
    if !url.starts_with("https://") {
        bail!("l'émetteur OIDC doit être en https : {url}");
    }
    Ok(())
}

pub async fn discover(http: &reqwest::Client, issuer: &str) -> Result<Discovery> {
    https_only(issuer)?;
    let url = format!("{}/.well-known/openid-configuration", issuer.trim_end_matches('/'));
    let found: Discovery = http.get(&url).send().await?.error_for_status()?.json().await.context("découverte OIDC")?;
    if found.issuer.trim_end_matches('/') != issuer.trim_end_matches('/') {
        bail!("émetteur annoncé « {} » différent de « {issuer} »", found.issuer);
    }
    https_only(&found.token_endpoint)?;
    https_only(&found.jwks_uri)?;
    Ok(found)
}

fn pkce_challenge(verifier: &str) -> String {
    use base64::Engine;
    use sha2::Digest;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(sha2::Sha256::digest(verifier.as_bytes()))
}

/// Start an OIDC sign-in: the URL to send the browser to.
pub async fn oidc_start(
    state: &crate::state::AppState,
    org: i64,
    redirect_uri: String,
    next: String,
) -> Result<String> {
    let stored = crate::db::run(&state.pool, move |conn| load::<OidcConfig>(conn, org, "oidc")).await?;
    let Some(stored) = stored.filter(|s| s.enabled) else { bail!("fournisseur OIDC non configuré") };
    let found = discover(&state.http, &stored.config.issuer).await?;
    let (state_token, nonce, verifier) = (random_token(24), random_token(24), random_token(48));
    let mut url = url::Url::parse(&found.authorization_endpoint).context("adresse d'autorisation")?;
    url.query_pairs_mut()
        .append_pair("response_type", "code")
        .append_pair("client_id", &stored.config.client_id)
        .append_pair("redirect_uri", &redirect_uri)
        .append_pair("scope", "openid profile email")
        .append_pair("state", &state_token)
        .append_pair("nonce", &nonce)
        .append_pair("code_challenge", &pkce_challenge(&verifier))
        .append_pair("code_challenge_method", "S256");
    let mut pending = PENDING.lock().expect("pending");
    pending.retain(|_, p| p.at.elapsed() < PENDING_TTL);
    pending.insert(state_token, Pending { org, nonce, verifier, redirect_uri, next, at: Instant::now() });
    Ok(url.into())
}

async fn jwks(http: &reqwest::Client, uri: &str, refresh: bool) -> Result<jsonwebtoken::jwk::JwkSet> {
    if !refresh
        && let Some((at, set)) = JWKS.lock().expect("jwks").get(uri)
        && at.elapsed() < JWKS_TTL
    {
        return Ok(set.clone());
    }
    let set: jsonwebtoken::jwk::JwkSet =
        http.get(uri).send().await?.error_for_status()?.json().await.context("clés OIDC")?;
    JWKS.lock().expect("jwks").insert(uri.to_owned(), (Instant::now(), set.clone()));
    Ok(set)
}

/// Value at a dotted path of the claims, as a list of strings.
fn claim_list(claims: &serde_json::Value, path: &str) -> Vec<String> {
    let mut v = claims;
    for part in path.split('.') {
        match v.get(part) {
            Some(next) => v = next,
            None => return Vec::new(),
        }
    }
    match v {
        serde_json::Value::Array(items) => items.iter().filter_map(|i| i.as_str().map(str::to_owned)).collect(),
        serde_json::Value::String(s) => vec![s.clone()],
        _ => Vec::new(),
    }
}

/// Check an ID token: signature with `key`, issuer, audience, expiry, nonce.
pub fn verify_id_token(
    token: &str,
    key: &jsonwebtoken::DecodingKey,
    alg: jsonwebtoken::Algorithm,
    issuer: &str,
    client_id: &str,
    nonce: &str,
    groups_claim: &str,
) -> Result<Identity> {
    let mut validation = jsonwebtoken::Validation::new(alg);
    validation.set_issuer(&[issuer, issuer.trim_end_matches('/')]);
    validation.set_audience(&[client_id]);
    validation.set_required_spec_claims(&["exp", "iss", "aud", "sub"]);
    let claims =
        jsonwebtoken::decode::<serde_json::Value>(token, key, &validation).context("jeton d'identité refusé")?.claims;
    if claims.get("nonce").and_then(|n| n.as_str()) != Some(nonce) {
        bail!("jeton d'identité : nonce inattendu");
    }
    let text = |name: &str| claims.get(name).and_then(|v| v.as_str()).map(str::to_owned);
    let subject = text("sub").ok_or_else(|| anyhow!("jeton d'identité sans sub"))?;
    let groups = claim_list(&claims, groups_claim);
    if groups.is_empty() && claims.get("_claim_names").is_some() {
        bail!("trop de groupes : le fournisseur les renvoie à part (réduisez les groupes émis dans le jeton)");
    }
    Ok(Identity {
        login: text("preferred_username").or_else(|| text("email")).unwrap_or_else(|| subject.clone()),
        display_name: text("name"),
        email: text("email"),
        subject,
        groups,
    })
}

/// End of an OIDC sign-in: the organisation, the account (`None`: no
/// mapped group) and where to go next.
pub async fn oidc_finish(
    state: &crate::state::AppState,
    state_token: &str,
    code: &str,
) -> Result<(i64, Option<i64>, String)> {
    let pending = PENDING.lock().expect("pending").remove(state_token).filter(|p| p.at.elapsed() < PENDING_TTL);
    let Some(pending) = pending else { bail!("connexion expirée ou inconnue : recommencez") };
    let org = pending.org;
    let secrets = state.secrets.clone();
    let (stored, client_secret) = crate::db::run(&state.pool, move |conn| {
        Ok((load::<OidcConfig>(conn, org, "oidc")?, secret(conn, &secrets, org, "oidc")?))
    })
    .await?;
    let Some(stored) = stored.filter(|s| s.enabled) else { bail!("fournisseur OIDC non configuré") };
    let cfg = stored.config;
    let found = discover(&state.http, &cfg.issuer).await?;
    let mut form = vec![
        ("grant_type", "authorization_code".to_owned()),
        ("code", code.to_owned()),
        ("redirect_uri", pending.redirect_uri.clone()),
        ("client_id", cfg.client_id.clone()),
        ("code_verifier", pending.verifier.clone()),
    ];
    if let Some(s) = client_secret {
        form.push(("client_secret", s));
    }
    let response: serde_json::Value = state
        .http
        .post(&found.token_endpoint)
        .form(&form)
        .send()
        .await?
        .error_for_status()
        .context("échange du code")?
        .json()
        .await?;
    let id_token =
        response.get("id_token").and_then(|t| t.as_str()).ok_or_else(|| anyhow!("pas de jeton d'identité"))?;
    let header = jsonwebtoken::decode_header(id_token)?;
    if !matches!(
        header.alg,
        jsonwebtoken::Algorithm::RS256
            | jsonwebtoken::Algorithm::RS384
            | jsonwebtoken::Algorithm::RS512
            | jsonwebtoken::Algorithm::PS256
            | jsonwebtoken::Algorithm::ES256
            | jsonwebtoken::Algorithm::ES384
            | jsonwebtoken::Algorithm::EdDSA
    ) {
        bail!("algorithme de signature refusé : {:?}", header.alg);
    }
    let kid = header.kid.clone();
    let pick = |set: &jsonwebtoken::jwk::JwkSet| -> Option<jsonwebtoken::jwk::Jwk> {
        match &kid {
            Some(k) => set.find(k).cloned(),
            None => set.keys.first().cloned(),
        }
    };
    let mut jwk = pick(&jwks(&state.http, &found.jwks_uri, false).await?);
    if jwk.is_none() {
        // Key rotation: fetch again once.
        jwk = pick(&jwks(&state.http, &found.jwks_uri, true).await?);
    }
    let jwk = jwk.ok_or_else(|| anyhow!("clé de signature inconnue"))?;
    let key = jsonwebtoken::DecodingKey::from_jwk(&jwk)?;
    let who =
        verify_id_token(id_token, &key, header.alg, &found.issuer, &cfg.client_id, &pending.nonce, &cfg.groups_claim)?;
    let user = crate::db::run(&state.pool, move |conn| provision(conn, org, "oidc", &who)).await?;
    Ok((org, user, pending.next))
}

/// Create a session in `org` for a directory account.
pub fn session(conn: &Connection, user: i64, org: i64, hours: i64) -> Result<String> {
    let token = random_token(32);
    let now = chrono::Utc::now();
    conn.execute(
        "INSERT INTO sessions (token_hash, user_id, csrf, created_at, expires_at, org_id) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![
            sha256_hex(&token),
            user,
            random_token(24),
            now.to_rfc3339(),
            (now + chrono::Duration::hours(hours)).to_rfc3339(),
            org
        ],
    )?;
    Ok(token)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db;

    #[test]
    fn id_token_checks() {
        let key = b"secret-de-test-assez-long-pour-hs256";
        let now = chrono::Utc::now().timestamp();
        let claims = serde_json::json!({
            "iss": "https://sso.example/realms/acme", "aud": "pathos", "sub": "u-1", "exp": now + 300,
            "nonce": "n1", "preferred_username": "alice", "realm_access": { "roles": ["pathos-analystes"] }
        });
        let token = jsonwebtoken::encode(
            &jsonwebtoken::Header::new(jsonwebtoken::Algorithm::HS256),
            &claims,
            &jsonwebtoken::EncodingKey::from_secret(key),
        )
        .unwrap();
        let dk = jsonwebtoken::DecodingKey::from_secret(key);
        let hs = jsonwebtoken::Algorithm::HS256;
        let iss = "https://sso.example/realms/acme";
        let who = verify_id_token(&token, &dk, hs, iss, "pathos", "n1", "realm_access.roles").unwrap();
        assert_eq!((who.login.as_str(), who.groups.as_slice()), ("alice", &["pathos-analystes".to_owned()][..]));
        assert!(verify_id_token(&token, &dk, hs, iss, "pathos", "autre", "groups").is_err(), "nonce");
        assert!(verify_id_token(&token, &dk, hs, iss, "autre-client", "n1", "groups").is_err(), "audience");
        assert!(verify_id_token(&token, &dk, hs, "https://ailleurs", "pathos", "n1", "groups").is_err(), "émetteur");
        let other = jsonwebtoken::DecodingKey::from_secret(b"une-autre-cle-de-test-tout-aussi-longue");
        assert!(verify_id_token(&token, &other, hs, iss, "pathos", "n1", "groups").is_err(), "signature");
    }

    /// Run by `.gitea/scripts/test-ldap.sh` (OpenLDAP in TLS); skipped otherwise.
    #[tokio::test]
    async fn ldap_against_a_real_directory() {
        let (Ok(url), Ok(ca)) = (std::env::var("PATHOS_TEST_LDAP_URL"), std::env::var("PATHOS_TEST_LDAP_CA")) else {
            return;
        };
        let cfg = LdapConfig {
            url,
            bind_dn: "cn=admin,dc=test,dc=local".into(),
            base_dn: "dc=test,dc=local".into(),
            user_filter: default_filter(),
            nested_groups: false,
        };
        let ca = std::path::PathBuf::from(ca);
        let who = ldap_identity(&cfg, "admin-de-test", "alice", Some("mot-de-passe-alice"), Some(&ca)).await.unwrap();
        assert_eq!(who.subject, "uid=alice,ou=people,dc=test,dc=local");
        assert_eq!(who.email.as_deref(), Some("alice@test.local"));
        assert!(who.groups.iter().any(|g| g.starts_with("cn=pathos-analystes")), "{:?}", who.groups);
        assert!(ldap_identity(&cfg, "admin-de-test", "alice", Some("mauvais"), Some(&ca)).await.is_err());
        assert!(ldap_identity(&cfg, "admin-de-test", "alice", Some(""), Some(&ca)).await.is_err(), "mot de passe vide");
        assert!(ldap_identity(&cfg, "admin-de-test", "*", None, Some(&ca)).await.is_err(), "joker échappé");
        assert!(ldap_identity(&cfg, "admin-de-test", "alice", None, None).await.is_err(), "autorité inconnue");
    }

    #[test]
    fn provisioning_follows_groups() {
        let pool = db::test_pool();
        let conn = pool.get().unwrap();
        add_mapping(&conn, 1, "oidc", "pathos-analystes", 2, None).unwrap();
        add_mapping(&conn, 1, "ldap", "Lecteurs", 1, None).unwrap();
        // An entity of another organisation is refused.
        conn.execute("INSERT INTO organisations (id, slug, name, created_at) VALUES (2, 'autre', 'Autre', 'x')", [])
            .unwrap();
        crate::db::set_org(&conn, Some(2)).unwrap();
        conn.execute("INSERT INTO entities (kind, name) VALUES ('équipe', 'Achats')", []).unwrap();
        let achats: i64 = conn.query_row("SELECT id FROM entities WHERE name = 'Achats'", [], |r| r.get(0)).unwrap();
        crate::db::set_org(&conn, Some(1)).unwrap();
        assert!(add_mapping(&conn, 1, "oidc", "intrus", 2, Some(achats)).is_err(), "entité d'une autre organisation");
        crate::entities::add(&conn, 1, None, "département", "Finance").unwrap();
        let finance: i64 = conn.query_row("SELECT id FROM entities WHERE name = 'Finance'", [], |r| r.get(0)).unwrap();
        add_mapping(&conn, 1, "oidc", "finance", 2, Some(finance)).unwrap();
        let mut alice = Identity {
            subject: "u-1".into(),
            login: "alice".into(),
            display_name: Some("Alice".into()),
            email: None,
            groups: vec!["pathos-analystes".into()],
        };
        let id = provision(&conn, 1, "oidc", &alice).unwrap().expect("accès");
        assert!(crate::tenant::access(&conn, id, 1).unwrap().can(crate::tenant::Domain::Vulns, crate::tenant::WRITE));
        // Same subject again: same account.
        assert_eq!(provision(&conn, 1, "oidc", &alice).unwrap(), Some(id));
        // Out of the group: no access any more.
        alice.groups.clear();
        assert_eq!(provision(&conn, 1, "oidc", &alice).unwrap(), None);
        // LDAP groups match by DN or by CN, whatever the case.
        let bob = Identity {
            subject: "cn=bob,ou=people,dc=acme".into(),
            login: "bob".into(),
            display_name: None,
            email: None,
            groups: vec!["CN=lecteurs,OU=Groups,DC=acme".into()],
        };
        let bob = provision(&conn, 1, "ldap", &bob).unwrap().expect("accès");
        assert!(!crate::tenant::access(&conn, bob, 1).unwrap().can(crate::tenant::Domain::Vulns, crate::tenant::WRITE));
        // A directory account has no local password.
        assert!(crate::auth::login(&conn, "bob", "!annuaire", 1).unwrap().is_none());
    }
}
