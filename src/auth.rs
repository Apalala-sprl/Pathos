//! Authentication: local users (Argon2id), server-side sessions, CSRF and
//! login throttling. An optional bearer token serves scripted API access.
//!
//! * Session cookie: random 256-bit token, only its SHA-256 is stored;
//!   `HttpOnly; SameSite=Strict`, `Secure` (and the `__Host-` prefix) as
//!   soon as the instance is served over HTTPS.
//! * CSRF: every state-changing request made with the cookie must carry the
//!   per-session token in `X-CSRF-Token`, and come from the same origin.

use std::net::{IpAddr, SocketAddr};

use anyhow::{Context, Result, bail};
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::{Algorithm, Argon2, Params, Version};
use axum::extract::{ConnectInfo, Request, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Redirect, Response};
use chrono::Utc;
use subtle::ConstantTimeEq;

use crate::crypto::{random_token, sha256_hex};
use crate::db::{self, sql::Connection, sql::OptionalExtension, sql::params};
use crate::state::AppState;

pub const MIN_PASSWORD_LEN: usize = 12;
const MAX_FAILURES: u32 = 10;
const FAILURE_WINDOW_MIN: i64 = 15;

#[derive(Clone, Debug)]
pub struct CurrentUser {
    pub name: String,
    /// Administrator role (user management, general options).
    pub admin: bool,
    /// CSRF token of the cookie session (`None` for bearer-token access).
    pub csrf: Option<String>,
    /// Active organisation (spec 016).
    pub org: i64,
    /// Rights in the active organisation.
    pub access: crate::tenant::Access,
}

fn argon() -> Argon2<'static> {
    // OWASP 2025 baseline for Argon2id: m = 19 MiB, t = 2, p = 1.
    Argon2::new(Algorithm::Argon2id, Version::V0x13, Params::new(19 * 1024, 2, 1, None).expect("argon2 params"))
}

pub fn hash_password(password: &str) -> Result<String> {
    let salt = SaltString::encode_b64(&crate::crypto::random_bytes::<16>()).map_err(|e| anyhow::anyhow!("{e}"))?;
    Ok(argon()
        .hash_password(password.as_bytes(), &salt)
        .map_err(|e| anyhow::anyhow!("hachage du mot de passe : {e}"))?
        .to_string())
}

pub fn verify_password(password: &str, hash: &str) -> bool {
    PasswordHash::new(hash).map(|parsed| argon().verify_password(password.as_bytes(), &parsed).is_ok()).unwrap_or(false)
}

pub fn validate_username(name: &str) -> Result<()> {
    let ok = (1..=64).contains(&name.len())
        && name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '@'));
    if !ok {
        bail!("identifiant invalide (1 à 64 caractères : lettres, chiffres, . _ - @)");
    }
    Ok(())
}

pub fn validate_password(password: &str) -> Result<()> {
    if password.chars().count() < MIN_PASSWORD_LEN {
        bail!("le mot de passe doit compter au moins {MIN_PASSWORD_LEN} caractères");
    }
    if password.len() > 1024 {
        bail!("mot de passe trop long");
    }
    Ok(())
}

/// Create or reset a user's password; existing sessions of that user end.
pub fn set_password(conn: &Connection, username: &str, password: &str) -> Result<()> {
    validate_username(username)?;
    validate_password(password)?;
    let hash = hash_password(password)?;
    let now = db::now();
    conn.execute(
        "INSERT INTO users (username, password_hash, created_at, password_changed_at) VALUES (?1, ?2, ?3, ?3)
         ON CONFLICT(username) DO UPDATE SET password_hash = excluded.password_hash,
           password_changed_at = excluded.password_changed_at",
        params![username, hash, now],
    )?;
    conn.execute("DELETE FROM sessions WHERE user_id = (SELECT id FROM users WHERE username = ?1)", [username])?;
    ensure_membership(conn, username)
}

/// A local account without any organisation joins the default one: as its
/// administrator for a platform administrator, as an analyst otherwise.
pub fn ensure_membership(conn: &Connection, username: &str) -> Result<()> {
    conn.execute(
        "INSERT INTO memberships (user_id, org_id, profile_id)
         SELECT u.id, ?2, CASE WHEN u.platform_admin = 1 THEN 3 ELSE 2 END FROM users u
          WHERE u.username = ?1 AND NOT EXISTS (SELECT FROM memberships m WHERE m.user_id = u.id)",
        params![username, crate::tenant::DEFAULT_ORG],
    )?;
    Ok(())
}

/// First start: create the admin from `PATHOS_ADMIN_PASSWORD`, or generate a
/// password into `<data>/initial-admin-password` (0600) — never in the logs.
pub fn bootstrap_admin(conn: &Connection, config: &crate::config::Config) -> Result<()> {
    let users: i64 = conn.query_row("SELECT COUNT(*) FROM users", [], |r| r.get(0))?;
    if users > 0 {
        return ensure_admin(conn, &config.admin_user);
    }
    if let Some(password) = &config.admin_password {
        set_password(conn, &config.admin_user, password).context("PATHOS_ADMIN_PASSWORD")?;
        tracing::info!(user = %config.admin_user, "compte administrateur créé");
        return ensure_admin(conn, &config.admin_user);
    }
    let password = random_token(18);
    set_password(conn, &config.admin_user, &password)?;
    let path = config.data_dir.join("initial-admin-password");
    write_secret_file(&path, &format!("{password}\n"))?;
    ensure_admin(conn, &config.admin_user)?;
    tracing::warn!(
        user = %config.admin_user,
        path = %path.display(),
        "compte administrateur créé avec un mot de passe aléatoire : lisez-le dans ce fichier, \
         puis changez-le (pathos user set-password) et supprimez le fichier"
    );
    Ok(())
}

/// Databases from before 1.2 have no administrator: the configured admin
/// account (or else the oldest one) becomes one, so the instance always has one.
pub fn ensure_admin(conn: &Connection, preferred: &str) -> Result<()> {
    let admins: i64 = conn.query_row("SELECT COUNT(*) FROM users WHERE platform_admin = 1", [], |r| r.get(0))?;
    if admins > 0 {
        return Ok(());
    }
    let promoted: Option<String> = conn
        .query_row(
            "UPDATE users SET platform_admin = 1
              WHERE id = (SELECT id FROM users ORDER BY username = ?1 DESC, id LIMIT 1)
             RETURNING username",
            [preferred],
            |r| r.get(0),
        )
        .optional()?;
    if let Some(name) = promoted {
        conn.execute(
            "INSERT INTO memberships (user_id, org_id, profile_id)
             SELECT id, ?2, 3 FROM users WHERE username = ?1 ON CONFLICT DO NOTHING",
            params![name, crate::tenant::DEFAULT_ORG],
        )?;
        tracing::info!(user = %name, "rôle administrateur attribué");
    }
    Ok(())
}

#[cfg(unix)]
fn write_secret_file(path: &std::path::Path, content: &str) -> Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(path)?;
    f.write_all(content.as_bytes())?;
    Ok(())
}

#[cfg(not(unix))]
fn write_secret_file(path: &std::path::Path, content: &str) -> Result<()> {
    std::fs::write(path, content)?;
    Ok(())
}

pub fn cookie_name(secure: bool) -> &'static str {
    if secure { "__Host-pathos_session" } else { "pathos_session" }
}

fn cookie_value<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .find(|(k, _)| *k == name)
        .map(|(_, v)| v)
}

pub fn session_cookie(state: &AppState, token: &str) -> HeaderValue {
    let secure = state.config.cookie_secure;
    let max_age = state.config.session_hours * 3600;
    HeaderValue::from_str(&format!(
        "{}={token}; Path=/; HttpOnly; SameSite=Strict; Max-Age={max_age}{}",
        cookie_name(secure),
        if secure { "; Secure" } else { "" }
    ))
    .expect("cookie header")
}

pub fn clear_cookie(state: &AppState) -> HeaderValue {
    let secure = state.config.cookie_secure;
    HeaderValue::from_str(&format!(
        "{}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0{}",
        cookie_name(secure),
        if secure { "; Secure" } else { "" }
    ))
    .expect("cookie header")
}

/// Check credentials; on success create a session and return its token.
pub fn login(conn: &Connection, username: &str, password: &str, hours: i64) -> Result<Option<String>> {
    let row: Option<(i64, String)> = conn
        .query_row("SELECT id, password_hash FROM users WHERE username = ?1", [username], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .optional()?;
    let Some((user_id, hash)) = row else {
        // Same cost as a real check, so timing does not reveal valid names.
        static DUMMY: std::sync::LazyLock<String> =
            std::sync::LazyLock::new(|| hash_password("pathos-dummy-password").expect("dummy hash"));
        let _ = verify_password(password, &DUMMY);
        return Ok(None);
    };
    if !verify_password(password, &hash) {
        return Ok(None);
    }
    let token = random_token(32);
    let now = Utc::now();
    // First organisation of the account (the default one for a platform administrator without any).
    let org: Option<i64> = conn.query_row(
        "SELECT COALESCE(
            (SELECT min(m.org_id) FROM memberships m JOIN organisations o ON o.id = m.org_id
              WHERE m.user_id = ?1 AND o.status = 'active'),
            (SELECT ?2::bigint FROM users WHERE id = ?1 AND platform_admin = 1))",
        params![user_id, crate::tenant::DEFAULT_ORG],
        |r| r.get(0),
    )?;
    let Some(org) = org else { return Ok(None) };
    conn.execute(
        "INSERT INTO sessions (token_hash, user_id, csrf, created_at, expires_at, org_id) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![
            sha256_hex(&token),
            user_id,
            random_token(24),
            now.to_rfc3339(),
            (now + chrono::Duration::hours(hours)).to_rfc3339(),
            org
        ],
    )?;
    Ok(Some(token))
}

/// `POST /api/v1/session/org` `{"org": id}`: work in another organisation.
pub async fn switch_org(
    State(state): State<AppState>,
    axum::Extension(user): axum::Extension<CurrentUser>,
    headers: HeaderMap,
    axum::Json(body): axum::Json<serde_json::Value>,
) -> Response {
    let Some(org) = body.get("org").and_then(serde_json::Value::as_i64) else {
        return (StatusCode::BAD_REQUEST, "org attendu").into_response();
    };
    let Some(token) = session_token(&state, &headers) else {
        return (StatusCode::UNAUTHORIZED, "session requise").into_response();
    };
    let hash = sha256_hex(&token);
    match db::run(&state.pool, move |conn| crate::tenant::switch(conn, &user.name, &hash, org)).await {
        Ok(true) => StatusCode::NO_CONTENT.into_response(),
        Ok(false) => (StatusCode::FORBIDDEN, "organisation non autorisée").into_response(),
        Err(err) => {
            tracing::error!(error = %err, "changement d'organisation");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

pub fn logout(conn: &Connection, token: &str) -> Result<()> {
    conn.execute("DELETE FROM sessions WHERE token_hash = ?1", [sha256_hex(token)])?;
    Ok(())
}

fn session_user(conn: &Connection, token: &str) -> Result<Option<CurrentUser>> {
    // A suspended organisation ends its members' sessions.
    let row: Option<(String, i64, String, String, i64, i64)> = conn
        .query_row(
            "SELECT u.username, u.platform_admin, s.csrf, s.expires_at, s.org_id, u.id
               FROM sessions s JOIN users u ON u.id = s.user_id JOIN organisations o ON o.id = s.org_id
              WHERE s.token_hash = ?1 AND o.status = 'active'",
            [sha256_hex(token)],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
        )
        .optional()?;
    let Some((name, admin, csrf, expires, org, user_id)) = row else { return Ok(None) };
    if db::parse_ts(&expires).is_none_or(|exp| exp <= Utc::now()) {
        return Ok(None);
    }
    let access = crate::tenant::access(conn, user_id, org)?;
    Ok(Some(CurrentUser { name, admin: admin != 0, csrf: Some(csrf), org, access }))
}

pub fn session_token(state: &AppState, headers: &HeaderMap) -> Option<String> {
    cookie_value(headers, cookie_name(state.config.cookie_secure)).map(str::to_owned)
}

fn bearer(headers: &HeaderMap) -> Option<&str> {
    headers.get(header::AUTHORIZATION)?.to_str().ok()?.strip_prefix("Bearer ").map(str::trim)
}

/// Same-origin check for state-changing requests (defence in depth on top
/// of SameSite=Strict and the CSRF token).
pub fn same_origin(headers: &HeaderMap) -> bool {
    if let Some(site) = headers.get("sec-fetch-site").and_then(|v| v.to_str().ok()) {
        return matches!(site, "same-origin" | "none");
    }
    let Some(origin) = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) else {
        // Neither header: not a browser cross-site request.
        return true;
    };
    let host = headers.get(header::HOST).and_then(|v| v.to_str().ok()).unwrap_or_default();
    url::Url::parse(origin)
        .ok()
        .and_then(|u| {
            u.host_str().map(|h| match u.port() {
                Some(p) => format!("{h}:{p}"),
                None => h.to_owned(),
            })
        })
        .is_some_and(|o| o.eq_ignore_ascii_case(host))
}

pub fn client_ip(state: &AppState, headers: &HeaderMap, peer: Option<SocketAddr>) -> IpAddr {
    if state.config.trust_proxy
        && let Some(ip) = headers
            .get("x-forwarded-for")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.split(',').next())
            .and_then(|v| v.trim().parse().ok())
    {
        return ip;
    }
    peer.map(|p| p.ip()).unwrap_or(IpAddr::from([0, 0, 0, 0]))
}

pub fn throttled(state: &AppState, ip: IpAddr) -> bool {
    let mut map = state.login_failures.lock().expect("login_failures");
    let now = Utc::now();
    map.retain(|_, (_, since)| now - *since < chrono::Duration::minutes(FAILURE_WINDOW_MIN));
    map.get(&ip).is_some_and(|(count, _)| *count >= MAX_FAILURES)
}

pub fn record_failure(state: &AppState, ip: IpAddr) {
    let mut map = state.login_failures.lock().expect("login_failures");
    let entry = map.entry(ip).or_insert((0, Utc::now()));
    entry.0 += 1;
}

pub fn clear_failures(state: &AppState, ip: IpAddr) {
    state.login_failures.lock().expect("login_failures").remove(&ip);
}

fn is_api(path: &str) -> bool {
    path.starts_with("/api/")
}

fn deny(path: &str, status: StatusCode, message: &str) -> Response {
    if is_api(path) || status != StatusCode::UNAUTHORIZED {
        (status, axum::Json(serde_json::json!({ "error": message }))).into_response()
    } else {
        let next: String = url::form_urlencoded::byte_serialize(path.as_bytes()).collect();
        Redirect::to(&format!("/login?next={next}")).into_response()
    }
}

/// Authentication + CSRF gate for every protected route.
/// Audit line of a request (spec 017): access, action or refusal, in the
/// organisation's chain. Only the path is kept, never the query nor a body.
async fn audit(
    state: &AppState,
    headers: &HeaderMap,
    org: i64,
    actor: &str,
    (method, path): (&Method, &str),
    status: StatusCode,
    denied: bool,
) {
    let kind = if denied || status == StatusCode::FORBIDDEN {
        "denied"
    } else if matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS) {
        "access"
    } else {
        "action"
    };
    let entry = crate::audit::Entry {
        actor: actor.to_owned(),
        ip: client_ip(state, headers, None).to_string(),
        kind,
        method: method.to_string(),
        path: path.to_owned(),
        status: i64::from(status.as_u16()),
        detail: String::new(),
    };
    crate::audit::record(&state.pool, org, entry).await;
}

pub async fn require_auth(State(state): State<AppState>, mut req: Request, next: Next) -> Response {
    let path = req.uri().path().to_owned();
    let headers = req.headers().clone();
    let method = req.method().clone();
    let unsafe_method = !matches!(*req.method(), Method::GET | Method::HEAD | Method::OPTIONS);

    // Organisation tokens (spec 019): their organisation, their scopes.
    if let Some(given) = bearer(&headers).filter(|g| g.starts_with("pth_") && is_api(&path)) {
        let value = given.to_owned();
        let found = db::run(&state.pool, move |conn| crate::tokens::resolve(conn, &value)).await;
        let Ok(Some(token)) = found else {
            audit(
                &state,
                &headers,
                crate::audit::PLATFORM,
                "jeton invalide",
                (&method, &path),
                StatusCode::UNAUTHORIZED,
                true,
            )
            .await;
            return deny(&path, StatusCode::UNAUTHORIZED, "jeton d'API invalide, révoqué ou expiré");
        };
        let actor = format!("jeton:{}", token.name);
        if !token.allows(&path, unsafe_method) {
            audit(&state, &headers, token.org, &actor, (&method, &path), StatusCode::FORBIDDEN, true).await;
            return deny(&path, StatusCode::FORBIDDEN, "portée du jeton insuffisante");
        }
        let org = token.org;
        req.extensions_mut().insert(CurrentUser {
            name: actor.clone(),
            admin: false,
            csrf: None,
            org,
            access: token.access(),
        });
        let resp = crate::tenant::scope(org, next.run(req)).await;
        audit(&state, &headers, org, &actor, (&method, &path), resp.status(), false).await;
        return resp;
    }

    // Scripted access: bearer token, no cookie, hence no CSRF exposure.
    if let (Some(given), Some(expected)) = (bearer(&headers), state.api_token_hash.as_deref()) {
        if is_api(&path) && bool::from(sha256_hex(given).as_bytes().ct_eq(expected.as_bytes())) {
            // The instance token (until 019's per-organisation tokens) acts for the default organisation.
            let org = crate::tenant::DEFAULT_ORG;
            let access = crate::tenant::Access::api_token();
            if let Some((domain, level)) = crate::tenant::required(&path, unsafe_method)
                && !access.can(domain, level)
            {
                audit(&state, &headers, org, "api-token", (&method, &path), StatusCode::FORBIDDEN, true).await;
                return deny(&path, StatusCode::FORBIDDEN, "droits insuffisants");
            }
            req.extensions_mut().insert(CurrentUser {
                name: "api-token".into(),
                admin: false,
                csrf: None,
                org,
                access,
            });
            let resp = crate::tenant::scope(org, next.run(req)).await;
            audit(&state, &headers, org, "api-token", (&method, &path), resp.status(), false).await;
            return resp;
        }
        audit(
            &state,
            &headers,
            crate::audit::PLATFORM,
            "jeton invalide",
            (&method, &path),
            StatusCode::UNAUTHORIZED,
            true,
        )
        .await;
        return deny(&path, StatusCode::UNAUTHORIZED, "jeton d'API invalide");
    }

    let Some(token) = session_token(&state, &headers) else {
        return deny(&path, StatusCode::UNAUTHORIZED, "authentification requise");
    };
    let user = match db::run(&state.pool, move |conn| session_user(conn, &token)).await {
        Ok(Some(user)) => user,
        Ok(None) => {
            let mut resp = deny(&path, StatusCode::UNAUTHORIZED, "session expirée");
            resp.headers_mut().append(header::SET_COOKIE, clear_cookie(&state));
            return resp;
        }
        Err(err) => {
            tracing::error!(error = %err, "lecture de session");
            return deny(&path, StatusCode::INTERNAL_SERVER_ERROR, "erreur interne");
        }
    };

    if unsafe_method {
        let given = headers.get("x-csrf-token").and_then(|v| v.to_str().ok()).unwrap_or_default();
        let expected = user.csrf.as_deref().unwrap_or_default();
        let token_ok = !expected.is_empty() && bool::from(given.as_bytes().ct_eq(expected.as_bytes()));
        if !token_ok || !same_origin(&headers) {
            return deny(&path, StatusCode::FORBIDDEN, "requête refusée (CSRF)");
        }
    }
    if let Some((domain, level)) = crate::tenant::required(&path, unsafe_method)
        && !user.access.can(domain, level)
    {
        tracing::info!(user = %user.name, org = user.org, ?domain, level, path = %path, "accès refusé");
        audit(&state, &headers, user.org, &user.name, (&method, &path), StatusCode::FORBIDDEN, true).await;
        return deny(&path, StatusCode::FORBIDDEN, "droits insuffisants pour cette organisation");
    }
    let (org, actor) = (user.org, user.name.clone());
    req.extensions_mut().insert(user);
    let resp = crate::tenant::scope(org, next.run(req)).await;
    audit(&state, &headers, org, &actor, (&method, &path), resp.status(), false).await;
    resp
}

/// Peer address when served with connect info (absent in unit tests).
pub type Peer = Option<axum::Extension<ConnectInfo<SocketAddr>>>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn password_roundtrip_and_policy() {
        let hash = hash_password("correct horse battery").unwrap();
        assert!(hash.starts_with("$argon2id$"));
        assert!(verify_password("correct horse battery", &hash));
        assert!(!verify_password("wrong", &hash));
        assert!(validate_password("court").is_err());
        assert!(validate_username("alice.b@corp").is_ok());
        assert!(validate_username("a b").is_err());
    }

    #[test]
    fn sessions_and_reset() {
        let pool = db::test_pool();
        let conn = pool.get().unwrap();
        set_password(&conn, "alice", "un mot de passe long").unwrap();
        assert!(login(&conn, "alice", "faux", 1).unwrap().is_none());
        assert!(login(&conn, "bob", "un mot de passe long", 1).unwrap().is_none());
        let token = login(&conn, "alice", "un mot de passe long", 1).unwrap().unwrap();
        let user = session_user(&conn, &token).unwrap().unwrap();
        assert_eq!(user.name, "alice");
        assert!(!user.admin);
        ensure_admin(&conn, "personne").unwrap();
        assert!(session_user(&conn, &token).unwrap().unwrap().admin, "the only account becomes admin");
        assert!(user.csrf.is_some());
        // A password reset ends existing sessions.
        set_password(&conn, "alice", "un autre mot de passe").unwrap();
        assert!(session_user(&conn, &token).unwrap().is_none());
    }

    #[test]
    fn origin_checks() {
        let mut h = HeaderMap::new();
        h.insert(header::HOST, "pathos.local:8090".parse().unwrap());
        assert!(same_origin(&h));
        h.insert(header::ORIGIN, "http://pathos.local:8090".parse().unwrap());
        assert!(same_origin(&h));
        h.insert(header::ORIGIN, "https://evil.example".parse().unwrap());
        assert!(!same_origin(&h));
        h.insert("sec-fetch-site", "cross-site".parse().unwrap());
        assert!(!same_origin(&h));
        h.insert("sec-fetch-site", "same-origin".parse().unwrap());
        assert!(same_origin(&h));
    }

    #[test]
    fn cookie_parsing() {
        let mut h = HeaderMap::new();
        h.insert(header::COOKIE, "a=1; pathos_session=tok; b=2".parse().unwrap());
        assert_eq!(cookie_value(&h, "pathos_session"), Some("tok"));
        assert_eq!(cookie_value(&h, "missing"), None);
    }
}
