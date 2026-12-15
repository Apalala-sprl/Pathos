//! Organisation administration (spec 016): members and their profiles,
//! custom profiles. Memberships and profiles are global tables (no
//! row-level security): every query names the active organisation.

use anyhow::{Result, bail};
use askama::Template;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};
use serde::Deserialize;
use serde_json::json;

use crate::auth::CurrentUser;
use crate::db::{self, sql::Connection, sql::OptionalExtension, sql::params};
use crate::state::AppState;
use crate::tenant::Domain;
use crate::views::{AppError, Layout, PageResult, layout, render};

pub struct MemberRow {
    pub id: i64,
    pub username: String,
    pub source: String,
    pub profile_id: i64,
    pub profile: String,
    pub origin: String,
    pub is_self: bool,
}

pub struct ProfileRow {
    pub id: i64,
    pub name: String,
    pub provided: bool,
    /// Levels per domain, in `DOMAINS` order.
    pub levels: Vec<&'static str>,
}

/// Domains in display order, with their column.
pub const DOMAINS: &[(&str, &str)] = &[
    ("vulns", "Vulnérabilités et triage"),
    ("code", "Code"),
    ("scans", "Scans"),
    ("connectors", "Connecteurs"),
    ("machines", "Machines"),
    ("applications", "Applications"),
    ("org_admin", "Administration de l'organisation"),
];

fn level_label(level: i64) -> &'static str {
    match level {
        2 => "écriture",
        1 => "lecture",
        _ => "—",
    }
}

pub fn members(conn: &Connection, org: i64, me: &str) -> Result<Vec<MemberRow>> {
    let mut stmt = conn.prepare(
        "SELECT m.id, u.username, u.source, p.id, p.name, m.origin
           FROM memberships m JOIN users u ON u.id = m.user_id JOIN profiles p ON p.id = m.profile_id
          WHERE m.org_id = ?1 ORDER BY u.username, p.name",
    )?;
    let rows = stmt.query_map([org], |r| {
        Ok(MemberRow {
            id: r.get(0)?,
            username: r.get(1)?,
            source: r.get(2)?,
            profile_id: r.get(3)?,
            profile: r.get(4)?,
            origin: r.get(5)?,
            is_self: false,
        })
    })?;
    let mut out = Vec::new();
    for row in rows {
        let mut row = row?;
        row.is_self = row.username == me;
        out.push(row);
    }
    Ok(out)
}

pub fn profiles(conn: &Connection, org: i64) -> Result<Vec<ProfileRow>> {
    let mut stmt = conn.prepare(
        "SELECT id, name, org_id IS NULL, vulns::bigint, code::bigint, scans::bigint, connectors::bigint,
                machines::bigint, applications::bigint, org_admin::bigint
           FROM profiles WHERE org_id IS NULL OR org_id = ?1 ORDER BY org_id NULLS FIRST, id",
    )?;
    let rows = stmt.query_map([org], |r| {
        let levels: Vec<&'static str> =
            (3..10).map(|i| r.get::<_, i64>(i).map(level_label)).collect::<Result<_, _>>()?;
        Ok(ProfileRow { id: r.get(0)?, name: r.get(1)?, provided: r.get(2)?, levels })
    })?;
    Ok(rows.collect::<Result<_, _>>()?)
}

/// An organisation keeps at least one member able to administer it.
fn check_admins(conn: &Connection, org: i64) -> Result<()> {
    let admins: i64 = conn.query_row(
        "SELECT COUNT(*) FROM memberships m JOIN profiles p ON p.id = m.profile_id
          WHERE m.org_id = ?1 AND p.org_admin = 2",
        [org],
        |r| r.get(0),
    )?;
    if admins == 0 {
        bail!("l'organisation doit garder au moins un administrateur");
    }
    Ok(())
}

fn profile_in(conn: &Connection, org: i64, id: i64) -> Result<()> {
    let ok: Option<i64> = conn
        .query_row("SELECT id FROM profiles WHERE id = ?1 AND (org_id IS NULL OR org_id = ?2)", [id, org], |r| r.get(0))
        .optional()?;
    if ok.is_none() {
        bail!("profil inconnu");
    }
    Ok(())
}

pub fn add_member(conn: &Connection, org: i64, username: &str, profile: i64) -> Result<()> {
    profile_in(conn, org, profile)?;
    let user: Option<i64> =
        conn.query_row("SELECT id FROM users WHERE username = ?1", [username], |r| r.get(0)).optional()?;
    let Some(user) = user else { bail!("aucun compte « {username} »") };
    let n = conn.execute(
        "INSERT INTO memberships (user_id, org_id, profile_id) VALUES (?1, ?2, ?3) ON CONFLICT DO NOTHING",
        params![user, org, profile],
    )?;
    if n == 0 {
        bail!("« {username} » a déjà ce profil");
    }
    Ok(())
}

pub fn set_member_profile(conn: &Connection, org: i64, id: i64, profile: i64) -> Result<()> {
    profile_in(conn, org, profile)?;
    let tx = conn.transaction()?;
    if tx.execute("UPDATE memberships SET profile_id = ?3 WHERE id = ?1 AND org_id = ?2", params![id, org, profile])?
        == 0
    {
        bail!("appartenance inconnue");
    }
    check_admins(&tx, org)?;
    tx.commit()?;
    Ok(())
}

pub fn remove_member(conn: &Connection, org: i64, id: i64) -> Result<()> {
    let tx = conn.transaction()?;
    if tx.execute("DELETE FROM memberships WHERE id = ?1 AND org_id = ?2", [id, org])? == 0 {
        bail!("appartenance inconnue");
    }
    check_admins(&tx, org)?;
    tx.commit()?;
    Ok(())
}

#[derive(Deserialize)]
pub struct NewProfile {
    pub name: String,
    pub vulns: u8,
    pub code: u8,
    pub scans: u8,
    pub connectors: u8,
    pub machines: u8,
    pub applications: u8,
    pub org_admin: u8,
}

pub fn add_profile(conn: &Connection, org: i64, p: &NewProfile) -> Result<()> {
    let name = p.name.trim();
    if name.is_empty() || name.chars().count() > 60 {
        bail!("nom de profil : 1 à 60 caractères");
    }
    let levels = [p.vulns, p.code, p.scans, p.connectors, p.machines, p.applications, p.org_admin];
    if levels.iter().any(|l| *l > 2) {
        bail!("niveau invalide (0, 1 ou 2)");
    }
    let n = conn.execute(
        "INSERT INTO profiles (org_id, name, vulns, code, scans, connectors, machines, applications, org_admin)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9) ON CONFLICT DO NOTHING",
        params![
            org,
            name,
            levels[0] as i64,
            levels[1] as i64,
            levels[2] as i64,
            levels[3] as i64,
            levels[4] as i64,
            levels[5] as i64,
            levels[6] as i64
        ],
    )?;
    if n == 0 {
        bail!("un profil « {name} » existe déjà");
    }
    Ok(())
}

pub fn delete_profile(conn: &Connection, org: i64, id: i64) -> Result<()> {
    let used: i64 = conn.query_row("SELECT COUNT(*) FROM memberships WHERE profile_id = ?1", [id], |r| r.get(0))?;
    if used > 0 {
        bail!("profil attribué à {used} membre(s) : changez-les d'abord");
    }
    if conn.execute("DELETE FROM profiles WHERE id = ?1 AND org_id = ?2", [id, org])? == 0 {
        bail!("seuls les profils créés par l'organisation se suppriment");
    }
    Ok(())
}

// ── Page and API ─────────────────────────────────────────────────────────

#[derive(Template)]
#[template(path = "org.html")]
pub struct OrgPage {
    pub layout: Layout,
    pub org_name: String,
    pub members: Vec<MemberRow>,
    pub profiles: Vec<ProfileRow>,
    pub domains: &'static [(&'static str, &'static str)],
    pub can_write: bool,
    pub entities: Vec<crate::entities::EntityRow>,
    pub lc: crate::directory::LdapConfig,
    pub ldap_set: bool,
    pub ldap_secret: bool,
    pub oc: crate::directory::OidcConfig,
    pub oidc_set: bool,
    pub oidc_secret: bool,
    pub mappings: Vec<crate::directory::Mapping>,
    pub callback_hint: String,
    /// « Classification par défaut » (027 FR-029).
    pub importances: Vec<crate::applications_pages::Choice>,
    pub exposures: Vec<crate::applications_pages::Choice>,
    /// « Facteur de risque » (023 FR-019).
    pub risk: crate::risk::RiskSettings,
    /// (field, label, coefficient) of each exposure.
    pub risk_coefficients: Vec<(&'static str, &'static str, f64)>,
}

pub async fn org_page(State(state): State<AppState>, Extension(user): Extension<CurrentUser>) -> PageResult {
    let (org, me) = (user.org, user.name.clone());
    let (members, profiles, org_name, entities, ldap, oidc, mappings, defaults, risk) =
        db::run(&state.pool, move |conn| {
            let name: String = conn.query_row("SELECT name FROM organisations WHERE id = ?1", [org], |r| r.get(0))?;
            Ok((
                members(conn, org, &me)?,
                profiles(conn, org)?,
                name,
                crate::entities::list(conn, org)?,
                crate::directory::load(conn, org, "ldap")?,
                crate::directory::load(conn, org, "oidc")?,
                crate::directory::mappings(conn, org)?,
                crate::context::defaults(conn)?,
                crate::risk::load(conn)?,
            ))
        })
        .await?;
    render(&OrgPage {
        layout: layout(&state, &user, "Organisation", "admin").await?,
        org_name,
        members,
        profiles,
        domains: DOMAINS,
        can_write: user.access.can(Domain::OrgAdmin, crate::tenant::WRITE),
        entities,
        ldap_set: ldap.is_some(),
        ldap_secret: ldap.as_ref().is_some_and(|s| s.has_secret),
        lc: ldap.map(|s| s.config).unwrap_or_default(),
        oidc_set: oidc.is_some(),
        oidc_secret: oidc.as_ref().is_some_and(|s| s.has_secret),
        oc: oidc.map(|s| s.config).unwrap_or_default(),
        mappings,
        importances: crate::applications_pages::importance_choices(Some(defaults.importance)),
        exposures: crate::applications_pages::exposure_choices(Some(defaults.exposure)),
        risk_coefficients: crate::context::Exposure::ALL
            .iter()
            .map(|e| (e.as_str(), e.label(), risk.coefficients.of(*e)))
            .collect(),
        risk,
        callback_hint: std::env::var("PATHOS_PUBLIC_URL")
            .map(|u| format!("{}/auth/oidc/callback", u.trim_end_matches('/')))
            .unwrap_or_else(|_| "https://<adresse de Pathos>/auth/oidc/callback".into()),
    })
}

fn outcome(result: Result<()>, user: &CurrentUser, what: &str) -> Response {
    match result {
        Ok(()) => {
            tracing::info!(user = %user.name, org = user.org, "{what}");
            StatusCode::NO_CONTENT.into_response()
        }
        Err(err) => (StatusCode::UNPROCESSABLE_ENTITY, Json(json!({ "error": err.to_string() }))).into_response(),
    }
}

#[derive(Deserialize)]
pub struct MemberBody {
    #[serde(default)]
    username: String,
    profile: i64,
}

pub async fn api_add_member(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<MemberBody>,
) -> Result<Response, AppError> {
    let org = user.org;
    let result =
        db::run(&state.pool, move |conn| Ok(add_member(conn, org, body.username.trim(), body.profile))).await?;
    Ok(outcome(result, &user, "membre ajouté"))
}

pub async fn api_update_member(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(id): Path<i64>,
    Json(body): Json<MemberBody>,
) -> Result<Response, AppError> {
    let org = user.org;
    let result = db::run(&state.pool, move |conn| Ok(set_member_profile(conn, org, id, body.profile))).await?;
    Ok(outcome(result, &user, "profil de membre changé"))
}

pub async fn api_remove_member(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(id): Path<i64>,
) -> Result<Response, AppError> {
    let org = user.org;
    let result = db::run(&state.pool, move |conn| Ok(remove_member(conn, org, id))).await?;
    Ok(outcome(result, &user, "membre retiré"))
}

pub async fn api_add_profile(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<NewProfile>,
) -> Result<Response, AppError> {
    let org = user.org;
    let result = db::run(&state.pool, move |conn| Ok(add_profile(conn, org, &body))).await?;
    Ok(outcome(result, &user, "profil créé"))
}

pub async fn api_delete_profile(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(id): Path<i64>,
) -> Result<Response, AppError> {
    let org = user.org;
    let result = db::run(&state.pool, move |conn| Ok(delete_profile(conn, org, id))).await?;
    Ok(outcome(result, &user, "profil supprimé"))
}

#[derive(Deserialize)]
pub struct EntityBody {
    #[serde(default)]
    parent: Option<i64>,
    kind: String,
    name: String,
}

pub async fn api_add_entity(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<EntityBody>,
) -> Result<Response, AppError> {
    let org = user.org;
    let result =
        db::run(&state.pool, move |conn| Ok(crate::entities::add(conn, org, body.parent, &body.kind, &body.name)))
            .await?;
    Ok(outcome(result, &user, "entité créée"))
}

pub async fn api_delete_entity(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(id): Path<i64>,
) -> Result<Response, AppError> {
    let org = user.org;
    let result = db::run(&state.pool, move |conn| Ok(crate::entities::delete(conn, org, id))).await?;
    Ok(outcome(result, &user, "entité supprimée"))
}

#[derive(Deserialize)]
pub struct AssetBody {
    kind: String,
    key: String,
    /// Absent: detach.
    #[serde(default)]
    entity: Option<i64>,
}

pub async fn api_attach_asset(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<AssetBody>,
) -> Result<Response, AppError> {
    let org = user.org;
    let result = db::run(&state.pool, move |conn| {
        Ok(match body.entity {
            Some(entity) => crate::entities::attach(conn, org, entity, &body.kind, &body.key),
            None => crate::entities::detach(conn, &body.kind, &body.key),
        })
    })
    .await?;
    Ok(outcome(result, &user, "rattachement d'actif"))
}

#[derive(Deserialize)]
pub struct DirectoryBody {
    config: serde_json::Value,
    /// Empty: keep the stored secret.
    #[serde(default)]
    secret: String,
    #[serde(default = "yes")]
    enabled: bool,
}

fn yes() -> bool {
    true
}

pub async fn api_save_directory(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(kind): Path<String>,
    Json(body): Json<DirectoryBody>,
) -> Result<Response, AppError> {
    let org = user.org;
    let secrets = state.secrets.clone();
    let result = db::run(&state.pool, move |conn| {
        let secret = (!body.secret.is_empty()).then_some(body.secret.as_str());
        Ok(match kind.as_str() {
            "ldap" => serde_json::from_value::<crate::directory::LdapConfig>(body.config)
                .map_err(anyhow::Error::from)
                .and_then(|c| {
                    if !(c.url.starts_with("ldaps://") || c.url.starts_with("ldap://")) || c.base_dn.trim().is_empty() {
                        bail!("URL ldaps:// ou ldap:// (StartTLS) et base de recherche requises");
                    }
                    crate::directory::save(conn, &secrets, org, "ldap", &c, secret, body.enabled)
                }),
            "oidc" => serde_json::from_value::<crate::directory::OidcConfig>(body.config)
                .map_err(anyhow::Error::from)
                .and_then(|c| {
                    if !c.issuer.starts_with("https://") || c.client_id.trim().is_empty() {
                        bail!("émetteur https:// et identifiant client requis");
                    }
                    crate::directory::save(conn, &secrets, org, "oidc", &c, secret, body.enabled)
                }),
            _ => Err(anyhow::anyhow!("annuaire inconnu")),
        })
    })
    .await?;
    Ok(outcome(result, &user, "annuaire enregistré"))
}

pub async fn api_delete_directory(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(kind): Path<String>,
) -> Result<Response, AppError> {
    let org = user.org;
    let result = db::run(&state.pool, move |conn| Ok(crate::directory::remove(conn, org, &kind))).await?;
    Ok(outcome(result, &user, "annuaire supprimé"))
}

#[derive(Deserialize)]
pub struct LdapTest {
    username: String,
}

/// Check the LDAP settings on one account (no password): groups read and
/// the profiles they would give.
pub async fn api_test_ldap(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<LdapTest>,
) -> Result<Response, AppError> {
    Ok(match crate::directory::ldap_test(&state, user.org, body.username.trim()).await {
        Ok((who, profiles)) => Json(json!({
            "dn": who.subject,
            "name": who.display_name,
            "groups": who.groups,
            "profiles": profiles.len(),
        }))
        .into_response(),
        Err(err) => (StatusCode::UNPROCESSABLE_ENTITY, Json(json!({ "error": format!("{err:#}") }))).into_response(),
    })
}

#[derive(Deserialize)]
pub struct MappingBody {
    kind: String,
    group: String,
    profile: i64,
    #[serde(default)]
    entity: Option<i64>,
}

pub async fn api_add_mapping(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<MappingBody>,
) -> Result<Response, AppError> {
    let org = user.org;
    let result = db::run(&state.pool, move |conn| {
        Ok(crate::directory::add_mapping(conn, org, &body.kind, &body.group, body.profile, body.entity))
    })
    .await?;
    Ok(outcome(result, &user, "correspondance de groupe ajoutée"))
}

pub async fn api_delete_mapping(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(id): Path<i64>,
) -> Result<Response, AppError> {
    let org = user.org;
    let result = db::run(&state.pool, move |conn| Ok(crate::directory::delete_mapping(conn, org, id))).await?;
    Ok(outcome(result, &user, "correspondance de groupe supprimée"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_last_administrator_stays() {
        let pool = db::test_pool();
        let conn = pool.get().unwrap();
        crate::auth::set_password(&conn, "admin", "un mot de passe assez long").unwrap();
        crate::auth::ensure_admin(&conn, "admin").unwrap();
        crate::auth::set_password(&conn, "bob", "un autre mot de passe long").unwrap();
        let rows = members(&conn, 1, "admin").unwrap();
        let admin = rows.iter().find(|m| m.username == "admin" && m.profile_id == 3).unwrap().id;
        assert!(remove_member(&conn, 1, admin).is_err());
        assert!(set_member_profile(&conn, 1, admin, 1).is_err());
        // Another administrator first, then the first one may go.
        add_member(&conn, 1, "bob", 3).unwrap();
        remove_member(&conn, 1, admin).unwrap();
        add_profile(
            &conn,
            1,
            &NewProfile {
                name: "Auditeur".into(),
                vulns: 1,
                code: 0,
                scans: 1,
                connectors: 0,
                machines: 0,
                applications: 1,
                org_admin: 0,
            },
        )
        .unwrap();
        let auditor = profiles(&conn, 1).unwrap().into_iter().find(|p| p.name == "Auditeur").unwrap();
        assert!(!auditor.provided);
        assert_eq!(auditor.levels.len(), DOMAINS.len());
        let column = DOMAINS.iter().position(|d| d.0 == "applications").unwrap();
        assert_eq!(auditor.levels[column], "lecture");
        assert!(add_member(&conn, 1, "personne", 1).is_err());
    }
}
