//! Platform administration (spec 016, US6): organisations and their first
//! administrators. Reserved to platform administrators, who do not see an
//! organisation's data without being one of its members.

use anyhow::{Result, bail};
use askama::Template;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};
use serde::Deserialize;
use serde_json::json;

use crate::auth::CurrentUser;
use crate::db::{self, sql::Connection, sql::params};
use crate::state::AppState;
use crate::tenant::DEFAULT_ORG;
use crate::views::{AppError, Layout, PageResult, layout, render};

pub struct OrgRow {
    pub id: i64,
    pub slug: String,
    pub name: String,
    pub status: String,
    pub created: String,
    pub members: i64,
    pub admins: String,
    pub directories: String,
}

pub fn organisations(conn: &Connection) -> Result<Vec<OrgRow>> {
    let mut stmt = conn.prepare(
        "SELECT o.id, o.slug, o.name, o.status, o.created_at,
                (SELECT COUNT(DISTINCT m.user_id) FROM memberships m WHERE m.org_id = o.id),
                COALESCE((SELECT string_agg(DISTINCT u.username, ', ' ORDER BY u.username)
                            FROM memberships m JOIN profiles p ON p.id = m.profile_id JOIN users u ON u.id = m.user_id
                           WHERE m.org_id = o.id AND p.org_admin = 2), ''),
                COALESCE((SELECT string_agg(d.kind, ', ' ORDER BY d.kind) FROM directories d WHERE d.org_id = o.id), '')
           FROM organisations o ORDER BY o.name",
    )?;
    let rows = stmt.query_map([], |r| {
        Ok(OrgRow {
            id: r.get(0)?,
            slug: r.get(1)?,
            name: r.get(2)?,
            status: r.get(3)?,
            created: crate::views::fmt_dt(Some(&r.get::<_, String>(4)?)),
            members: r.get(5)?,
            admins: r.get(6)?,
            directories: r.get(7)?,
        })
    })?;
    Ok(rows.collect::<Result<_, _>>()?)
}

fn check_name(name: &str) -> Result<&str> {
    let name = name.trim();
    if name.is_empty() || name.chars().count() > 80 {
        bail!("nom : 1 à 80 caractères");
    }
    Ok(name)
}

/// Create an organisation; `admin` (an existing account) runs it.
pub fn create(conn: &Connection, name: &str, slug: &str, admin: &str) -> Result<i64> {
    let name = check_name(name)?;
    let slug = slug.trim().to_ascii_lowercase();
    let valid = slug.len() >= 2
        && slug.len() <= 40
        && slug.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !slug.starts_with('-');
    if !valid {
        bail!("identifiant court : 2 à 40 caractères, minuscules, chiffres et tirets");
    }
    let tx = conn.transaction()?;
    let user: Option<i64> = crate::db::sql::OptionalExtension::optional(tx.query_row(
        "SELECT id FROM users WHERE username = ?1",
        [admin.trim()],
        |r| r.get(0),
    ))?;
    let Some(user) = user else { bail!("aucun compte « {} » pour administrer l'organisation", admin.trim()) };
    let taken: bool = tx.query_row(
        "SELECT EXISTS (SELECT FROM organisations WHERE slug = ?1 OR name = ?2)",
        params![slug, name],
        |r| r.get(0),
    )?;
    if taken {
        bail!("une organisation porte déjà ce nom ou cet identifiant");
    }
    let id: i64 = tx.query_row(
        "INSERT INTO organisations (slug, name, created_at) VALUES (?1, ?2, ?3) RETURNING id",
        params![slug, name, db::now()],
        |r| r.get(0),
    )?;
    tx.execute("INSERT INTO memberships (user_id, org_id, profile_id) VALUES (?1, ?2, 3)", [user, id])?;
    tx.commit()?;
    Ok(id)
}

pub fn rename(conn: &Connection, id: i64, name: &str) -> Result<()> {
    let name = check_name(name)?;
    let taken: bool = conn.query_row(
        "SELECT EXISTS (SELECT FROM organisations WHERE name = ?1 AND id <> ?2)",
        params![name, id],
        |r| r.get(0),
    )?;
    if taken {
        bail!("une organisation porte déjà ce nom");
    }
    if conn.execute("UPDATE organisations SET name = ?2 WHERE id = ?1", params![id, name])? == 0 {
        bail!("organisation inconnue");
    }
    Ok(())
}

/// Suspend or reactivate: a suspended organisation's sessions stop at their
/// next request and its scheduled work pauses.
pub fn set_status(conn: &Connection, id: i64, active: bool) -> Result<()> {
    if !active && id == DEFAULT_ORG {
        bail!("l'organisation par défaut ne se suspend pas");
    }
    let status = if active { "active" } else { "suspended" };
    if conn.execute("UPDATE organisations SET status = ?2 WHERE id = ?1", params![id, status])? == 0 {
        bail!("organisation inconnue");
    }
    Ok(())
}

/// Delete an organisation and everything it owns; `confirm` must be its name.
pub fn delete(conn: &Connection, id: i64, confirm: &str) -> Result<()> {
    if id == DEFAULT_ORG {
        bail!("l'organisation par défaut ne se supprime pas");
    }
    let name: Option<String> = crate::db::sql::OptionalExtension::optional(conn.query_row(
        "SELECT name FROM organisations WHERE id = ?1",
        [id],
        |r| r.get(0),
    ))?;
    let Some(name) = name else { bail!("organisation inconnue") };
    if confirm.trim() != name {
        bail!("confirmation incorrecte : saisissez le nom exact de l'organisation");
    }
    // Every business table references organisations ON DELETE CASCADE.
    conn.execute("DELETE FROM organisations WHERE id = ?1", [id])?;
    Ok(())
}

// ── Page and API ─────────────────────────────────────────────────────────

#[derive(Template)]
#[template(path = "platform.html")]
pub struct PlatformPage {
    pub layout: Layout,
    pub orgs: Vec<OrgRow>,
}

fn denied() -> Response {
    (StatusCode::FORBIDDEN, Json(json!({ "error": "réservé aux administrateurs de la plateforme" }))).into_response()
}

pub async fn page(State(state): State<AppState>, Extension(user): Extension<CurrentUser>) -> PageResult {
    if !user.admin {
        return Ok(denied());
    }
    let orgs = db::run(&state.pool, |conn| organisations(conn)).await?;
    render(&PlatformPage { layout: layout(&state, &user, "Organisations", "admin").await?, orgs })
}

fn outcome(result: Result<()>, user: &CurrentUser, what: &str, org: i64) -> Response {
    match result {
        Ok(()) => {
            tracing::info!(user = %user.name, org, "{what}");
            StatusCode::NO_CONTENT.into_response()
        }
        Err(err) => (StatusCode::UNPROCESSABLE_ENTITY, Json(json!({ "error": err.to_string() }))).into_response(),
    }
}

#[derive(Deserialize)]
pub struct NewOrg {
    name: String,
    slug: String,
    admin: String,
}

pub async fn api_create(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<NewOrg>,
) -> Result<Response, AppError> {
    if !user.admin {
        return Ok(denied());
    }
    let result = db::run(&state.pool, move |conn| Ok(create(conn, &body.name, &body.slug, &body.admin))).await?;
    Ok(match result {
        Ok(id) => {
            tracing::info!(user = %user.name, org = id, "organisation créée");
            (StatusCode::CREATED, Json(json!({ "id": id }))).into_response()
        }
        Err(err) => (StatusCode::UNPROCESSABLE_ENTITY, Json(json!({ "error": err.to_string() }))).into_response(),
    })
}

#[derive(Deserialize)]
pub struct OrgChange {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    active: Option<bool>,
}

pub async fn api_update(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(id): Path<i64>,
    Json(body): Json<OrgChange>,
) -> Result<Response, AppError> {
    if !user.admin {
        return Ok(denied());
    }
    let result = db::run(&state.pool, move |conn| {
        Ok((|| {
            if let Some(name) = &body.name {
                rename(conn, id, name)?;
            }
            if let Some(active) = body.active {
                set_status(conn, id, active)?;
            }
            Ok(())
        })())
    })
    .await?;
    Ok(outcome(result, &user, "organisation modifiée", id))
}

#[derive(Deserialize)]
pub struct Confirm {
    confirm: String,
}

pub async fn api_delete(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(id): Path<i64>,
    Json(body): Json<Confirm>,
) -> Result<Response, AppError> {
    if !user.admin {
        return Ok(denied());
    }
    let result = db::run(&state.pool, move |conn| Ok(delete(conn, id, &body.confirm))).await?;
    Ok(outcome(result, &user, "organisation supprimée", id))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lifecycle_of_an_organisation() {
        let pool = db::test_pool();
        let conn = pool.get().unwrap();
        crate::auth::set_password(&conn, "chloe", "un mot de passe assez long").unwrap();
        assert!(create(&conn, "Client A", "Client A", "chloe").is_err(), "identifiant court invalide");
        assert!(create(&conn, "Client A", "client-a", "personne").is_err(), "compte inconnu");
        let id = create(&conn, "Client A", "client-a", "chloe").unwrap();
        assert!(create(&conn, "Client A", "client-b", "chloe").is_err(), "nom déjà pris");
        let chloe: i64 = conn.query_row("SELECT id FROM users WHERE username = 'chloe'", [], |r| r.get(0)).unwrap();
        assert!(
            crate::tenant::access(&conn, chloe, id).unwrap().can(crate::tenant::Domain::OrgAdmin, crate::tenant::WRITE)
        );
        set_status(&conn, id, false).unwrap();
        assert!(crate::tenant::choices(&conn, "chloe", 1).unwrap().iter().all(|o| o.id != id), "suspendue : absente");
        set_status(&conn, id, true).unwrap();
        assert!(set_status(&conn, DEFAULT_ORG, false).is_err());
        rename(&conn, id, "Client A SA").unwrap();
        // Its data goes with it.
        db::set_org(&conn, Some(id)).unwrap();
        conn.execute("INSERT INTO scans (status, started_at) VALUES ('success', 'x')", []).unwrap();
        assert!(delete(&conn, id, "Client A").is_err(), "confirmation");
        delete(&conn, id, "Client A SA").unwrap();
        let left: i64 = conn.query_row("SELECT COUNT(*) FROM scans", [], |r| r.get(0)).unwrap();
        assert_eq!(left, 0);
        assert!(delete(&conn, DEFAULT_ORG, "Organisation par défaut").is_err());
    }
}
