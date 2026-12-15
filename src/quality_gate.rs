//! SonarQube quality gate of the code projects linked to the images (spec
//! 022). A GitLab or Gitea repository is matched to its SonarQube project by
//! a key chosen on the *Projects* page, or else by its path (`owner/name` →
//! `owner_name`, `owner:name`, `name`, the key SonarQube's GitLab import
//! gives, or a project of the same name). The connection is the one of
//! *Administration › SonarQube*; its token never leaves the server.

use std::collections::BTreeMap;

use anyhow::{Result, bail};
use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};
use serde::{Deserialize, Serialize};

use crate::auth::CurrentUser;
use crate::db::{self, sql::Connection, sql::OptionalExtension, sql::params};
use crate::sonar;
use crate::state::AppState;
use crate::views::AppError;

/// `meta` key of the admin option; absent means shown.
const ENABLED_KEY: &str = "sonar_quality_gate";

pub fn enabled(conn: &Connection) -> Result<bool> {
    Ok(db::meta_get(conn, ENABLED_KEY)?.is_none_or(|v| v != "0"))
}

pub fn set_enabled(conn: &Connection, on: bool) -> Result<()> {
    db::meta_set(conn, ENABLED_KEY, if on { "1" } else { "0" })?;
    Ok(())
}

/// GitLab and Gitea projects: their code is not on SonarQube itself.
pub fn is_forge(key: &str) -> bool {
    crate::gitlab::project_id(key).is_some() || crate::gitea::project_id(key).is_some()
}

// ── Matching ─────────────────────────────────────────────────────────────

/// SonarQube keys to try for a repository `owner/…/name`, most likely first.
pub fn candidate_keys(path: &str) -> Vec<String> {
    let path = path.trim_matches('/');
    let name = path.rsplit('/').next().unwrap_or(path);
    let mut keys: Vec<String> = Vec::new();
    for key in [path.replace('/', "_"), path.replace('/', ":"), name.to_owned()] {
        if sonar::valid_project_key(&key) && !keys.contains(&key) {
            keys.push(key);
        }
    }
    keys
}

/// `<path>_<id>`: the key SonarQube's GitLab and Gitea imports give, the
/// suffix being a 20-character identifier.
fn imported_key(path: &str, key: &str) -> bool {
    let prefix = format!("{}_", path.trim_matches('/').replace('/', "_"));
    key.len() == prefix.len() + 20
        && key.get(..prefix.len()).is_some_and(|head| head.eq_ignore_ascii_case(&prefix))
        && key
            .get(prefix.len()..)
            .is_some_and(|id| id.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_')))
}

/// The SonarQube project of a repository among the known ones: a candidate
/// key, else the only imported key, else the only project with its name.
pub fn resolve(path: &str, projects: &[sonar::Project]) -> Option<String> {
    for key in candidate_keys(path) {
        if let Some(p) = projects.iter().find(|p| p.key.eq_ignore_ascii_case(&key)) {
            return Some(p.key.clone());
        }
    }
    let only = |found: Vec<&sonar::Project>| (found.len() == 1).then(|| found[0].key.clone());
    let name = path.trim_matches('/').rsplit('/').next().unwrap_or(path);
    only(projects.iter().filter(|p| imported_key(path, &p.key)).collect())
        .or_else(|| only(projects.iter().filter(|p| p.name.eq_ignore_ascii_case(name)).collect()))
}

// ── Keys chosen by hand ──────────────────────────────────────────────────

pub fn overrides(conn: &Connection) -> Result<BTreeMap<String, String>> {
    let mut stmt = conn.prepare("SELECT project_key, sonar_key FROM quality_gate_keys")?;
    let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
    Ok(rows.collect::<Result<_, _>>()?)
}

fn override_for(conn: &Connection, project: &str) -> Result<Option<String>> {
    Ok(conn
        .query_row("SELECT sonar_key FROM quality_gate_keys WHERE project_key = ?1", [project], |r| r.get(0))
        .optional()?)
}

/// Set (or, with an empty key, remove) the SonarQube project of a repository.
pub fn set_override(conn: &Connection, project: &str, sonar_key: &str, by: &str) -> Result<()> {
    if !is_forge(project) {
        bail!("seuls les projets GitLab et Gitea ont une correspondance SonarQube");
    }
    if sonar_key.is_empty() {
        conn.execute("DELETE FROM quality_gate_keys WHERE project_key = ?1", [project])?;
        return Ok(());
    }
    if !sonar::valid_project_key(sonar_key) {
        bail!("clé de projet SonarQube invalide");
    }
    conn.execute(
        "INSERT INTO quality_gate_keys (project_key, sonar_key, set_at, set_by) VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT(org_id, project_key) DO UPDATE SET sonar_key = excluded.sonar_key,
           set_at = excluded.set_at, set_by = excluded.set_by",
        params![project, sonar_key, db::now(), by],
    )?;
    Ok(())
}

/// SonarQube projects of the code catalog (read from the connector).
fn catalog(conn: &Connection) -> Result<Vec<sonar::Project>> {
    let mut stmt = conn.prepare("SELECT project_key, name FROM code_catalog")?;
    let rows = stmt.query_map([], |r| Ok(sonar::Project { key: r.get(0)?, name: r.get(1)? }))?;
    Ok(rows.collect::<Result<Vec<_>, _>>()?.into_iter().filter(|p| !is_forge(&p.key)).collect())
}

// ── Verdict ──────────────────────────────────────────────────────────────

#[derive(Clone, Debug, Default, Serialize, PartialEq, Eq)]
pub struct Verdict {
    /// `passed`, `failed`, `none` (no gate computed), `not_found`,
    /// `unconfigured`, `disabled` or `error`.
    pub status: &'static str,
    /// `direct` (a SonarQube project), `manual` or `auto`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub matched: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sonar_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dashboard: Option<String>,
    /// Conditions in error (or warning), for the badge's tooltip.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub conditions: Vec<sonar::GateCondition>,
    /// Keys tried, when none is known to SonarQube.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub tried: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

fn verdict_of(gate: sonar::Gate, base: &str, key: String, matched: &'static str) -> Verdict {
    Verdict {
        status: match gate.status.as_str() {
            "OK" => "passed",
            "ERROR" | "WARN" => "failed",
            _ => "none",
        },
        matched: Some(matched),
        dashboard: Some(sonar::dashboard_url(base, &key)),
        sonar_key: Some(key),
        conditions: gate.conditions.into_iter().filter(|c| c.status != "OK").collect(),
        ..Verdict::default()
    }
}

/// Quality gate of a linked project (SonarQube, GitLab or Gitea key).
pub async fn check(state: &AppState, project: &str) -> Result<Verdict> {
    let secrets = state.secrets.clone();
    let key = project.to_owned();
    let (on, server, manual, path, known) = db::run(&state.pool, move |conn| {
        let path = crate::code::project(conn, &key)?.map(|p| p.name);
        Ok((enabled(conn)?, sonar::load(conn, &secrets)?, override_for(conn, &key)?, path, catalog(conn)?))
    })
    .await?;
    if !on {
        return Ok(Verdict { status: "disabled", ..Verdict::default() });
    }
    let Some(server) = server else { return Ok(Verdict { status: "unconfigured", ..Verdict::default() }) };
    let gate = |key: String, matched: &'static str| {
        let (server, http) = (&server, &state.http);
        async move { Ok::<_, anyhow::Error>(sonar::quality_gate(http, server, &key).await?.map(|g| (g, key, matched))) }
    };
    let found = if !is_forge(project) {
        gate(project.to_owned(), "direct").await?
    } else if let Some(key) = manual {
        gate(key, "manual").await?
    } else {
        let Some(path) = path else { bail!("projet inconnu de Pathos") };
        // The catalog may predate the project: the usual keys are tried too.
        let mut tried: Vec<String> = resolve(&path, &known).into_iter().collect();
        for key in candidate_keys(&path) {
            if !tried.contains(&key) {
                tried.push(key);
            }
        }
        let mut found = None;
        for key in &tried {
            found = gate(key.clone(), "auto").await?;
            if found.is_some() {
                break;
            }
        }
        if found.is_none() {
            return Ok(Verdict { status: "not_found", tried, ..Verdict::default() });
        }
        found
    };
    Ok(match found {
        Some((g, key, matched)) => verdict_of(g, &server.url, key, matched),
        None => Verdict { status: "not_found", ..Verdict::default() },
    })
}

// ── HTTP ─────────────────────────────────────────────────────────────────

#[derive(Deserialize)]
pub struct Which {
    project: String,
}

/// `GET /api/v1/code/quality-gate?project=gitlab:42`: the badge of the CVE card.
pub async fn api_get(State(state): State<AppState>, Query(q): Query<Which>) -> Result<Response, AppError> {
    if !sonar::valid_project_key(&q.project) {
        return Ok((StatusCode::BAD_REQUEST, Json(serde_json::json!({ "error": "projet invalide" }))).into_response());
    }
    let verdict = check(&state, &q.project).await.unwrap_or_else(|err| {
        let message = format!("{err:#}");
        tracing::warn!(project = %q.project, error = %message, "quality gate SonarQube indisponible");
        Verdict { status: "error", message: Some(message), ..Verdict::default() }
    });
    Ok(Json(verdict).into_response())
}

#[derive(Deserialize)]
pub struct Choice {
    project: String,
    #[serde(default)]
    sonar_key: String,
}

/// `PUT /api/v1/code/quality-gate`: the SonarQube project of a repository,
/// chosen by hand; an empty key goes back to automatic matching.
pub async fn api_set(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Choice>,
) -> Result<Response, AppError> {
    let (project, key) = (body.project.trim().to_owned(), body.sonar_key.trim().to_owned());
    tracing::info!(user = %user.name, project = %project, sonar = %key, "projet SonarQube d'un dépôt choisi");
    let done = db::run(&state.pool, move |conn| Ok(set_override(conn, &project, &key, &user.name))).await?;
    Ok(match done {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(err) => {
            (StatusCode::UNPROCESSABLE_ENTITY, Json(serde_json::json!({ "error": err.to_string() }))).into_response()
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(key: &str, name: &str) -> sonar::Project {
        sonar::Project { key: key.into(), name: name.into() }
    }

    #[test]
    fn candidates_follow_the_path() {
        assert_eq!(candidate_keys("Apalala/PsyLib"), ["Apalala_PsyLib", "Apalala:PsyLib", "PsyLib"]);
        assert_eq!(candidate_keys("grp/sub/api"), ["grp_sub_api", "grp:sub:api", "api"]);
        assert_eq!(candidate_keys("solo"), ["solo"]);
        assert!(candidate_keys("acme/2024").iter().all(|k| k != "2024"), "all-digit keys are not SonarQube keys");
    }

    #[test]
    fn resolution_order() {
        let known = [p("PsyLib", "PsyLib"), p("apalala_psylib", "Ancien")];
        assert_eq!(resolve("Apalala/PsyLib", &known).as_deref(), Some("apalala_psylib"), "owner_name first");
        assert_eq!(resolve("Apalala/PsyLib", &known[..1]).as_deref(), Some("PsyLib"));

        let imported = [p("grp_api_AYzK3x9QeT1bN4vW8mLc", "API"), p("other", "x")];
        assert_eq!(resolve("grp/api", &imported).as_deref(), Some("grp_api_AYzK3x9QeT1bN4vW8mLc"));
        assert_eq!(resolve("grp/ap", &imported), None, "the prefix must be the whole path");

        assert_eq!(resolve("team/billing", &[p("org.acme:billing", "Billing")]).as_deref(), Some("org.acme:billing"));
        let twins = [p("a:billing", "billing"), p("b:billing", "billing")];
        assert_eq!(resolve("team/billing", &twins), None, "an ambiguous name matches nothing");
        assert_eq!(resolve("team/nothing", &known), None);
    }

    #[test]
    fn manual_keys_and_option() {
        let pool = db::test_pool();
        let conn = pool.get().unwrap();
        assert!(enabled(&conn).unwrap(), "shown by default");
        set_enabled(&conn, false).unwrap();
        assert!(!enabled(&conn).unwrap());

        set_override(&conn, "gitea:7", "acme_psylib", "alice").unwrap();
        set_override(&conn, "gitea:7", "acme:psylib", "bob").unwrap();
        assert_eq!(override_for(&conn, "gitea:7").unwrap().as_deref(), Some("acme:psylib"));
        assert!(set_override(&conn, "acme_api", "x", "alice").is_err(), "SonarQube projects need no match");
        assert!(set_override(&conn, "gitlab:3", "a b", "alice").is_err());
        assert_eq!(overrides(&conn).unwrap().len(), 1);
        set_override(&conn, "gitea:7", "", "alice").unwrap();
        assert!(overrides(&conn).unwrap().is_empty());
    }
}
