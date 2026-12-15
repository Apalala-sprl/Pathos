//! API of the values entered on an element and of the organisation's defaults
//! (spec 027 FR-015, FR-022, FR-029): `GET` / `PUT /api/v1/context/{level}/{key}`
//! (domain *Applications* for code and image, *Machines* for container and
//! machine, decided by `tenant::required` on the decoded level) and `GET` /
//! `PUT /api/v1/org/context-defaults` (*Administration de l'organisation*).
//! Every change adds an `action` line, old → new, to the organisation's audit
//! chain (FR-026).

use axum::extract::{Path, State};
use axum::http::{HeaderMap, Method, StatusCode, Uri};
use axum::response::Response;
use axum::{Extension, Json};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::applications_pages::{Request, outcome};
use crate::auth::CurrentUser;
use crate::context::{self, Defaults, Graph, Level};
use crate::db;
use crate::state::AppState;
use crate::views::AppError;

fn level_of(text: &str) -> anyhow::Result<Level> {
    Level::parse(text).ok_or_else(|| {
        anyhow::anyhow!("niveau : {}", Level::ALL.iter().map(|l| l.as_str()).collect::<Vec<_>>().join(", "))
    })
}

/// Effective values of an element, their origin, the values entered on it and the
/// applications that reach it.
pub fn element(graph: &Graph, level: Level, key: &str) -> Value {
    let effective = graph.resolve(level, key);
    let (values, origin) = graph.describe(&effective);
    let applications: Vec<Value> = graph
        .applications_of(level, key)
        .into_iter()
        .map(|id| json!({ "id": id, "name": graph.application_name(id) }))
        .collect();
    json!({
        "level": level,
        "key": graph.key_of(level, key),
        "label": graph.label(level, key),
        "entered": graph.entered(level, key),
        "effective": effective,
        "values": values,
        "origin": origin,
        "applications": applications,
    })
}

pub async fn api_get(
    State(state): State<AppState>,
    Path((level, key)): Path<(String, String)>,
) -> Result<Response, AppError> {
    let found = db::run(&state.pool, move |conn| {
        let level = match level_of(&level) {
            Ok(level) => level,
            Err(err) => return Ok(Err(err)),
        };
        if let Err(err) = context::check_key(level, &key) {
            return Ok(Err(err));
        }
        Ok(Ok(element(&crate::risk::graph(conn)?.0, level, &key)))
    })
    .await?;
    Ok(outcome(found, StatusCode::OK))
}

#[derive(Deserialize)]
pub struct OverrideBody {
    /// `null`: inherited (or the organisation's default for an orphan).
    #[serde(default)]
    importance: Option<i64>,
    /// `null` or `""`: inherited.
    #[serde(default)]
    exposure: Option<String>,
}

pub async fn api_put(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    headers: HeaderMap,
    method: Method,
    uri: Uri,
    Path((level, key)): Path<(String, String)>,
    Json(body): Json<OverrideBody>,
) -> Result<Response, AppError> {
    let req = Request::new(&state, user, &headers, &method, &uri);
    let actor = req.user.name.clone();
    let changed = db::run(&state.pool, move |conn| {
        let level = match level_of(&level) {
            Ok(level) => level,
            Err(err) => return Ok(Err(err)),
        };
        Ok(context::set_override(conn, level, &key, body.importance, body.exposure.as_deref(), &actor))
    })
    .await?;
    let change = match changed {
        Ok(change) => change,
        Err(err) => return Ok(outcome::<()>(Err(err), StatusCode::OK)),
    };
    // The change is committed: audit it before anything else can fail (FR-026).
    req.record(&state, StatusCode::OK, change.text()).await;
    let after =
        db::run(&state.pool, move |conn| Ok(element(&crate::risk::graph(conn)?.0, change.level, &change.key))).await?;
    Ok(outcome(Ok(after), StatusCode::OK))
}

pub async fn api_get_defaults(State(state): State<AppState>) -> Result<Response, AppError> {
    let defaults = db::run(&state.pool, |conn| context::defaults(conn)).await?;
    Ok(outcome(Ok(defaults), StatusCode::OK))
}

#[derive(Deserialize)]
pub struct DefaultsBody {
    #[serde(default)]
    importance: i64,
    #[serde(default)]
    exposure: String,
}

pub async fn api_put_defaults(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    headers: HeaderMap,
    method: Method,
    uri: Uri,
    Json(body): Json<DefaultsBody>,
) -> Result<Response, AppError> {
    let req = Request::new(&state, user, &headers, &method, &uri);
    let changed = db::run(&state.pool, move |conn| {
        let after = match Defaults::validate(body.importance, body.exposure.trim()) {
            Ok(after) => after,
            Err(err) => return Ok(Err(err)),
        };
        let tx = conn.transaction()?;
        let before = context::defaults(&tx)?;
        context::set_defaults(&tx, after)?;
        tx.commit()?;
        Ok(Ok((before, after)))
    })
    .await?;
    Ok(match changed {
        Ok((before, after)) => {
            req.record(&state, StatusCode::OK, context::defaults_change_text(before, after)).await;
            outcome(Ok(after), StatusCode::OK)
        }
        Err(err) => outcome::<()>(Err(err), StatusCode::OK),
    })
}
