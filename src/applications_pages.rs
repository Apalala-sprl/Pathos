//! Applications pages and API (spec 027 FR-016, FR-017, FR-022, FR-023):
//! the list with its counts and the creation form, the sheet of an
//! application (edition, tree Code › Image › Container › Machine, links),
//! and the JSON routes, answered `{ok, result}` or 422 `{error}` like the
//! machines. Every write that changes a classification or an inheritance
//! adds an `action` line to the organisation's audit chain with the old and
//! new values (FR-026).

use askama::Template;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};
use serde::Deserialize;
use serde_json::json;

use crate::applications::{self, Counts, Input, Row, Severities, Summary};
use crate::auth::CurrentUser;
use crate::context::{self, Effective, Exposure, Graph, Level, Member};
use crate::db;
use crate::state::AppState;
use crate::tenant::{Domain, WRITE};
use crate::views::{AppError, Layout, PageResult, layout, render};

/// An option of a `<select>`.
pub struct Choice {
    pub value: String,
    pub label: String,
    pub selected: bool,
}

pub(crate) fn importance_choices(selected: Option<u8>) -> Vec<Choice> {
    (1..=10u8).map(|i| Choice { value: i.to_string(), label: i.to_string(), selected: selected == Some(i) }).collect()
}

pub(crate) fn exposure_choices(selected: Option<Exposure>) -> Vec<Choice> {
    Exposure::ALL
        .iter()
        .map(|e| Choice { value: e.as_str().to_owned(), label: e.label().to_owned(), selected: selected == Some(*e) })
        .collect()
}

fn can_write(user: &CurrentUser) -> bool {
    user.access.can(Domain::Applications, WRITE)
}

/// `?level=&key=`: an element to attach, preselected from the vulnerability list, the CVE
/// card or the images page (« Rattacher », 023 FR-016, FR-017).
#[derive(Debug, Default, Deserialize)]
pub struct Prefill {
    #[serde(default)]
    pub level: String,
    #[serde(default)]
    pub key: String,
}

impl Prefill {
    /// A known link level and a key of acceptable length; anything else is ignored.
    fn checked(self) -> Prefill {
        let key: String = self.key.trim().chars().take(context::MAX_KEY).collect();
        if key.is_empty() || !applications::LINK_LEVELS.contains(&self.level.as_str()) {
            return Prefill::default();
        }
        Prefill { level: self.level, key }
    }

    /// `?level=…&key=…#rattacher`, appended to the link of each application of the list.
    pub fn query(&self) -> String {
        if self.key.is_empty() {
            return String::new();
        }
        let query = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("level", &self.level)
            .append_pair("key", &self.key)
            .finish();
        format!("?{query}#rattacher")
    }

    pub fn level_label(&self) -> &'static str {
        applications::level_label(&self.level)
    }
}

// ── List ─────────────────────────────────────────────────────────────────

pub struct ListRow {
    pub id: i64,
    pub name: String,
    pub description: String,
    pub importance: String,
    pub exposure: String,
    pub counts: Counts,
    pub open: Severities,
}

#[derive(Template)]
#[template(path = "applications.html")]
pub struct ApplicationsPage {
    pub layout: Layout,
    pub rows: Vec<ListRow>,
    pub defaults: context::Defaults,
    pub importances: Vec<Choice>,
    pub exposures: Vec<Choice>,
    pub can_write: bool,
    pub prefill: Prefill,
}

fn list_row(s: Summary, defaults: context::Defaults) -> ListRow {
    let a = s.application;
    ListRow {
        id: a.id,
        importance: a.importance.map_or_else(|| format!("{} (défaut)", defaults.importance), |i| i.to_string()),
        exposure: a
            .exposure
            .map_or_else(|| format!("{} (défaut)", defaults.exposure.label()), |e| e.label().to_owned()),
        name: a.name,
        description: a.description,
        counts: s.counts,
        open: s.open,
    }
}

pub async fn page(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Query(prefill): Query<Prefill>,
) -> PageResult {
    let (name, org) = (user.name.clone(), user.org);
    let (summaries, defaults) = db::run(&state.pool, move |conn| {
        let scope = crate::entities::visible(conn, &name, org, None)?;
        Ok((applications::summaries(conn, scope.as_ref())?, context::defaults(conn)?))
    })
    .await?;
    render(&ApplicationsPage {
        layout: layout(&state, &user, "Applications", "applications").await?,
        rows: summaries.into_iter().map(|s| list_row(s, defaults)).collect(),
        defaults,
        importances: importance_choices(None),
        exposures: exposure_choices(None),
        can_write: can_write(&user),
        prefill: prefill.checked(),
    })
}

// ── Sheet ────────────────────────────────────────────────────────────────

/// One step of the tree as the template walks it: `open` (a node with children, its
/// `<details>` stays open until the matching `close`), `leaf`, or `close`.
#[derive(Default)]
pub struct TreeItem {
    pub kind: &'static str,
    pub level: &'static str,
    pub key: String,
    pub label: String,
    pub mark: &'static str,
    pub mark_class: &'static str,
    pub rule: String,
    pub values: String,
    pub origin: String,
    /// Level and key of the stored link a « Détacher » removes (empty: none).
    pub detach_level: String,
    pub detach_key: String,
    /// The « Surcharger » / « Valeurs propres » button (empty level: none).
    pub edit: Editable,
}

/// What the « Surcharger » / « Valeurs propres » button of an element carries (FR-015,
/// FR-017, FR-018): its level and key, the values entered on it (empty: inherited).
#[derive(Default)]
pub struct Editable {
    /// `code`, `image`, `container` or `machine`; empty: no button.
    pub level: &'static str,
    pub key: String,
    pub label: String,
    pub importance: String,
    pub exposure: String,
    /// An orphan: its values are its own (« Valeurs propres »), not an override.
    pub own: bool,
}

/// Who may enter values on which level: code and image under *Applications*, container
/// and machine under *Machines* (FR-025).
#[derive(Clone, Copy, Default)]
pub struct Rights {
    pub applications: bool,
    pub machines: bool,
}

impl Rights {
    pub fn of(user: &CurrentUser) -> Rights {
        Rights {
            applications: user.access.can(Domain::Applications, WRITE),
            machines: user.access.can(Domain::Machines, WRITE),
        }
    }

    fn allows(self, level: Level) -> bool {
        match level {
            Level::Code | Level::Image => self.applications,
            Level::Container | Level::Machine => self.machines,
            Level::Application => false,
        }
    }
}

/// The button of an element, when the user may enter values on it.
pub fn editable(graph: &Graph, level: Level, key: &str, rights: Rights, e: &Effective) -> Editable {
    if !rights.allows(level) || key.contains('*') || key.starts_with("defender-group:") {
        return Editable::default();
    }
    let entered = graph.entered(level, key);
    Editable {
        level: level.as_str(),
        key: graph.key_of(level, key),
        label: graph.label(level, key),
        importance: entered.importance.map(|i| i.to_string()).unwrap_or_default(),
        exposure: entered.exposure.map(|x| x.as_str().to_owned()).unwrap_or_default(),
        own: !e.attached,
    }
}

pub struct SbomView {
    pub kind: String,
    pub asset: String,
    pub direct: bool,
    pub present: bool,
    pub id: Option<i64>,
}

#[derive(Template)]
#[template(path = "application.html")]
pub struct ApplicationPage {
    pub layout: Layout,
    pub app: Row,
    pub values: String,
    pub origin: String,
    pub tree: Vec<TreeItem>,
    pub sboms: Vec<SbomView>,
    pub counts: Counts,
    pub open: Severities,
    pub cves: Vec<CveLine>,
    pub importances: Vec<Choice>,
    pub exposures: Vec<Choice>,
    pub levels: Vec<Choice>,
    pub defaults: context::Defaults,
    pub can_write: bool,
    /// Key preselected in the « Rattacher » form.
    pub prefill_key: String,
}

fn tree_items(graph: &Graph, members: &[Member], root: bool, rights: Rights, out: &mut Vec<TreeItem>) {
    for m in members {
        let placeholder = m.rule.as_deref() == Some(m.key.as_str());
        let (values, origin, edit) = if placeholder {
            (String::new(), "la règle ne couvre encore aucun élément".to_owned(), Editable::default())
        } else {
            let e = graph.resolve(m.level, &m.key);
            let (values, origin) = graph.describe(&e);
            (values, origin, editable(graph, m.level, &m.key, rights, &e))
        };
        // The roots are the stored links (a rule's elements detach the rule).
        let (detach_level, detach_key) = if root && m.direct {
            (m.level.as_str().to_owned(), m.rule.clone().unwrap_or_else(|| m.key.clone()))
        } else {
            (String::new(), String::new())
        };
        let mark = m.mark();
        let item = TreeItem {
            kind: if m.children.is_empty() { "leaf" } else { "open" },
            level: m.level.label(),
            label: if placeholder { m.key.clone() } else { graph.label(m.level, &m.key) },
            key: m.key.clone(),
            mark,
            mark_class: match mark {
                "direct" => "st-ok",
                "relevé" => "muted",
                _ => "st-warn",
            },
            rule: m.rule.clone().unwrap_or_default(),
            values,
            origin,
            detach_level,
            detach_key,
            edit,
        };
        out.push(item);
        if !m.children.is_empty() {
            tree_items(graph, &m.children, false, rights, out);
            out.push(TreeItem { kind: "close", ..TreeItem::default() });
        }
    }
}

struct Sheet {
    app: Row,
    graph: Graph,
    members: context::Members,
    sbom_ids: Vec<(String, String, i64)>,
    open: Severities,
    top: Vec<applications::TopCve>,
}

/// Most severe CVEs shown on the sheet (US5).
pub const TOP_CVES: usize = 20;

/// A line of the table of the most severe open CVEs: where it is found (repository with the
/// containers that run it, or Defender machine).
pub struct CveLine {
    pub cve: String,
    pub severity: &'static str,
    pub sev_class: &'static str,
    pub places: Vec<String>,
}

fn severity_of(rank: u8) -> (&'static str, &'static str) {
    match rank {
        4 => ("CRITICAL", "sev-critical"),
        3 => ("HIGH", "sev-high"),
        2 => ("MEDIUM", "sev-medium"),
        1 => ("LOW", "sev-low"),
        _ => ("—", "muted"),
    }
}

/// `portal/front (conteneurs : srv-12 › web-1, ecs:prod/service:portal/front)` or `machine vm-portal`.
fn place(graph: &Graph, occurrence: &str) -> String {
    if let Some(device) = occurrence.strip_prefix("machine:") {
        return format!(
            "machine {}",
            graph.label(Level::Machine, &context::Key::Defender(device.to_owned()).to_string())
        );
    }
    let containers: Vec<String> =
        graph.containers_running(occurrence).into_iter().map(|c| graph.label(Level::Container, c)).collect();
    if containers.is_empty() {
        occurrence.to_owned()
    } else {
        format!("{occurrence} (conteneur(s) : {})", containers.join(", "))
    }
}

pub async fn detail(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(id): Path<i64>,
    Query(prefill): Query<Prefill>,
) -> PageResult {
    let prefill = prefill.checked();
    let (name, org) = (user.name.clone(), user.org);
    let sheet = db::run(&state.pool, move |conn| {
        let Some(app) = applications::get(conn, id)? else { return Ok(None) };
        let graph = crate::risk::graph(conn)?.0;
        let members = graph.application_members(id);
        let scope = crate::entities::visible(conn, &name, org, None)?;
        let (cves, occurrences) = (applications::open_cves(conn)?, graph.occurrences(id));
        let open = applications::severities(&cves, &occurrences, scope.as_ref());
        let top = applications::top_cves(&cves, &occurrences, scope.as_ref(), TOP_CVES);
        let mut stmt = conn.prepare("SELECT kind, asset, id FROM sboms WHERE current = 1")?;
        let sbom_ids = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?.collect::<Result<Vec<_>, _>>()?;
        Ok(Some(Sheet { app, graph, members, sbom_ids, open, top }))
    })
    .await?;
    let Some(Sheet { app, graph, members, sbom_ids, open, top }) = sheet else {
        return Ok((StatusCode::NOT_FOUND, "application introuvable").into_response());
    };
    let (values, origin) = graph.describe(&graph.resolve(Level::Application, &app.id.to_string()));
    let mut tree = Vec::new();
    tree_items(&graph, &members.roots, true, Rights::of(&user), &mut tree);
    let sboms = members
        .sboms
        .iter()
        .map(|s| SbomView {
            kind: s.kind.clone(),
            asset: s.asset.clone(),
            direct: s.direct,
            present: s.present,
            id: sbom_ids.iter().find(|(k, a, _)| *k == s.kind && *a == s.asset).map(|(_, _, id)| *id),
        })
        .collect();
    let cves = top
        .iter()
        .map(|t| {
            let (severity, sev_class) = severity_of(t.rank);
            CveLine {
                cve: t.cve.clone(),
                severity,
                sev_class,
                places: t.occurrences.iter().map(|o| place(&graph, o)).collect(),
            }
        })
        .collect();
    render(&ApplicationPage {
        layout: layout(&state, &user, &app.name, "applications").await?,
        cves,
        values,
        origin,
        counts: applications::counts(&members),
        tree,
        sboms,
        open,
        importances: importance_choices(app.importance),
        exposures: exposure_choices(app.exposure),
        levels: applications::LINK_LEVELS
            .iter()
            .map(|l| Choice {
                value: (*l).to_owned(),
                label: applications::level_label(l).to_owned(),
                selected: *l == prefill.level,
            })
            .collect(),
        defaults: graph.defaults,
        can_write: can_write(&user),
        prefill_key: prefill.key,
        app,
    })
}

// ── API ──────────────────────────────────────────────────────────────────

pub(crate) fn outcome<T: serde::Serialize>(result: anyhow::Result<T>, status: StatusCode) -> Response {
    match result {
        Ok(v) => (status, Json(json!({ "ok": true, "result": v }))).into_response(),
        Err(err) => (StatusCode::UNPROCESSABLE_ENTITY, Json(json!({ "error": format!("{err:#}") }))).into_response(),
    }
}

fn not_found() -> Response {
    (StatusCode::NOT_FOUND, Json(json!({ "error": "application introuvable" }))).into_response()
}

/// The request as the audit line shows it: who, from where, which route.
pub struct Request {
    pub(crate) user: CurrentUser,
    ip: String,
    method: String,
    path: String,
}

impl Request {
    pub(crate) fn new(state: &AppState, user: CurrentUser, headers: &HeaderMap, method: &Method, uri: &Uri) -> Request {
        Request {
            ip: crate::auth::client_ip(state, headers, None).to_string(),
            method: method.to_string(),
            path: uri.path().to_owned(),
            user,
        }
    }

    /// `action` line with the old → new values (FR-026), in the organisation's chain.
    pub(crate) async fn record(&self, state: &AppState, status: StatusCode, detail: String) {
        let entry = crate::audit::Entry {
            actor: self.user.name.clone(),
            ip: self.ip.clone(),
            kind: "action",
            method: self.method.clone(),
            path: self.path.clone(),
            status: i64::from(status.as_u16()),
            detail,
        };
        crate::audit::record(&state.pool, self.user.org, entry).await;
    }
}

pub async fn api_list(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> Result<Response, AppError> {
    let (name, org) = (user.name.clone(), user.org);
    let list = db::run(&state.pool, move |conn| {
        let scope = crate::entities::visible(conn, &name, org, None)?;
        applications::summaries(conn, scope.as_ref())
    })
    .await?;
    Ok(outcome(Ok(list), StatusCode::OK))
}

pub async fn api_get(State(state): State<AppState>, Path(id): Path<i64>) -> Result<Response, AppError> {
    let found = db::run(&state.pool, move |conn| {
        let Some(app) = applications::get(conn, id)? else { return Ok(None) };
        let graph = crate::risk::graph(conn)?.0;
        let members = graph.application_members(id);
        let effective = graph.resolve(Level::Application, &id.to_string());
        Ok(Some(json!({
            "application": app,
            "effective": effective,
            "counts": applications::counts(&members),
            "links": applications::links(conn, id)?,
            "members": members,
        })))
    })
    .await?;
    Ok(match found {
        Some(v) => outcome(Ok(v), StatusCode::OK),
        None => not_found(),
    })
}

pub async fn api_create(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    headers: HeaderMap,
    method: Method,
    uri: Uri,
    Json(input): Json<Input>,
) -> Result<Response, AppError> {
    let req = Request::new(&state, user, &headers, &method, &uri);
    let actor = req.user.name.clone();
    let created = db::run(&state.pool, move |conn| Ok(applications::create(conn, &input, &actor))).await?;
    if let Ok(app) = &created {
        let detail = format!("application {} : créée ({})", app.name, applications::values_text(app));
        req.record(&state, StatusCode::CREATED, detail).await;
    }
    Ok(outcome(created, StatusCode::CREATED))
}

pub async fn api_update(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    headers: HeaderMap,
    method: Method,
    uri: Uri,
    Path(id): Path<i64>,
    Json(input): Json<Input>,
) -> Result<Response, AppError> {
    let req = Request::new(&state, user, &headers, &method, &uri);
    let actor = req.user.name.clone();
    let changed = db::run(&state.pool, move |conn| Ok(applications::update(conn, id, &input, &actor))).await?;
    Ok(match changed {
        Ok(None) => not_found(),
        Ok(Some((before, after))) => {
            req.record(&state, StatusCode::OK, applications::change_text(&before, &after)).await;
            outcome(Ok(after), StatusCode::OK)
        }
        Err(err) => outcome::<()>(Err(err), StatusCode::OK),
    })
}

pub async fn api_delete(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    headers: HeaderMap,
    method: Method,
    uri: Uri,
    Path(id): Path<i64>,
) -> Result<Response, AppError> {
    let req = Request::new(&state, user, &headers, &method, &uri);
    let deleted = db::run(&state.pool, move |conn| applications::delete(conn, id)).await?;
    Ok(match deleted {
        None => not_found(),
        Some((app, links)) => {
            let detail =
                format!("application {} : supprimée ({}, {links} lien(s))", app.name, applications::values_text(&app));
            req.record(&state, StatusCode::OK, detail).await;
            outcome(Ok(json!({ "id": app.id, "links": links })), StatusCode::OK)
        }
    })
}

#[derive(Deserialize)]
pub struct LinkBody {
    level: String,
    key: String,
}

pub async fn api_link(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    headers: HeaderMap,
    method: Method,
    uri: Uri,
    Path(id): Path<i64>,
    Json(body): Json<LinkBody>,
) -> Result<Response, AppError> {
    let req = Request::new(&state, user, &headers, &method, &uri);
    let actor = req.user.name.clone();
    let linked = db::run(&state.pool, move |conn| {
        let Some(app) = applications::get(conn, id)? else { return Ok(None) };
        Ok(Some((app.name, applications::link(conn, id, &body.level, &body.key, "manuel", &actor))))
    })
    .await?;
    Ok(match linked {
        None => not_found(),
        Some((name, Ok(linked))) => {
            req.record(&state, StatusCode::CREATED, format!("application {name} : {} ajouté", linked.link.text()))
                .await;
            outcome(Ok(linked), StatusCode::CREATED)
        }
        Some((_, Err(err))) => outcome::<()>(Err(err), StatusCode::OK),
    })
}

pub async fn api_unlink(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    headers: HeaderMap,
    method: Method,
    uri: Uri,
    Path((id, level, key)): Path<(i64, String, String)>,
) -> Result<Response, AppError> {
    let req = Request::new(&state, user, &headers, &method, &uri);
    let removed = db::run(&state.pool, move |conn| {
        let Some(app) = applications::get(conn, id)? else { return Ok(None) };
        Ok(Some((app.name, applications::unlink(conn, id, &level, &key))))
    })
    .await?;
    Ok(match removed {
        None => not_found(),
        Some((name, Ok(link))) => {
            req.record(&state, StatusCode::OK, format!("application {name} : {} retiré", link.text())).await;
            outcome(Ok(link), StatusCode::OK)
        }
        Some((_, Err(err))) => outcome::<()>(Err(err), StatusCode::OK),
    })
}

#[derive(Deserialize)]
pub struct CandidateQuery {
    #[serde(default)]
    level: String,
    #[serde(default)]
    q: String,
}

pub async fn api_candidates(
    State(state): State<AppState>,
    Query(query): Query<CandidateQuery>,
) -> Result<Response, AppError> {
    let found = db::run(&state.pool, move |conn| Ok(applications::candidates(conn, &query.level, &query.q))).await?;
    Ok(outcome(found, StatusCode::OK))
}
