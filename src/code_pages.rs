//! Pages of the code browser (`/code…`). Logic lives in [`crate::code`].

use askama::Template;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{Html, IntoResponse};
use axum::{Extension, Json};
use serde::Deserialize;
use serde_json::json;

use crate::auth::CurrentUser;
use crate::code::{self, Criteria, Entry, FileResult, Project};
use crate::db;
use crate::state::AppState;
use crate::views::{AppError, Layout, PageResult, fmt_dt, layout, render};

fn enc(s: &str) -> String {
    url::form_urlencoded::byte_serialize(s.as_bytes()).collect()
}

pub fn tree_url(project: &str, path: &str) -> String {
    format!("/code/tree?project={}&path={}", enc(project), enc(path))
}

pub fn file_url(project: &str, path: &str) -> String {
    format!("/code/file?project={}&path={}", enc(project), enc(path))
}

pub fn raw_url(project: &str, path: &str) -> String {
    format!("/code/raw?project={}&path={}", enc(project), enc(path))
}

/// Cookie set by the « tout afficher comme du code » option of the code page.
pub const SOURCE_COOKIE: &str = "pathos_code_view";

fn source_only(headers: &HeaderMap) -> bool {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .any(|c| c.trim() == format!("{SOURCE_COOKIE}=source"))
}

/// Breadcrumb of a path: (label, tree URL), root first.
fn crumbs(project: &Project, path: &str) -> Vec<(String, String)> {
    let mut out = vec![(project.name.clone(), tree_url(&project.key, ""))];
    let mut acc = String::new();
    for part in path.split('/').filter(|p| !p.is_empty()) {
        if !acc.is_empty() {
            acc.push('/');
        }
        acc.push_str(part);
        out.push((part.to_owned(), tree_url(&project.key, &acc)));
    }
    out
}

/// Index state shown on the pages, and whether to poll.
pub struct IndexView {
    pub text: String,
    pub running: bool,
    pub error: Option<String>,
}

fn index_view(p: &Project) -> IndexView {
    let running = p.job.as_ref().is_some_and(|j| j.status == "running");
    let error = p.job.as_ref().filter(|j| j.status == "failed").and_then(|j| j.error.clone());
    let text = if running {
        "indexation en cours…".to_owned()
    } else if let Some(at) = &p.indexed_at {
        format!(
            "{} fichier(s), {} lisible(s) et indexé(s) · mis à jour le {} UTC",
            p.files,
            p.indexed_files,
            fmt_dt(Some(at))
        )
    } else {
        "pas encore indexé".to_owned()
    };
    IndexView { text, running, error }
}

pub struct ProjectRow {
    pub project: Project,
    pub index: IndexView,
    pub url: String,
}

#[derive(Template)]
#[template(path = "code.html")]
pub struct CodeHome {
    pub layout: Layout,
    pub projects: Vec<ProjectRow>,
    pub criteria: Criteria,
    pub any_running: bool,
    /// Only the projects linked to an image.
    pub linked_only: bool,
    pub source_only: bool,
    pub total: usize,
    pub linked: usize,
    pub catalog_at: String,
    pub catalog_errors: Vec<String>,
}

#[derive(Deserialize)]
pub struct HomeQuery {
    #[serde(default)]
    scope: String,
    #[serde(default)]
    refresh: String,
}

pub async fn home(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    headers: HeaderMap,
    Query(q): Query<HomeQuery>,
) -> PageResult {
    let refreshed_at = db::run(&state.pool, |conn| code::catalog_refreshed_at(conn)).await?;
    let catalog_errors = if !q.refresh.is_empty() || code::catalog_stale(refreshed_at.as_deref()) {
        code::refresh_catalog(&state).await.unwrap_or_else(|e| vec![format!("{e:#}")])
    } else {
        Vec::new()
    };
    let (projects, catalog_at) =
        db::run(&state.pool, |conn| Ok((code::projects(conn)?, code::catalog_refreshed_at(conn)?))).await?;
    let linked_only = q.scope == "linked";
    let total = projects.len();
    let linked = projects.iter().filter(|p| !p.repositories.is_empty()).count();
    let projects: Vec<ProjectRow> = projects
        .into_iter()
        .filter(|p| !linked_only || !p.repositories.is_empty())
        .map(|p| ProjectRow { index: index_view(&p), url: tree_url(&p.key, ""), project: p })
        .collect();
    render(&CodeHome {
        layout: layout(&state, &user, "Code", "code").await?,
        any_running: projects.iter().any(|p| p.index.running),
        projects,
        criteria: Criteria::default(),
        linked_only,
        source_only: source_only(&headers),
        total,
        linked,
        catalog_at: fmt_dt(catalog_at.as_deref()),
        catalog_errors,
    })
}

#[derive(Deserialize)]
pub struct Where {
    #[serde(default)]
    project: String,
    #[serde(default)]
    path: String,
}

pub struct EntryView {
    pub entry: Entry,
    pub url: String,
}

#[derive(Template)]
#[template(path = "code_tree.html")]
pub struct CodeTree {
    pub layout: Layout,
    pub project: Project,
    pub index: IndexView,
    pub crumbs: Vec<(String, String)>,
    pub parent: Option<String>,
    pub entries: Vec<EntryView>,
    pub readme_name: String,
    pub readme_html: String,
    pub readme_error: Option<String>,
    pub criteria: Criteria,
}

async fn project_or_404(state: &AppState, key: &str) -> Result<Option<Project>, AppError> {
    let k = key.to_owned();
    Ok(db::run(&state.pool, move |conn| code::project(conn, &k)).await?)
}

fn not_found(message: &'static str) -> PageResult {
    Ok((StatusCode::NOT_FOUND, Html(format!("<p>{message}</p>"))).into_response())
}

fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

pub async fn tree(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Query(q): Query<Where>,
) -> PageResult {
    let Some(project) = project_or_404(&state, &q.project).await? else {
        return not_found("Projet non lié à une image.");
    };
    let dir = code::normalize_dir(&q.path);
    let (key, d) = (project.key.clone(), dir.clone());
    let entries = db::run(&state.pool, move |conn| code::list_dir(conn, &key, &d)).await?;
    let (mut readme_name, mut readme_html, mut readme_error) = (String::new(), String::new(), None);
    if let Some(r) = code::readme(&entries) {
        readme_name = r.name.clone();
        match code::read_file(&state, &project.key, &r.path).await {
            Ok(Some((_, text))) => {
                let (key, base) = (project.key.clone(), dir.trim_end_matches('/').to_owned());
                let resolve = |rel: &str| file_or_tree(&key, &code::join_path(&base, rel), rel.ends_with('/'));
                readme_html = if r.name.to_ascii_lowercase().ends_with(".md")
                    || r.name.to_ascii_lowercase().ends_with(".markdown")
                {
                    code::render_markdown(&text, &resolve, &|rel| Some(raw_url(&key, &code::join_path(&base, rel))))
                } else {
                    format!("<pre class=\"readme-text\">{}</pre>", escape(&text))
                };
            }
            Ok(None) => {}
            Err(err) => readme_error = Some(format!("{err:#}")),
        }
    }
    let trimmed = dir.trim_end_matches('/');
    let parent = (!trimmed.is_empty())
        .then(|| tree_url(&project.key, trimmed.rsplit_once('/').map(|(p, _)| p).unwrap_or_default()));
    let entries = entries
        .into_iter()
        .map(|e| EntryView {
            url: if e.is_dir { tree_url(&project.key, &e.path) } else { file_url(&project.key, &e.path) },
            entry: e,
        })
        .collect();
    let criteria = Criteria { project: project.key.clone(), path: trimmed.to_owned(), ..Default::default() };
    render(&CodeTree {
        layout: layout(&state, &user, &format!("{} · Code", project.name), "code").await?,
        index: index_view(&project),
        crumbs: crumbs(&project, trimmed),
        parent,
        entries,
        readme_name,
        readme_html,
        readme_error,
        criteria,
        project,
    })
}

/// In-repository link of a README: a folder (`docs/`) or a file.
fn file_or_tree(project: &str, path: &str, dir: bool) -> String {
    if dir { tree_url(project, path) } else { file_url(project, path) }
}

pub struct LineView {
    pub n: usize,
    pub text: String,
}

#[derive(Template)]
#[template(path = "code_file.html")]
pub struct CodeFile {
    pub layout: Layout,
    pub project: Project,
    pub crumbs: Vec<(String, String)>,
    pub path: String,
    /// `code`, `markdown`, `image`, `video`, `audio` or `pdf`.
    pub kind: &'static str,
    pub lines: Vec<LineView>,
    pub html: String,
    pub raw: String,
    /// Link to the other view (rendered ⇄ code), when the file has a rendered one.
    pub toggle: Option<(&'static str, String)>,
    pub error: Option<String>,
    pub external: Option<String>,
    pub tree: String,
}

#[derive(Deserialize)]
pub struct FileQuery {
    #[serde(default)]
    project: String,
    #[serde(default)]
    path: String,
    /// `source` or `rendered`: overrides the code page option for this file.
    #[serde(default)]
    view: String,
}

pub async fn file(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    headers: HeaderMap,
    Query(q): Query<FileQuery>,
) -> PageResult {
    let Some(project) = project_or_404(&state, &q.project).await? else {
        return not_found("Projet inconnu.");
    };
    let path = q.path.trim_matches('/').to_owned();
    let rendered_kind = code::view_kind(&path);
    let rendered = match q.view.as_str() {
        "source" => false,
        "rendered" => true,
        _ => !source_only(&headers),
    };
    let kind = if rendered { rendered_kind } else { "code" };
    let base = file_url(&project.key, &path);
    let toggle = (rendered_kind != "code").then(|| {
        if rendered {
            ("Voir le code", format!("{base}&view=source"))
        } else {
            ("Voir le rendu", format!("{base}&view=rendered"))
        }
    });
    let dir = path.rsplit_once('/').map(|(d, _)| d).unwrap_or_default().to_owned();
    let (mut lines, mut html, mut error, mut external) = (Vec::new(), String::new(), None, None);
    if matches!(kind, "code" | "markdown") {
        match code::read_file(&state, &project.key, &path).await {
            Ok(Some((file_key, text))) => {
                if kind == "markdown" {
                    let key = project.key.clone();
                    let resolve = |rel: &str| file_or_tree(&key, &code::join_path(&dir, rel), rel.ends_with('/'));
                    html =
                        code::render_markdown(&text, &resolve, &|rel| Some(raw_url(&key, &code::join_path(&dir, rel))));
                } else {
                    lines = text.lines().enumerate().map(|(i, l)| LineView { n: i + 1, text: l.to_owned() }).collect();
                }
                external = code::external_url(&state, &project.key, &file_key, &path).await;
            }
            Ok(None) => error = Some("Fichier absent de l'index de ce projet : mettez l'index à jour.".to_owned()),
            Err(err) => error = Some(format!("{err:#}")),
        }
    } else {
        let (k, p) = (project.key.clone(), path.clone());
        match db::run(&state.pool, move |conn| code::file(conn, &k, &p)).await? {
            Some((file_key, _)) => external = code::external_url(&state, &project.key, &file_key, &path).await,
            None => error = Some("Fichier absent de l'index de ce projet : mettez l'index à jour.".to_owned()),
        }
    }
    render(&CodeFile {
        layout: layout(&state, &user, &format!("{path} · Code"), "code").await?,
        crumbs: crumbs(&project, &path),
        tree: tree_url(&project.key, &dir),
        raw: raw_url(&project.key, &path),
        kind,
        toggle,
        path,
        lines,
        html,
        error,
        external,
        project,
    })
}

/// `GET /code/raw`: an image, PDF, video or sound of a repository, served with its media
/// type under a policy that runs nothing (SVG included). Other files are not served.
pub async fn raw(State(state): State<AppState>, Query(q): Query<Where>) -> Result<axum::response::Response, AppError> {
    let path = q.path.trim_matches('/').to_owned();
    let (Some(mime), Some(project)) = (code::media_type(&path), project_or_404(&state, &q.project).await?) else {
        return Ok(StatusCode::NOT_FOUND.into_response());
    };
    let bytes = match code::read_bytes(&state, &project.key, &path).await {
        Ok(Some(b)) => b,
        Ok(None) => return Ok(StatusCode::NOT_FOUND.into_response()),
        Err(err) => return Ok((StatusCode::BAD_GATEWAY, format!("{err:#}")).into_response()),
    };
    let mut resp = bytes.into_response();
    let h = resp.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static(mime));
    h.insert(header::CONTENT_DISPOSITION, HeaderValue::from_static("inline"));
    Ok(resp)
}

#[derive(Deserialize)]
pub struct SearchQuery {
    #[serde(default)]
    project: String,
    #[serde(default)]
    text: String,
    #[serde(default)]
    case: Option<String>,
    #[serde(default)]
    path: String,
    #[serde(default)]
    ext: String,
    #[serde(default)]
    import: String,
    #[serde(default)]
    call: String,
}

pub struct ResultView {
    pub result: FileResult,
    pub project_name: String,
    pub url: String,
}

#[derive(Template)]
#[template(path = "code_search.html")]
pub struct CodeSearch {
    pub layout: Layout,
    pub criteria: Criteria,
    pub projects: Vec<Project>,
    pub results: Vec<ResultView>,
    pub truncated: bool,
    pub searched: bool,
}

pub async fn search(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Query(q): Query<SearchQuery>,
) -> PageResult {
    let clip = |s: String| s.chars().take(200).collect::<String>();
    let criteria = Criteria {
        project: clip(q.project),
        text: clip(q.text),
        case: q.case.is_some(),
        path: clip(q.path),
        ext: clip(q.ext),
        import: clip(q.import),
        call: clip(q.call),
    };
    let c = criteria.clone();
    let (projects, found) = db::run(&state.pool, move |conn| {
        let projects = code::projects(conn)?;
        let found = if c.is_empty() { None } else { Some(code::search(conn, &c)?) };
        Ok((projects, found))
    })
    .await?;
    let searched = found.is_some();
    let (results, truncated) = found.unwrap_or_default();
    let results = results
        .into_iter()
        .map(|r| ResultView {
            project_name: projects
                .iter()
                .find(|p| p.key == r.project_key)
                .map_or_else(|| r.project_key.clone(), |p| p.name.clone()),
            url: file_url(&r.project_key, &r.path),
            result: r,
        })
        .collect();
    render(&CodeSearch {
        layout: layout(&state, &user, "Recherche · Code", "code").await?,
        criteria,
        projects,
        results,
        truncated,
        searched,
    })
}

#[derive(Deserialize)]
pub struct IndexRequest {
    project: String,
    #[serde(default)]
    force: bool,
}

/// Refresh the code index of a project in the background.
pub async fn start_index(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<IndexRequest>,
) -> Result<axum::response::Response, AppError> {
    if project_or_404(&state, &body.project).await?.is_none() {
        return Ok((StatusCode::NOT_FOUND, Json(json!({ "error": "projet inconnu des connecteurs" }))).into_response());
    }
    let started = code::start_index(&state, &body.project, body.force, &user.name).await?;
    Ok(if started {
        tracing::info!(user = %user.name, project = %body.project, complet = body.force, "indexation du code lancée");
        (StatusCode::ACCEPTED, Json(json!({ "started": true }))).into_response()
    } else {
        (StatusCode::CONFLICT, Json(json!({ "error": "une indexation est déjà en cours pour ce projet" })))
            .into_response()
    })
}
