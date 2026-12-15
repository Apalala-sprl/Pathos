//! JSON API (`/api/v1`). Same authentication as the pages; scripted clients
//! use `Authorization: Bearer <PATHOS_API_TOKEN>`.

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};
use chrono::Utc;
use serde::Deserialize;
use serde_json::json;

use crate::admin;
use crate::auth::CurrentUser;
use crate::aws::StaticKeys;
use crate::credentials::LoginError;
use crate::db;
use crate::queries;
use crate::scan::{self, Trigger};
use crate::settings::{self, ScanSettings};
use crate::sonar;
use crate::state::AppState;
use crate::views::{AppError, csv, download};

type ApiResult = Result<Response, AppError>;

fn error(status: StatusCode, message: impl Into<String>) -> Response {
    (status, Json(json!({ "error": message.into() }))).into_response()
}

/// Finding ids are CVE / GHSA / vendor ids: a short, plain charset.
fn valid_id(id: &str) -> bool {
    (1..=128).contains(&id.len()) && id.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ':'))
}

pub async fn cve_detail(State(state): State<AppState>, Path(cve): Path<String>) -> ApiResult {
    if !valid_id(&cve) {
        return Ok(error(StatusCode::BAD_REQUEST, "identifiant invalide"));
    }
    #[derive(serde::Serialize)]
    struct WithAssessment {
        #[serde(flatten)]
        detail: queries::CveDetail,
        assessment: crate::pretriage::Assessment,
    }
    let detail = db::run(&state.pool, move |conn| {
        let Some(mut detail) = queries::cve_detail(conn, &cve)? else { return Ok(None) };
        let assessment = crate::pretriage::of_detail(conn, &detail)?;
        // Element, effective values and score of each occurrence (023 FR-017).
        crate::risk::detail(conn, &mut detail)?;
        Ok(Some(WithAssessment { detail, assessment }))
    })
    .await?;
    Ok(match detail {
        Some(d) => Json(d).into_response(),
        None => error(StatusCode::NOT_FOUND, "CVE inconnue du scan courant"),
    })
}

/// Packages and linked SonarQube projects of a CVE, for the usage analysis.
struct UsageScope {
    packages: Vec<crate::usage::PackageInput>,
    /// (project key, project name, ECR repositories linked to it).
    projects: Vec<(String, String, Vec<String>)>,
}

fn usage_scope(conn: &db::sql::Connection, cve: &str) -> anyhow::Result<Option<UsageScope>> {
    let Some(detail) = queries::cve_detail(conn, cve)? else { return Ok(None) };
    let mut packages: Vec<crate::usage::PackageInput> = detail
        .packages
        .iter()
        .filter_map(|p| {
            Some(crate::usage::PackageInput {
                name: p.name.clone().filter(|n| !n.trim().is_empty())?,
                version: p.version.clone(),
                manager: p.package_manager.clone(),
            })
        })
        .collect();
    packages.sort();
    packages.dedup();
    let repos: std::collections::BTreeSet<&str> = detail.images.iter().map(|i| i.repo.as_str()).collect();
    let mut projects: Vec<(String, String, Vec<String>)> = Vec::new();
    for link in sonar::links(conn)?.into_iter().filter(|l| repos.contains(l.repository_name.as_str())) {
        match projects.iter_mut().find(|p| p.0 == link.project_key) {
            Some(p) => p.2.push(link.repository_name),
            None => projects.push((link.project_key, link.project_name, vec![link.repository_name])),
        }
    }
    Ok(Some(UsageScope { packages, projects }))
}

/// Where to read a linked project's code: `gitlab:<id>` keys on GitLab and
/// `gitea:<id>` on Gitea (default branch), the others on SonarQube.
pub(crate) async fn code_source(
    state: &AppState,
    key: &str,
    sonar_server: Option<&sonar::Server>,
    gitlab_server: Option<&crate::gitlab::Server>,
) -> anyhow::Result<crate::usage::CodeSource> {
    if let Some(id) = crate::gitlab::project_id(key) {
        let server = gitlab_server.ok_or_else(|| anyhow::anyhow!("GitLab n'est pas configuré"))?;
        let project = crate::gitlab::project(&state.http, server, id).await?;
        let branch = project.default_branch.ok_or_else(|| {
            anyhow::anyhow!("le projet GitLab {} n'a pas de branche par défaut", project.path_with_namespace)
        })?;
        Ok(crate::usage::CodeSource::Gitlab { server: server.clone(), id, branch, web_url: project.web_url })
    } else if let Some(id) = crate::gitea::project_id(key) {
        let server = stored_gitea(state).await?.ok_or_else(|| anyhow::anyhow!("Gitea n'est pas configuré"))?;
        let project = crate::gitea::project(&state.http, &server, id).await?;
        let branch = project
            .default_branch
            .filter(|b| !b.is_empty())
            .ok_or_else(|| anyhow::anyhow!("le dépôt Gitea {} n'a pas de branche par défaut", project.full_name))?;
        Ok(crate::usage::CodeSource::Gitea {
            server,
            id,
            full_name: project.full_name,
            branch,
            web_url: project.html_url,
        })
    } else {
        let server = sonar_server.ok_or_else(|| anyhow::anyhow!("SonarQube n'est pas configuré"))?;
        Ok(crate::usage::CodeSource::Sonar { server: server.clone(), project: key.to_owned() })
    }
}

// ── GitLab ───────────────────────────────────────────────────────────────

async fn stored_gitlab(state: &AppState) -> anyhow::Result<Option<crate::gitlab::Server>> {
    let secrets = state.secrets.clone();
    db::run(&state.pool, move |conn| crate::gitlab::load(conn, &secrets)).await
}

fn gitlab_failure(err: anyhow::Error) -> Response {
    let message = format!("{err:#}");
    tracing::warn!(error = %message, "appel GitLab en échec");
    error(StatusCode::BAD_GATEWAY, message)
}

pub async fn gitlab_summary(State(state): State<AppState>, Extension(user): Extension<CurrentUser>) -> ApiResult {
    if let Some(denied) = connectors_only(&user) {
        return Ok(denied);
    }
    Ok(Json(db::run(&state.pool, |conn| crate::gitlab::summary(conn)).await?).into_response())
}

#[derive(Deserialize)]
pub struct GitlabForm {
    url: String,
    /// Empty: keep the stored token.
    #[serde(default)]
    token: String,
    /// Accept a certificate that cannot be verified.
    #[serde(default)]
    insecure_tls: bool,
}

/// Validate against the server, then store (token sealed).
pub async fn put_gitlab(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(form): Json<GitlabForm>,
) -> ApiResult {
    if let Some(denied) = connectors_only(&user) {
        return Ok(denied);
    }
    let server = match crate::gitlab::prepare(&form.url, &form.token, form.insecure_tls, stored_gitlab(&state).await?) {
        Ok(server) => server,
        Err(err) => return Ok(error(StatusCode::UNPROCESSABLE_ENTITY, err.to_string())),
    };
    if server.insecure_tls {
        tracing::warn!(user = %user.name, url = %server.url, "GitLab : certificat du serveur non vérifié");
    }
    let identity = match crate::gitlab::validate(&state.http, &server).await {
        Ok(identity) => identity,
        Err(err) => {
            let message = format!("{err:#}");
            tracing::warn!(url = %server.url, error = %message, "connexion GitLab refusée");
            return Ok(error(StatusCode::UNPROCESSABLE_ENTITY, message));
        }
    };
    tracing::info!(
        user = %user.name, url = %server.url, version = %identity.version, compte = %identity.user,
        "connexion GitLab enregistrée"
    );
    let secrets = state.secrets.clone();
    let summary = db::run(&state.pool, move |conn| {
        crate::gitlab::store(conn, &secrets, &server, &identity)?;
        crate::gitlab::summary(conn)
    })
    .await?;
    Ok(Json(summary).into_response())
}

pub async fn test_gitlab(State(state): State<AppState>, Extension(user): Extension<CurrentUser>) -> ApiResult {
    if let Some(denied) = connectors_only(&user) {
        return Ok(denied);
    }
    let Some(server) = stored_gitlab(&state).await? else {
        return Ok(error(StatusCode::NOT_FOUND, "aucune connexion GitLab enregistrée"));
    };
    Ok(match crate::gitlab::validate(&state.http, &server).await {
        Ok(identity) => {
            let projects = crate::gitlab::projects(&state.http, &server).await.map(|p| p.len()).unwrap_or(0);
            Json(json!({ "version": identity.version, "user": identity.user, "projects": projects })).into_response()
        }
        Err(err) => gitlab_failure(err),
    })
}

pub async fn delete_gitlab(State(state): State<AppState>, Extension(user): Extension<CurrentUser>) -> ApiResult {
    if let Some(denied) = connectors_only(&user) {
        return Ok(denied);
    }
    db::run(&state.pool, |conn| crate::gitlab::delete(conn)).await?;
    tracing::info!(user = %user.name, "connexion GitLab effacée");
    Ok(StatusCode::NO_CONTENT.into_response())
}

/// Projects the stored token can read (any signed-in user: ids, names and paths only).
pub async fn gitlab_projects(State(state): State<AppState>) -> ApiResult {
    let Some(server) = stored_gitlab(&state).await? else {
        return Ok(error(StatusCode::NOT_FOUND, "GitLab n'est pas configuré"));
    };
    Ok(match crate::gitlab::projects(&state.http, &server).await {
        Ok(projects) => Json(projects).into_response(),
        Err(err) => gitlab_failure(err),
    })
}

// ── Gitea ────────────────────────────────────────────────────────────────

async fn stored_gitea(state: &AppState) -> anyhow::Result<Option<crate::gitea::Server>> {
    let secrets = state.secrets.clone();
    db::run(&state.pool, move |conn| crate::gitea::load(conn, &secrets)).await
}

fn gitea_failure(err: anyhow::Error) -> Response {
    let message = format!("{err:#}");
    tracing::warn!(error = %message, "appel Gitea en échec");
    error(StatusCode::BAD_GATEWAY, message)
}

pub async fn gitea_summary(State(state): State<AppState>, Extension(user): Extension<CurrentUser>) -> ApiResult {
    if let Some(denied) = connectors_only(&user) {
        return Ok(denied);
    }
    Ok(Json(db::run(&state.pool, |conn| crate::gitea::summary(conn)).await?).into_response())
}

/// Validate against the server, then store (token sealed). Same form as GitLab.
pub async fn put_gitea(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(form): Json<GitlabForm>,
) -> ApiResult {
    if let Some(denied) = connectors_only(&user) {
        return Ok(denied);
    }
    let server = match crate::gitea::prepare(&form.url, &form.token, form.insecure_tls, stored_gitea(&state).await?) {
        Ok(server) => server,
        Err(err) => return Ok(error(StatusCode::UNPROCESSABLE_ENTITY, err.to_string())),
    };
    if server.insecure_tls {
        tracing::warn!(user = %user.name, url = %server.url, "Gitea : certificat du serveur non vérifié");
    }
    let identity = match crate::gitea::validate(&state.http, &server).await {
        Ok(identity) => identity,
        Err(err) => {
            let message = format!("{err:#}");
            tracing::warn!(url = %server.url, error = %message, "connexion Gitea refusée");
            return Ok(error(StatusCode::UNPROCESSABLE_ENTITY, message));
        }
    };
    tracing::info!(
        user = %user.name, url = %server.url, version = %identity.version, compte = %identity.user,
        "connexion Gitea enregistrée"
    );
    let secrets = state.secrets.clone();
    let summary = db::run(&state.pool, move |conn| {
        crate::gitea::store(conn, &secrets, &server, &identity)?;
        crate::gitea::summary(conn)
    })
    .await?;
    Ok(Json(summary).into_response())
}

pub async fn test_gitea(State(state): State<AppState>, Extension(user): Extension<CurrentUser>) -> ApiResult {
    if let Some(denied) = connectors_only(&user) {
        return Ok(denied);
    }
    let Some(server) = stored_gitea(&state).await? else {
        return Ok(error(StatusCode::NOT_FOUND, "aucune connexion Gitea enregistrée"));
    };
    Ok(match crate::gitea::validate(&state.http, &server).await {
        Ok(identity) => {
            let projects = crate::gitea::projects(&state.http, &server).await.map(|p| p.len()).unwrap_or(0);
            Json(json!({ "version": identity.version, "user": identity.user, "projects": projects })).into_response()
        }
        Err(err) => gitea_failure(err),
    })
}

pub async fn delete_gitea(State(state): State<AppState>, Extension(user): Extension<CurrentUser>) -> ApiResult {
    if let Some(denied) = connectors_only(&user) {
        return Ok(denied);
    }
    db::run(&state.pool, |conn| crate::gitea::delete(conn)).await?;
    tracing::info!(user = %user.name, "connexion Gitea effacée");
    Ok(StatusCode::NO_CONTENT.into_response())
}

/// Repositories the stored token can read (any signed-in user: ids, names and paths only).
pub async fn gitea_projects(State(state): State<AppState>) -> ApiResult {
    let Some(server) = stored_gitea(&state).await? else {
        return Ok(error(StatusCode::NOT_FOUND, "Gitea n'est pas configuré"));
    };
    Ok(match crate::gitea::projects(&state.http, &server).await {
        Ok(projects) => Json(projects).into_response(),
        Err(err) => gitea_failure(err),
    })
}

// ── Microsoft Defender ───────────────────────────────────────────────────

async fn stored_defender(state: &AppState) -> anyhow::Result<Option<crate::defender::Settings>> {
    let secrets = state.secrets.clone();
    db::run(&state.pool, move |conn| crate::defender::load(conn, &secrets)).await
}

fn defender_endpoints(state: &AppState) -> crate::defender::Endpoints {
    crate::defender::Endpoints::new(state.config.defender_endpoint.as_deref())
}

fn defender_off(state: &AppState) -> Option<Response> {
    (!state.config.defender).then(|| {
        error(StatusCode::CONFLICT, "connecteur Microsoft désactivé sur cette instance (PATHOS_DEFENDER=false)")
    })
}

pub async fn defender_summary(State(state): State<AppState>, Extension(user): Extension<CurrentUser>) -> ApiResult {
    if let Some(denied) = connectors_only(&user) {
        return Ok(denied);
    }
    let off = !state.config.defender;
    Ok(Json(db::run(&state.pool, move |conn| crate::defender::summary(conn, off)).await?).into_response())
}

/// Entra ID must accept the application, then the connection is stored (secret sealed).
pub async fn put_defender(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(form): Json<crate::defender::Form>,
) -> ApiResult {
    if let Some(denied) = connectors_only(&user).or_else(|| defender_off(&state)) {
        return Ok(denied);
    }
    let settings = match crate::defender::prepare(form, stored_defender(&state).await?) {
        Ok(settings) => settings,
        Err(err) => return Ok(error(StatusCode::UNPROCESSABLE_ENTITY, err.to_string())),
    };
    if let Err(err) = crate::defender::check_login(&state.http, &defender_endpoints(&state), &settings).await {
        let message = format!("{err:#}");
        tracing::warn!(tenant = %settings.tenant_id, error = %message, "connexion Microsoft refusée");
        return Ok(error(StatusCode::UNPROCESSABLE_ENTITY, message));
    }
    tracing::info!(
        user = %user.name, tenant = %settings.tenant_id, machines = settings.machines, images = settings.images,
        "connexion Microsoft Defender enregistrée"
    );
    let secrets = state.secrets.clone();
    let name = user.name.clone();
    let summary = db::run(&state.pool, move |conn| {
        crate::defender::store(conn, &secrets, &settings, &name)?;
        // Scope changes apply to the known fleet at once (preview, counts); findings at the next sync.
        let fleet = crate::defender::known_machines(conn)?;
        crate::defender::remember_fleet(conn, &fleet, &settings.scope)?;
        crate::defender::summary(conn, false)
    })
    .await?;
    Ok(Json(summary).into_response())
}

pub async fn test_defender(State(state): State<AppState>, Extension(user): Extension<CurrentUser>) -> ApiResult {
    if let Some(denied) = connectors_only(&user).or_else(|| defender_off(&state)) {
        return Ok(denied);
    }
    let Some(settings) = stored_defender(&state).await? else {
        return Ok(error(StatusCode::NOT_FOUND, "aucune connexion Microsoft enregistrée"));
    };
    match crate::defender::test(&state.http, &defender_endpoints(&state), &settings).await {
        Ok(report) => {
            let fleet = report.fleet.clone();
            let scope = settings.scope.clone();
            db::run(&state.pool, move |conn| {
                crate::defender::remember_fleet(conn, &fleet, &scope)?;
                crate::defender::set_status(conn, "ok")
            })
            .await?;
            Ok(Json(report).into_response())
        }
        Err(err) => {
            let expired = err.downcast_ref::<crate::defender::SecretExpired>().is_some();
            let message = format!("{err:#}");
            tracing::warn!(error = %message, "test Microsoft en échec");
            db::run(&state.pool, move |conn| {
                crate::defender::set_status(conn, if expired { "secret_expired" } else { "error" })
            })
            .await?;
            Ok(error(StatusCode::BAD_GATEWAY, message))
        }
    }
}

#[derive(Deserialize)]
pub struct PreviewForm {
    #[serde(default)]
    scope: crate::defender::Scope,
}

/// Machines a scope keeps among those last read (test or sync).
pub async fn preview_defender(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(form): Json<PreviewForm>,
) -> ApiResult {
    if let Some(denied) = connectors_only(&user) {
        return Ok(denied);
    }
    let scope = match form.scope.clean() {
        Ok(scope) => scope,
        Err(err) => return Ok(error(StatusCode::UNPROCESSABLE_ENTITY, err.to_string())),
    };
    let fleet = db::run(&state.pool, |conn| crate::defender::known_machines(conn)).await?;
    Ok(Json(crate::defender::preview(&fleet, &scope)).into_response())
}

pub async fn sync_defender(State(state): State<AppState>, Extension(user): Extension<CurrentUser>) -> ApiResult {
    if let Some(denied) = connectors_only(&user) {
        return Ok(denied);
    }
    use crate::defender::Start;
    Ok(match crate::defender::start(&state, "manual").await? {
        Start::Started => {
            tracing::info!(user = %user.name, "synchronisation Microsoft Defender demandée");
            (StatusCode::ACCEPTED, Json(json!({ "started": true }))).into_response()
        }
        Start::Busy => error(StatusCode::CONFLICT, "une synchronisation est déjà en cours"),
        Start::Disabled => error(StatusCode::CONFLICT, "connecteur désactivé"),
        Start::Missing => error(StatusCode::NOT_FOUND, "aucune connexion Microsoft enregistrée"),
    })
}

pub async fn delete_defender(State(state): State<AppState>, Extension(user): Extension<CurrentUser>) -> ApiResult {
    if let Some(denied) = connectors_only(&user) {
        return Ok(denied);
    }
    db::run(&state.pool, |conn| crate::defender::delete(conn)).await?;
    tracing::info!(user = %user.name, "connexion Microsoft Defender effacée");
    Ok(StatusCode::NO_CONTENT.into_response())
}

/// Usage analyses of a CVE, with what a new run would cover.
pub async fn usage(State(state): State<AppState>, Path(cve): Path<String>) -> ApiResult {
    if !valid_id(&cve) {
        return Ok(error(StatusCode::BAD_REQUEST, "identifiant invalide"));
    }
    let cve_key = cve.clone();
    let found = db::run(&state.pool, move |conn| {
        let Some(scope) = usage_scope(conn, &cve)? else { return Ok(None) };
        let has_sonar = sonar::summary(conn)?.present;
        let configured = has_sonar || crate::gitlab::summary(conn)?.present || crate::gitea::summary(conn)?.present;
        let gate = has_sonar && crate::quality_gate::enabled(conn)?;
        Ok(Some((scope, crate::usage::analyses(conn, &cve)?, configured, gate)))
    })
    .await?;
    let Some((scope, analyses, configured, gate)) = found else {
        return Ok(error(StatusCode::NOT_FOUND, "CVE inconnue du scan courant"));
    };
    // Published vulnerable functions, only worth a lookup when there is code to search.
    let suggestion = if configured && !scope.projects.is_empty() {
        crate::advisories::suggestion(&state, &cve_key).await
    } else {
        None
    };
    let projects: Vec<_> = scope
        .projects
        .iter()
        .map(|(key, name, repos)| json!({ "key": key, "name": name, "repositories": repos }))
        .collect();
    Ok(Json(json!({
        "configured": configured,
        "quality_gate": gate,
        "packages": scope.packages,
        "projects": projects,
        "analyses": analyses,
        "suggestion": suggestion,
        "max_symbols": crate::usage::MAX_SYMBOLS,
    }))
    .into_response())
}

#[derive(Deserialize)]
pub struct UsageRequest {
    #[serde(default)]
    symbols: String,
    /// Read all the code again, ignoring the code index.
    #[serde(default)]
    refresh: bool,
}

/// Start the analysis of every SonarQube project linked to the CVE's images.
/// Runs in the background; the browser polls `GET …/usage`.
pub async fn start_usage(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(cve): Path<String>,
    Json(body): Json<UsageRequest>,
) -> ApiResult {
    if !valid_id(&cve) {
        return Ok(error(StatusCode::BAD_REQUEST, "identifiant invalide"));
    }
    let refresh = body.refresh;
    let symbols = match crate::usage::parse_symbols(&body.symbols) {
        Ok(s) => s,
        Err(msg) => return Ok(error(StatusCode::UNPROCESSABLE_ENTITY, msg)),
    };
    let (sonar_server, gitlab_server) = (stored_sonar(&state).await?, stored_gitlab(&state).await?);
    if sonar_server.is_none() && gitlab_server.is_none() && stored_gitea(&state).await?.is_none() {
        return Ok(error(StatusCode::NOT_FOUND, "ni SonarQube, ni GitLab, ni Gitea n'est configuré"));
    }
    let key = cve.clone();
    let Some(scope) = db::run(&state.pool, move |conn| usage_scope(conn, &key)).await? else {
        return Ok(error(StatusCode::NOT_FOUND, "CVE inconnue du scan courant"));
    };
    if scope.projects.is_empty() {
        return Ok(error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "aucun projet SonarQube n'est lié aux images touchées : ajoutez un lien dans Projets",
        ));
    }
    if scope.packages.is_empty() {
        return Ok(error(StatusCode::UNPROCESSABLE_ENTITY, "Inspector ne nomme aucun paquet pour cette vulnérabilité"));
    }
    let (key, projects, syms, by) = (
        cve.clone(),
        scope.projects.iter().map(|(k, n, _)| (k.clone(), n.clone())).collect::<Vec<_>>(),
        symbols.clone(),
        user.name.clone(),
    );
    let started = db::run(&state.pool, move |conn| crate::usage::start(conn, &key, &projects, &syms, &by)).await?;
    if !started {
        return Ok(error(StatusCode::CONFLICT, "une analyse est déjà en cours pour cette vulnérabilité"));
    }
    tracing::info!(user = %user.name, cve = %cve, projets = scope.projects.len(), "analyse d'usage lancée");
    let state = state.clone();
    crate::tenant::spawn(async move {
        for (project, _, _) in &scope.projects {
            let outcome = match code_source(&state, project, sonar_server.as_ref(), gitlab_server.as_ref()).await {
                Ok(source) => {
                    crate::usage::analyze_project(&state.http, &state.pool, &source, &scope.packages, &symbols, refresh)
                        .await
                }
                Err(err) => Err(err),
            };
            let outcome = outcome.map_err(|e| format!("{e:#}"));
            match &outcome {
                Ok(r) => {
                    tracing::info!(cve = %cve, project = %project, fichiers = r.files_read, "analyse d'usage terminée")
                }
                Err(e) => tracing::warn!(cve = %cve, project = %project, error = %e, "analyse d'usage en échec"),
            }
            let (key, project) = (cve.clone(), project.clone());
            if let Err(err) = db::run(&state.pool, move |conn| {
                crate::usage::finish(conn, &key, &project, &outcome)?;
                crate::pretriage::apply(conn, &key).map(|_| ())
            })
            .await
            {
                tracing::error!(error = %err, "enregistrement de l'analyse d'usage impossible");
            }
        }
    });
    Ok((StatusCode::ACCEPTED, Json(json!({ "started": true }))).into_response())
}

/// Archives (`.jar`, `.war`, `.ear`) of the CVE's images holding a
/// vulnerable Java package, and their binary analyses.
pub async fn binary(State(state): State<AppState>, Path(cve): Path<String>) -> ApiResult {
    if !valid_id(&cve) {
        return Ok(error(StatusCode::BAD_REQUEST, "identifiant invalide"));
    }
    let key = cve.clone();
    let found = db::run(&state.pool, move |conn| {
        if queries::cve_detail(conn, &key)?.is_none() {
            return Ok(None);
        }
        Ok(Some((crate::binary::targets(conn, &key)?, crate::binary::analyses(conn, &key)?)))
    })
    .await?;
    let Some((targets, analyses)) = found else {
        return Ok(error(StatusCode::NOT_FOUND, "CVE inconnue du scan courant"));
    };
    let suggestion = if targets.iter().any(|t| t.reason.is_none()) {
        crate::advisories::suggestion(&state, &cve).await
    } else {
        None
    };
    Ok(Json(json!({
        "targets": targets,
        "analyses": analyses,
        "suggestion": suggestion,
        "max_symbols": crate::usage::MAX_SYMBOLS,
    }))
    .into_response())
}

/// Download the layers holding the CVE's archives and read their classes.
/// Runs in the background; the browser polls `GET …/binary`.
pub async fn start_binary(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(cve): Path<String>,
    Json(body): Json<UsageRequest>,
) -> ApiResult {
    if !valid_id(&cve) {
        return Ok(error(StatusCode::BAD_REQUEST, "identifiant invalide"));
    }
    let symbols = match crate::usage::parse_symbols(&body.symbols) {
        Ok(s) => s,
        Err(msg) => return Ok(error(StatusCode::UNPROCESSABLE_ENTITY, msg)),
    };
    let key = cve.clone();
    let targets: Vec<crate::binary::Target> = db::run(&state.pool, move |conn| crate::binary::targets(conn, &key))
        .await?
        .into_iter()
        .filter(|t| t.reason.is_none())
        .collect();
    if targets.is_empty() {
        return Ok(error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "aucune archive analysable : Inspector ne situe pas cette vulnérabilité dans un .jar, .war ou .ear              d'une application",
        ));
    }
    let (key, list, syms, by) = (
        cve.clone(),
        targets.iter().map(|t| (t.key.clone(), t.label())).collect::<Vec<_>>(),
        symbols.clone(),
        user.name.clone(),
    );
    let started = db::run(&state.pool, move |conn| crate::binary::start(conn, &key, &list, &syms, &by)).await?;
    if !started {
        return Ok(error(StatusCode::CONFLICT, "une analyse des binaires est déjà en cours pour cette vulnérabilité"));
    }
    tracing::info!(user = %user.name, cve = %cve, archives = targets.len(), "analyse des binaires lancée");
    crate::tenant::spawn(crate::binary::run_all(state.clone(), cve, targets, symbols, body.refresh));
    Ok((StatusCode::ACCEPTED, Json(json!({ "started": true }))).into_response())
}

// ── layers (spec 001) ────────────────────────────────────────────────────

/// Read the ECR manifests of the current images and classify their layers,
/// in the background.
pub async fn refresh_image_layers(State(state): State<AppState>, Extension(user): Extension<CurrentUser>) -> ApiResult {
    if !crate::layers::try_start_refresh() {
        return Ok(error(StatusCode::CONFLICT, "une lecture des couches est déjà en cours"));
    }
    tracing::info!(user = %user.name, "lecture de l'origine des couches lancée");
    crate::tenant::spawn(async move {
        match crate::layers::refresh_origins(&state).await {
            Ok((n, problems)) => {
                tracing::info!(images = n, problemes = problems.len(), "origine des couches lue");
                for p in problems.iter().take(10) {
                    tracing::warn!(probleme = %p, "origine des couches");
                }
            }
            Err(err) => tracing::warn!(error = %format!("{err:#}"), "origine des couches non lue"),
        }
    });
    Ok((StatusCode::ACCEPTED, Json(json!({ "started": true }))).into_response())
}

#[derive(Deserialize)]
pub struct HashQuery {
    hash: String,
}

pub async fn image_layers(
    State(state): State<AppState>,
    axum::extract::Query(q): axum::extract::Query<HashQuery>,
) -> ApiResult {
    if !q.hash.starts_with("sha256:") || q.hash.len() > 80 {
        return Ok(error(StatusCode::BAD_REQUEST, "empreinte d'image invalide"));
    }
    let (read_at, layers) = db::run(&state.pool, move |conn| crate::layers::image_layers(conn, &q.hash)).await?;
    Ok(match read_at {
        Some(read_at) => Json(json!({ "read_at": read_at, "layers": layers })).into_response(),
        None => error(StatusCode::NOT_FOUND, "origine des couches jamais lue pour cette image"),
    })
}

pub async fn layer_rules(State(state): State<AppState>) -> ApiResult {
    let rules = db::run(&state.pool, |conn| crate::layers::Rules::load(conn)).await?;
    let conflicts = rules.conflicts();
    let out: Vec<_> = rules
        .0
        .iter()
        .map(|r| {
            let mut v = serde_json::to_value(r).unwrap_or_default();
            v["conflicts"] = json!(conflicts.get(&r.id).cloned().unwrap_or_default());
            v
        })
        .collect();
    Ok(Json(out).into_response())
}

#[derive(Deserialize)]
pub struct RuleForm {
    #[serde(default)]
    repository: String,
    #[serde(default)]
    path_prefix: String,
    #[serde(default)]
    package_manager: String,
    layer: String,
    #[serde(default)]
    note: String,
}

pub async fn add_layer_rule(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(form): Json<RuleForm>,
) -> ApiResult {
    if let Some(denied) = connectors_only(&user) {
        return Ok(denied);
    }
    let Some(layer) = crate::layers::Layer::parse(&form.layer).filter(|l| *l != crate::layers::Layer::Unknown) else {
        return Ok(error(StatusCode::UNPROCESSABLE_ENTITY, "couche invalide"));
    };
    let clip = |s: &str, n: usize| -> Option<String> {
        let t = s.trim();
        (!t.is_empty()).then(|| t.chars().take(n).collect())
    };
    let rule = crate::layers::NewRule {
        repository: clip(&form.repository, 256),
        path_prefix: crate::layers::normalize_prefix(&form.path_prefix.chars().take(512).collect::<String>()),
        package_manager: clip(&form.package_manager, 32).map(|m| m.to_ascii_uppercase()),
        layer,
        note: form.note.trim().chars().take(500).collect(),
    };
    let by = user.name.clone();
    match db::run(&state.pool, move |conn| crate::layers::add_rule(conn, &rule, &by)).await {
        Ok(id) => {
            tracing::info!(user = %user.name, id, "règle de couche ajoutée");
            Ok((StatusCode::CREATED, Json(json!({ "id": id }))).into_response())
        }
        Err(err) => Ok(error(StatusCode::UNPROCESSABLE_ENTITY, err.to_string())),
    }
}

pub async fn delete_layer_rule(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(id): Path<i64>,
) -> ApiResult {
    if let Some(denied) = connectors_only(&user) {
        return Ok(denied);
    }
    Ok(match db::run(&state.pool, move |conn| crate::layers::delete_rule(conn, id)).await {
        Ok(()) => {
            tracing::info!(user = %user.name, id, "règle de couche supprimée");
            StatusCode::NO_CONTENT.into_response()
        }
        Err(err) => error(StatusCode::NOT_FOUND, err.to_string()),
    })
}

#[derive(Deserialize)]
pub struct SuggestionQuery {
    repository: Option<String>,
}

/// Suggested image <-> project links: of one repository, or all proposed ones.
pub async fn link_suggestions(
    State(state): State<AppState>,
    axum::extract::Query(q): axum::extract::Query<SuggestionQuery>,
) -> ApiResult {
    let repo = q.repository.map(|r| r.trim().chars().take(256).collect::<String>()).filter(|r| !r.is_empty());
    let list = db::run(&state.pool, move |conn| crate::fingerprints::suggestions(conn, repo.as_deref())).await?;
    Ok(Json(list).into_response())
}

pub async fn link_suggestions_status(State(state): State<AppState>) -> ApiResult {
    let status = db::run(&state.pool, |conn| crate::fingerprints::status(conn)).await?;
    Ok(Json(status.unwrap_or_else(|| json!({ "running": false }))).into_response())
}

/// Read the manifests of the projects and score them against every image.
pub async fn refresh_link_suggestions(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResult {
    if !crate::fingerprints::try_start_refresh() {
        return Ok(error(StatusCode::CONFLICT, "un calcul des suggestions est déjà en cours"));
    }
    tracing::info!(user = %user.name, "calcul des suggestions de liens lancé");
    crate::tenant::spawn(crate::fingerprints::refresh(state.clone(), user.name.clone()));
    Ok((StatusCode::ACCEPTED, Json(json!({ "started": true }))).into_response())
}

#[derive(Deserialize)]
pub struct SuggestionDecision {
    repository: String,
    project_key: String,
    decision: String,
}

pub async fn decide_link_suggestion(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<SuggestionDecision>,
) -> ApiResult {
    let accept = match body.decision.as_str() {
        "accept" => true,
        "reject" => false,
        _ => return Ok(error(StatusCode::BAD_REQUEST, "décision invalide (accept ou reject)")),
    };
    let by = user.name.clone();
    let (repo, key) = (body.repository.clone(), body.project_key.clone());
    let found = db::run(&state.pool, move |conn| crate::fingerprints::decide(conn, &repo, &key, accept, &by)).await?;
    if !found {
        return Ok(error(StatusCode::NOT_FOUND, "suggestion inconnue"));
    }
    tracing::info!(
        user = %user.name, repository = %body.repository, project = %body.project_key, accepte = accept,
        "suggestion de lien décidée"
    );
    Ok(Json(json!({ "ok": true })).into_response())
}

/// Images of the current scan, with their CVE counts per severity and layer.
pub async fn images(State(state): State<AppState>) -> ApiResult {
    Ok(Json(db::run(&state.pool, |conn| queries::image_rows(conn)).await?).into_response())
}

/// CVEs of the current scan, with their risk score (023 FR-023).
pub async fn cves(State(state): State<AppState>) -> ApiResult {
    let rows = db::run(&state.pool, |conn| {
        let mut rows = queries::cve_rows(conn)?;
        queries::with_risk(conn, &mut rows)?;
        Ok(rows)
    })
    .await?;
    Ok(Json(rows).into_response())
}

pub async fn summary(State(state): State<AppState>) -> ApiResult {
    let (rows, images) =
        db::run(&state.pool, |conn| Ok((queries::cve_rows(conn)?, queries::image_rows(conn)?))).await?;
    Ok(Json(queries::summary(&rows, &images)).into_response())
}

#[derive(Deserialize)]
pub struct Decision {
    status: String,
    #[serde(default)]
    note: String,
}

pub async fn decide(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(cve): Path<String>,
    Json(decision): Json<Decision>,
) -> ApiResult {
    if !valid_id(&cve) {
        return Ok(error(StatusCode::BAD_REQUEST, "identifiant invalide"));
    }
    if !queries::TRIAGE_STATUSES.contains(&decision.status.as_str()) {
        return Ok(error(StatusCode::UNPROCESSABLE_ENTITY, "statut de triage inconnu"));
    }
    let note: String = decision.note.trim().to_owned();
    if note.chars().count() > 2000 {
        return Ok(error(StatusCode::UNPROCESSABLE_ENTITY, "note trop longue (2000 caractères max.)"));
    }
    let record =
        db::run(&state.pool, move |conn| queries::decide(conn, &cve, &decision.status, &note, &user.name)).await?;
    Ok(Json(record).into_response())
}

pub async fn undecide(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(cve): Path<String>,
) -> ApiResult {
    if !valid_id(&cve) {
        return Ok(error(StatusCode::BAD_REQUEST, "identifiant invalide"));
    }
    let id = cve.clone();
    let removed = db::run(&state.pool, move |conn| queries::undecide(conn, &id, &user.name)).await?;
    Ok(if removed {
        Json(json!({ "deleted": cve })).into_response()
    } else {
        error(StatusCode::NOT_FOUND, "aucune décision pour cette CVE")
    })
}

/// Every published fixed version of a CVE's packages (OSV, description).
pub async fn fixes(State(state): State<AppState>, Path(cve): Path<String>) -> ApiResult {
    if !valid_id(&cve) {
        return Ok(error(StatusCode::BAD_REQUEST, "identifiant invalide"));
    }
    match crate::fixes::fixes(&state, &cve).await? {
        Some(fixes) => Ok(Json(fixes).into_response()),
        None => Ok(error(StatusCode::NOT_FOUND, "CVE inconnue du scan courant")),
    }
}

/// Look the CVSS / EPSS of one CVE up again (ENISA, cve.org, FIRST).
pub async fn refresh_scores(State(state): State<AppState>, Path(cve): Path<String>) -> ApiResult {
    if !valid_id(&cve) || !cve.starts_with("CVE-") {
        return Ok(error(StatusCode::BAD_REQUEST, "seuls les identifiants CVE- sont publiés par ces sources"));
    }
    match crate::scores::refresh_one(&state, &cve).await {
        Ok(scores) => Ok(Json(json!({ "scores": scores })).into_response()),
        Err(err) => Ok(error(StatusCode::SERVICE_UNAVAILABLE, format!("{err:#}"))),
    }
}

pub async fn scores_status() -> ApiResult {
    Ok(Json(crate::scores::status()).into_response())
}

/// Look up the scores of every CVE of the current scan, in the background.
pub async fn start_scores_refresh(State(state): State<AppState>, Extension(user): Extension<CurrentUser>) -> ApiResult {
    if !state.config.advisory_lookup {
        return Ok(error(StatusCode::CONFLICT, "recherches externes désactivées (PATHOS_ADVISORY_LOOKUP=false)"));
    }
    if !crate::scores::start_refresh(&state, false, &user.name).await? {
        return Ok(error(StatusCode::CONFLICT, "une relecture des scores est déjà en cours"));
    }
    tracing::info!(user = %user.name, "relecture des scores demandée");
    Ok((StatusCode::ACCEPTED, Json(crate::scores::status())).into_response())
}

/// Most repositories one request may decide for.
const MAX_OCCURRENCES: usize = 500;

#[derive(Deserialize)]
pub struct OccurrenceDecision {
    repositories: Vec<String>,
    /// A triage status, or empty to apply the CVE's decision again.
    #[serde(default)]
    status: String,
    #[serde(default)]
    note: String,
}

/// Decide for some image repositories of a CVE at once (one per occurrence).
pub async fn decide_occurrences(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(cve): Path<String>,
    Json(body): Json<OccurrenceDecision>,
) -> ApiResult {
    if !valid_id(&cve) {
        return Ok(error(StatusCode::BAD_REQUEST, "identifiant invalide"));
    }
    if body.repositories.is_empty() || body.repositories.len() > MAX_OCCURRENCES {
        return Ok(error(StatusCode::UNPROCESSABLE_ENTITY, "sélectionnez de 1 à 500 dépôts"));
    }
    let status = match body.status.as_str() {
        "" => None,
        s if queries::TRIAGE_STATUSES.contains(&s) => Some(s.to_owned()),
        _ => return Ok(error(StatusCode::UNPROCESSABLE_ENTITY, "statut de triage inconnu")),
    };
    let note: String = body.note.trim().to_owned();
    if note.chars().count() > 2000 {
        return Ok(error(StatusCode::UNPROCESSABLE_ENTITY, "note trop longue (2000 caractères max.)"));
    }
    let (id, by) = (cve.clone(), user.name.clone());
    let outcome = db::run(&state.pool, move |conn| {
        queries::decide_occurrences(conn, &id, &body.repositories, status.as_deref(), &note, &by)
    })
    .await?;
    tracing::info!(user = %user.name, cve = %cve, depots = outcome.changed, statut_cve = ?outcome.cve_status, "décision par dépôt");
    Ok(Json(outcome).into_response())
}

pub async fn export_triage_csv(State(state): State<AppState>) -> ApiResult {
    let rows = db::run(&state.pool, |conn| queries::triage_rows(conn)).await?;
    let body = csv(
        &["cve", "repository", "status", "note", "decided_at", "changed_at", "changed_by"],
        rows.into_iter().map(|r| vec![r.cve, r.repository, r.status, r.note, r.decided_at, r.changed_at, r.changed_by]),
    );
    Ok(download(body, "text/csv; charset=utf-8", &format!("pathos-triage-{}.csv", Utc::now().format("%Y%m%d"))))
}

pub async fn export_triage_json(State(state): State<AppState>) -> ApiResult {
    let rows = db::run(&state.pool, |conn| queries::triage_rows(conn)).await?;
    Ok(download(
        serde_json::to_string_pretty(&rows)?,
        "application/json",
        &format!("pathos-triage-{}.json", Utc::now().format("%Y%m%d")),
    ))
}

pub async fn start_scan(State(state): State<AppState>, Extension(user): Extension<CurrentUser>) -> ApiResult {
    Ok(match scan::trigger(&state).await? {
        Trigger::Accepted(id) => {
            tracing::info!(scan_id = id, user = %user.name, "scan manuel");
            (StatusCode::ACCEPTED, Json(json!({ "status": "accepted", "scan_id": id }))).into_response()
        }
        Trigger::Busy => error(StatusCode::CONFLICT, "un scan est déjà en cours"),
    })
}

pub async fn get_settings(State(state): State<AppState>) -> ApiResult {
    let default_region = state.config.aws_region.clone();
    Ok(Json(db::run(&state.pool, move |conn| settings::load(conn, &default_region)).await?).into_response())
}

/// Region and scope of the next scans (manual and scheduled).
pub async fn put_settings(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<ScanSettings>,
) -> ApiResult {
    if !settings::valid_region(&body.region) {
        return Ok(error(StatusCode::BAD_REQUEST, "région AWS invalide"));
    }
    tracing::info!(user = %user.name, region = %body.region, scope = body.scope.as_str(), "paramètres de scan modifiés");
    let saved = body.clone();
    db::run(&state.pool, move |conn| settings::save(conn, &saved)).await?;
    Ok(Json(body).into_response())
}

pub async fn scans(State(state): State<AppState>) -> ApiResult {
    Ok(Json(db::run(&state.pool, |conn| queries::scan_history(conn, 50)).await?).into_response())
}

pub async fn sso_status(State(state): State<AppState>) -> ApiResult {
    let status = state.credentials.sso_status().await;
    let flow = state.credentials.flow_view().await;
    Ok(Json(json!({
        "configured": status.configured,
        "valid": status.valid,
        "refreshable": status.refreshable,
        "expires_at": status.expires_at,
        "flow": flow,
        "credentials": state.credentials.planned_origin().await,
    }))
    .into_response())
}

pub async fn sso_login(State(state): State<AppState>, Extension(user): Extension<CurrentUser>) -> ApiResult {
    if let Some(denied) = connectors_only(&user) {
        return Ok(denied);
    }
    Ok(match state.credentials.start_device_login().await {
        Ok(flow) => {
            tracing::info!(user = %user.name, "connexion SSO lancée");
            (StatusCode::ACCEPTED, Json(flow)).into_response()
        }
        Err(LoginError::AlreadyRunning) => error(StatusCode::CONFLICT, LoginError::AlreadyRunning.to_string()),
        Err(LoginError::NotConfigured) => error(StatusCode::NOT_FOUND, LoginError::NotConfigured.to_string()),
        Err(LoginError::Aws(msg)) => error(StatusCode::BAD_GATEWAY, msg),
    })
}

pub async fn sso_logout(State(state): State<AppState>, Extension(user): Extension<CurrentUser>) -> ApiResult {
    if let Some(denied) = connectors_only(&user) {
        return Ok(denied);
    }
    state.credentials.sso_logout().await?;
    tracing::info!(user = %user.name, "session SSO oubliée");
    Ok(StatusCode::NO_CONTENT.into_response())
}

#[derive(Deserialize)]
pub struct PastedKeys {
    access_key_id: String,
    secret_access_key: String,
    session_token: String,
}

pub async fn put_fallback(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(keys): Json<PastedKeys>,
) -> ApiResult {
    if let Some(denied) = connectors_only(&user) {
        return Ok(denied);
    }
    let (akid, secret, token) = (keys.access_key_id.trim(), keys.secret_access_key.trim(), keys.session_token.trim());
    let shape_ok = (16..=128).contains(&akid.len())
        && akid.chars().all(|c| c.is_ascii_alphanumeric())
        && (20..=256).contains(&secret.len())
        && (20..=8192).contains(&token.len());
    if !shape_ok {
        return Ok(error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "clés incomplètes : ID de clé, secret et session token sont requis (clés STS temporaires)",
        ));
    }
    let keys = StaticKeys {
        access_key_id: akid.to_owned(),
        secret_access_key: secret.to_owned(),
        session_token: token.to_owned(),
        expires_at: None,
    };
    Ok(match state.credentials.put_fallback(keys).await {
        Ok(summary) => {
            tracing::info!(user = %user.name, account = ?summary.account_id, "clés de secours enregistrées");
            Json(summary).into_response()
        }
        Err(msg) => {
            tracing::warn!(user = %user.name, error = %msg, "clés de secours refusées par AWS");
            error(StatusCode::UNPROCESSABLE_ENTITY, format!("clés refusées par AWS : {msg}"))
        }
    })
}

pub async fn get_fallback(State(state): State<AppState>) -> ApiResult {
    Ok(Json(state.credentials.fallback_summary().await?).into_response())
}

pub async fn delete_fallback(State(state): State<AppState>, Extension(user): Extension<CurrentUser>) -> ApiResult {
    if let Some(denied) = connectors_only(&user) {
        return Ok(denied);
    }
    state.credentials.delete_fallback().await?;
    tracing::info!(user = %user.name, "clés de secours effacées");
    Ok(StatusCode::NO_CONTENT.into_response())
}

// ── Administration ───────────────────────────────────────────────────────

/// Connector settings: the organisation's connectors right (write is
/// checked for modifying requests by the authentication layer).
fn connectors_only(user: &CurrentUser) -> Option<Response> {
    (!user.access.can(crate::tenant::Domain::Connectors, crate::tenant::READ))
        .then(|| error(StatusCode::FORBIDDEN, "réservé aux gestionnaires des connecteurs"))
}

fn admin_only(user: &CurrentUser) -> Option<Response> {
    (!user.admin).then(|| error(StatusCode::FORBIDDEN, "réservé aux administrateurs"))
}

/// Rule violations (duplicate name, last admin, weak password) are the
/// client's to fix: 422 with the message, not a 500.
fn admin_result(result: anyhow::Result<()>) -> Response {
    match result {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(err) => error(StatusCode::UNPROCESSABLE_ENTITY, err.to_string()),
    }
}

pub async fn admin_users(State(state): State<AppState>, Extension(user): Extension<CurrentUser>) -> ApiResult {
    if let Some(denied) = admin_only(&user) {
        return Ok(denied);
    }
    Ok(Json(db::run(&state.pool, |conn| admin::list_users(conn)).await?).into_response())
}

#[derive(Deserialize)]
pub struct NewUser {
    username: String,
    password: String,
    #[serde(default)]
    admin: bool,
}

pub async fn admin_create_user(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<NewUser>,
) -> ApiResult {
    if let Some(denied) = admin_only(&user) {
        return Ok(denied);
    }
    let name = body.username.trim().to_owned();
    tracing::info!(user = %user.name, target = %name, admin = body.admin, "création d'utilisateur");
    let result =
        db::run(&state.pool, move |conn| Ok(admin::create_user(conn, &name, &body.password, body.admin))).await?;
    Ok(admin_result(result))
}

#[derive(Deserialize)]
pub struct UserChange {
    admin: Option<bool>,
    password: Option<String>,
}

pub async fn admin_update_user(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(name): Path<String>,
    Json(body): Json<UserChange>,
) -> ApiResult {
    if let Some(denied) = admin_only(&user) {
        return Ok(denied);
    }
    tracing::info!(
        user = %user.name, target = %name, admin = ?body.admin, password = body.password.is_some(),
        "modification d'utilisateur"
    );
    let actor = user.name.clone();
    let result = db::run(&state.pool, move |conn| {
        Ok((|| {
            if let Some(password) = &body.password {
                admin::reset_password(conn, &name, password)?;
            }
            if let Some(flag) = body.admin {
                admin::set_admin(conn, &actor, &name, flag)?;
            }
            Ok(())
        })())
    })
    .await?;
    Ok(admin_result(result))
}

pub async fn admin_delete_user(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(name): Path<String>,
) -> ApiResult {
    if let Some(denied) = admin_only(&user) {
        return Ok(denied);
    }
    tracing::info!(user = %user.name, target = %name, "suppression d'utilisateur");
    let actor = user.name.clone();
    let result = db::run(&state.pool, move |conn| Ok(admin::delete_user(conn, &actor, &name))).await?;
    Ok(admin_result(result))
}

pub async fn admin_options(State(state): State<AppState>, Extension(user): Extension<CurrentUser>) -> ApiResult {
    if let Some(denied) = admin_only(&user) {
        return Ok(denied);
    }
    Ok(Json(db::run(&state.pool, |conn| admin::load_options(conn)).await?).into_response())
}

pub async fn admin_save_options(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<admin::Options>,
) -> ApiResult {
    if let Some(denied) = admin_only(&user) {
        return Ok(denied);
    }
    if body.auto_triage_threshold > 100 {
        return Ok(error(StatusCode::UNPROCESSABLE_ENTITY, "seuil de confiance entre 0 et 100 %"));
    }
    tracing::info!(
        user = %user.name, copilot = body.copilot, cvss_le_plus_haut = body.cvss_highest,
        seuil_pretraitement = body.auto_triage_threshold, quality_gate = body.quality_gate, "options générales modifiées"
    );
    let saved = body.clone();
    let changed = db::run(&state.pool, move |conn| {
        admin::save_options(conn, &saved)?;
        crate::pretriage::apply_all(conn)
    })
    .await?;
    if changed > 0 {
        tracing::info!(decisions = changed, "pré-traitement appliqué");
    }
    Ok(Json(body).into_response())
}

// ── SonarQube ────────────────────────────────────────────────────────────

pub async fn sonar_summary(State(state): State<AppState>, Extension(user): Extension<CurrentUser>) -> ApiResult {
    if let Some(denied) = connectors_only(&user) {
        return Ok(denied);
    }
    Ok(Json(db::run(&state.pool, |conn| sonar::summary(conn)).await?).into_response())
}

#[derive(Deserialize)]
pub struct SonarForm {
    url: String,
    #[serde(default)]
    organization: String,
    /// Empty: keep the stored token.
    #[serde(default)]
    token: String,
    /// Accept a certificate that cannot be verified.
    #[serde(default)]
    insecure_tls: bool,
}

async fn stored_sonar(state: &AppState) -> anyhow::Result<Option<sonar::Server>> {
    let secrets = state.secrets.clone();
    db::run(&state.pool, move |conn| sonar::load(conn, &secrets)).await
}

/// Validate against the server, then store (token sealed). Nothing is kept
/// when SonarQube refuses the URL or the token.
pub async fn put_sonar(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(form): Json<SonarForm>,
) -> ApiResult {
    if let Some(denied) = connectors_only(&user) {
        return Ok(denied);
    }
    let server = match sonar::prepare(
        &form.url,
        &form.organization,
        &form.token,
        form.insecure_tls,
        stored_sonar(&state).await?,
    ) {
        Ok(server) => server,
        Err(err) => return Ok(error(StatusCode::UNPROCESSABLE_ENTITY, err.to_string())),
    };
    if server.insecure_tls {
        tracing::warn!(user = %user.name, url = %server.url, "SonarQube : certificat du serveur non vérifié");
    }
    let version = match sonar::validate(&state.http, &server).await {
        Ok(version) => version,
        Err(err) => {
            let message = format!("{err:#}");
            tracing::warn!(url = %server.url, error = %message, "connexion SonarQube refusée");
            return Ok(error(StatusCode::UNPROCESSABLE_ENTITY, message));
        }
    };
    tracing::info!(user = %user.name, url = %server.url, version = %version, "connexion SonarQube enregistrée");
    let secrets = state.secrets.clone();
    let summary = db::run(&state.pool, move |conn| {
        sonar::store(conn, &secrets, &server, &version)?;
        sonar::summary(conn)
    })
    .await?;
    Ok(Json(summary).into_response())
}

pub async fn test_sonar(State(state): State<AppState>, Extension(user): Extension<CurrentUser>) -> ApiResult {
    if let Some(denied) = connectors_only(&user) {
        return Ok(denied);
    }
    let Some(server) = stored_sonar(&state).await? else {
        return Ok(error(StatusCode::NOT_FOUND, "aucune connexion SonarQube enregistrée"));
    };
    Ok(match sonar::validate(&state.http, &server).await {
        Ok(version) => {
            let projects = sonar::projects(&state.http, &server).await.map(|p| p.len()).unwrap_or(0);
            Json(json!({ "version": version, "projects": projects })).into_response()
        }
        Err(err) => sonar_failure(err),
    })
}

#[derive(Deserialize)]
pub struct NetworkCheck {
    #[serde(default)]
    targets: Vec<String>,
}

/// Proxy, DNS, TCP and HTTP checks from the container (administrators only:
/// it makes requests to addresses they choose; only status lines come back).
pub async fn network_check(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<NetworkCheck>,
) -> ApiResult {
    if let Some(denied) = admin_only(&user) {
        return Ok(denied);
    }
    let raw: Vec<String> = body.targets.into_iter().map(|t| t.trim().to_owned()).filter(|t| !t.is_empty()).collect();
    let raw = if raw.is_empty() {
        let urls = db::run(&state.pool, |conn| Ok(crate::code_urls(conn))).await?;
        crate::netcheck::default_targets(&state.config, &urls)
    } else {
        raw
    };
    if raw.len() > crate::netcheck::MAX_TARGETS {
        return Ok(error(
            StatusCode::UNPROCESSABLE_ENTITY,
            format!("{} cibles au maximum par test", crate::netcheck::MAX_TARGETS),
        ));
    }
    let mut targets = Vec::with_capacity(raw.len());
    for t in &raw {
        match crate::netcheck::parse_target(t) {
            Ok(url) => targets.push(url),
            Err(err) => return Ok(error(StatusCode::UNPROCESSABLE_ENTITY, err.to_string())),
        }
    }
    let report =
        crate::netcheck::run(state.config.extra_ca_file.as_deref(), Some(&state.config.database), targets).await;
    tracing::info!(user = %user.name, cibles = report.targets.len(), echecs = report.failures(), "test réseau");
    for line in crate::netcheck::render_text(&report).lines().filter(|l| l.contains("[KO]")) {
        tracing::warn!("test réseau {}", line.trim());
    }
    Ok(Json(report).into_response())
}

/// SonarQube unreachable or refusing the stored token: logged for the
/// diagnostic journal, 502 to the browser.
fn sonar_failure(err: anyhow::Error) -> Response {
    let message = format!("{err:#}");
    tracing::warn!(error = %message, "appel SonarQube en échec");
    error(StatusCode::BAD_GATEWAY, message)
}

pub async fn delete_sonar(State(state): State<AppState>, Extension(user): Extension<CurrentUser>) -> ApiResult {
    if let Some(denied) = connectors_only(&user) {
        return Ok(denied);
    }
    db::run(&state.pool, |conn| sonar::delete(conn)).await?;
    tracing::info!(user = %user.name, "connexion SonarQube effacée");
    Ok(StatusCode::NO_CONTENT.into_response())
}

/// Projects the stored token can browse (any signed-in user: keys and names only).
pub async fn sonar_projects(State(state): State<AppState>) -> ApiResult {
    let Some(server) = stored_sonar(&state).await? else {
        return Ok(error(StatusCode::NOT_FOUND, "SonarQube n'est pas configuré"));
    };
    Ok(match sonar::projects(&state.http, &server).await {
        Ok(projects) => Json(projects).into_response(),
        Err(err) => sonar_failure(err),
    })
}

pub async fn links(State(state): State<AppState>) -> ApiResult {
    Ok(Json(db::run(&state.pool, |conn| sonar::links(conn)).await?).into_response())
}

#[derive(Deserialize)]
pub struct NewLink {
    repository: String,
    project_key: String,
}

/// Link an ECR repository to a SonarQube project. Both must be known: the
/// repository to Pathos, the project to SonarQube (its name is taken there).
pub async fn add_link(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<NewLink>,
) -> ApiResult {
    let (repository, key) = (body.repository.trim().to_owned(), body.project_key.trim().to_owned());
    if !sonar::valid_project_key(&key) || repository.is_empty() || repository.len() > 256 {
        return Ok(error(StatusCode::BAD_REQUEST, "image ou projet invalide"));
    }
    let known = db::run(&state.pool, |conn| sonar::repositories(conn)).await?;
    if !known.contains(&repository) {
        return Ok(error(StatusCode::UNPROCESSABLE_ENTITY, "image inconnue du dernier scan"));
    }
    let project = if let Some(id) = crate::gitlab::project_id(&key) {
        let Some(server) = stored_gitlab(&state).await? else {
            return Ok(error(StatusCode::NOT_FOUND, "GitLab n'est pas configuré"));
        };
        match crate::gitlab::project(&state.http, &server, id).await {
            Ok(p) => Some(sonar::Project { key: key.clone(), name: p.path_with_namespace }),
            Err(err) if err.to_string().contains("404") => None,
            Err(err) => return Ok(gitlab_failure(err)),
        }
    } else if let Some(id) = crate::gitea::project_id(&key) {
        let Some(server) = stored_gitea(&state).await? else {
            return Ok(error(StatusCode::NOT_FOUND, "Gitea n'est pas configuré"));
        };
        match crate::gitea::project(&state.http, &server, id).await {
            Ok(p) => Some(sonar::Project { key: key.clone(), name: p.full_name }),
            Err(err) if err.to_string().contains("404") => None,
            Err(err) => return Ok(gitea_failure(err)),
        }
    } else {
        let Some(server) = stored_sonar(&state).await? else {
            return Ok(error(StatusCode::NOT_FOUND, "SonarQube n'est pas configuré"));
        };
        match sonar::projects(&state.http, &server).await {
            Ok(projects) => projects.into_iter().find(|p| p.key == key),
            Err(err) => return Ok(sonar_failure(err)),
        }
    };
    let Some(project) = project else {
        return Ok(error(StatusCode::UNPROCESSABLE_ENTITY, "projet introuvable ou non visible avec ce jeton"));
    };
    tracing::info!(user = %user.name, repository = %repository, project = %project.key, "lien image ↔ projet ajouté");
    let created = db::run(&state.pool, move |conn| sonar::add_link(conn, &repository, &project, &user.name)).await?;
    Ok(if created { StatusCode::CREATED.into_response() } else { error(StatusCode::CONFLICT, "ce lien existe déjà") })
}

pub async fn delete_link(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(id): Path<i64>,
) -> ApiResult {
    let removed = db::run(&state.pool, move |conn| sonar::delete_link(conn, id)).await?;
    Ok(match removed {
        Some(link) => {
            tracing::info!(
                user = %user.name, repository = %link.repository_name, project = %link.project_key,
                "lien image ↔ projet supprimé"
            );
            StatusCode::NO_CONTENT.into_response()
        }
        None => error(StatusCode::NOT_FOUND, "lien inconnu"),
    })
}

#[cfg(test)]
mod tests {
    #[test]
    fn ids() {
        assert!(super::valid_id("CVE-2024-12345"));
        assert!(super::valid_id("GHSA-xxxx-yyyy-zzzz"));
        assert!(!super::valid_id("../etc/passwd"));
        assert!(!super::valid_id("<script>"));
        assert!(!super::valid_id(""));
    }
}
