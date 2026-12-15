//! Vulnerability providers (spec 018): a source is described by a YAML
//! descriptor (address, batched query, where the results and identifiers
//! are, optional detail call, mapping of the fields), so that adding one
//! needs no new Pathos. OSV.dev is provided. Each organisation chooses its
//! sources; advisories are public and cached for everyone.

use std::collections::BTreeMap;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::db::{sql::Connection, sql::OptionalExtension, sql::params};

/// Descriptors shipped with Pathos.
pub const PROVIDED: &[&str] = &[include_str!("../providers/osv.yaml")];
/// Components checked in one request to Pathos, at most.
pub const MAX_COMPONENTS: usize = 1000;
/// Advisories are read again after this delay.
const CACHE_HOURS: i64 = 48;
/// Largest response accepted from a source.
const MAX_BODY: usize = 5 * 1024 * 1024;

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Call {
    #[serde(default = "get")]
    pub method: String,
    pub path: String,
}

fn get() -> String {
    "GET".into()
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Query {
    #[serde(default = "post")]
    pub method: String,
    pub path: String,
    #[serde(default = "batch")]
    pub batch: usize,
    /// Body key holding the items.
    pub wrap: String,
    /// One item per component; `{purl}` and `{version}` are replaced.
    pub item: Value,
    /// Item for a component known by ecosystem and name (OS packages):
    /// `{ecosystem}`, `{name}`, `{version}`. Without it, such components are not asked.
    #[serde(default)]
    pub item_ecosystem: Option<Value>,
    /// Array of results, aligned with the items.
    pub results: String,
    /// Advisory identifiers within one result.
    pub ids: String,
}

fn post() -> String {
    "POST".into()
}

fn batch() -> usize {
    100
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct Fields {
    #[serde(default)]
    pub aliases: String,
    #[serde(default)]
    pub summary: String,
    #[serde(default)]
    pub severity: String,
    #[serde(default)]
    pub score: String,
    #[serde(default)]
    pub fixed: String,
    #[serde(default)]
    pub published: String,
    #[serde(default)]
    pub modified: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Descriptor {
    pub id: String,
    pub name: String,
    pub base_url: String,
    pub query: Query,
    #[serde(default)]
    pub detail: Option<Call>,
    #[serde(default)]
    pub fields: Fields,
}

/// Parse and check a descriptor (FR-003).
pub fn parse(yaml: &str) -> Result<Descriptor> {
    if yaml.len() > 64 * 1024 {
        bail!("descripteur trop long (64 Ko au plus)");
    }
    let d: Descriptor = serde_norway::from_str(yaml).context("descripteur YAML illisible")?;
    let id_ok = d.id.len() >= 2
        && d.id.len() <= 40
        && d.id.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    if !id_ok {
        bail!("id : 2 à 40 caractères, minuscules, chiffres et tirets");
    }
    if d.name.trim().is_empty() || d.name.len() > 80 {
        bail!("name : 1 à 80 caractères");
    }
    https(&d.base_url)?;
    for (what, call) in
        [("query", Some((&d.query.method, &d.query.path))), ("detail", d.detail.as_ref().map(|c| (&c.method, &c.path)))]
    {
        if let Some((method, path)) = call {
            if !matches!(method.as_str(), "GET" | "POST") {
                bail!("{what}.method : GET ou POST");
            }
            if !path.starts_with('/') {
                bail!("{what}.path doit commencer par /");
            }
        }
    }
    if d.query.batch == 0 || d.query.batch > 1000 {
        bail!("query.batch : 1 à 1000");
    }
    if d.query.wrap.is_empty() || d.query.results.is_empty() || d.query.ids.is_empty() {
        bail!("query.wrap, query.results et query.ids sont requis");
    }
    if !d.query.item.to_string().contains("{purl}") {
        bail!("query.item doit utiliser {{purl}}");
    }
    Ok(d)
}

fn https(url: &str) -> Result<()> {
    let parsed = url::Url::parse(url).context("adresse invalide")?;
    if parsed.scheme() != "https" || parsed.host_str().is_none() {
        bail!("adresse https:// requise : {url}");
    }
    Ok(())
}

// ── Paths ────────────────────────────────────────────────────────────────

/// Values at `path`: `a.b` (fields), `a[]` (every element), `a[k=v]`
/// (elements whose `k` is `v`). Missing parts give nothing.
pub fn extract<'a>(value: &'a Value, path: &str) -> Vec<&'a Value> {
    let mut current = vec![value];
    if path.is_empty() {
        return current;
    }
    for part in path.split('.') {
        let (name, selector) = match part.find('[') {
            Some(i) if part.ends_with(']') => (&part[..i], Some(&part[i + 1..part.len() - 1])),
            _ => (part, None),
        };
        let mut next = Vec::new();
        for v in current {
            let field = if name.is_empty() { Some(v) } else { v.get(name) };
            let Some(field) = field else { continue };
            match selector {
                None => next.push(field),
                Some(sel) => {
                    let Some(items) = field.as_array() else { continue };
                    match sel.split_once('=') {
                        None => next.extend(items.iter()),
                        Some((k, want)) => {
                            next.extend(items.iter().filter(|i| i.get(k).and_then(Value::as_str) == Some(want)))
                        }
                    }
                }
            }
        }
        current = next;
    }
    current
}

fn texts(value: &Value, path: &str) -> Vec<String> {
    if path.is_empty() {
        return Vec::new();
    }
    let mut out: Vec<String> = extract(value, path)
        .into_iter()
        .filter_map(|v| match v {
            Value::String(s) => Some(s.clone()),
            Value::Number(n) => Some(n.to_string()),
            _ => None,
        })
        .collect();
    // Unique, first occurrence kept (OSV repeats a fixed version per range).
    let mut seen = std::collections::BTreeSet::new();
    out.retain(|v| seen.insert(v.clone()));
    out
}

fn text(value: &Value, path: &str) -> Option<String> {
    texts(value, path).into_iter().next()
}

// ── Components and advisories ────────────────────────────────────────────

#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
pub struct Component {
    #[serde(default)]
    pub purl: String,
    #[serde(default)]
    pub version: String,
    /// OS packages: OSV ecosystem (`Debian:12`) and package name, instead of a purl.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ecosystem: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub name: String,
}

impl Component {
    /// Package URL without version, and the version (from the field or the purl).
    pub fn split(&self) -> (String, String) {
        let base = self.purl.split(['?', '#']).next().unwrap_or_default();
        match base.rsplit_once('@') {
            // `@` of a scoped npm name (`pkg:npm/%40scope/x`) is encoded, so this is the version.
            Some((name, v)) if !name.ends_with('/') => {
                let version = if self.version.is_empty() { v.to_owned() } else { self.version.clone() };
                (name.to_owned(), version)
            }
            _ => (base.to_owned(), self.version.clone()),
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, PartialEq)]
pub struct Advisory {
    pub id: String,
    pub provider: String,
    pub aliases: Vec<String>,
    pub summary: Option<String>,
    pub severity: Option<String>,
    pub score: Option<String>,
    pub fixed: Vec<String>,
    pub published: Option<String>,
    pub modified: Option<String>,
}

impl Advisory {
    pub fn from_json(d: &Descriptor, id: &str, body: &Value) -> Self {
        let f = &d.fields;
        Advisory {
            id: id.to_owned(),
            provider: d.id.clone(),
            aliases: texts(body, &f.aliases),
            summary: text(body, &f.summary),
            severity: text(body, &f.severity),
            score: text(body, &f.score),
            fixed: texts(body, &f.fixed),
            published: text(body, &f.published),
            modified: text(body, &f.modified),
        }
    }

    /// CVE identifier, from the id or the aliases.
    pub fn cve(&self) -> Option<&str> {
        std::iter::once(&self.id).chain(&self.aliases).map(String::as_str).find(|a| a.starts_with("CVE-"))
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct Match {
    pub component: Component,
    pub advisories: Vec<Advisory>,
}

/// Body of a batched query.
pub fn query_body(d: &Descriptor, batch: &[Component]) -> Value {
    let items: Vec<Value> = batch
        .iter()
        .map(|c| {
            // Values go through JSON escaping, so a purl cannot break the template.
            let esc = |s: &str| serde_json::to_string(s).unwrap_or_default().trim_matches('"').to_owned();
            match (&d.query.item_ecosystem, c.ecosystem.is_empty()) {
                (Some(template), false) => serde_json::from_str(
                    &template
                        .to_string()
                        .replace("{ecosystem}", &esc(&c.ecosystem))
                        .replace("{name}", &esc(&c.name))
                        .replace("{version}", &esc(&c.version)),
                ),
                _ => {
                    let (purl, version) = c.split();
                    serde_json::from_str(
                        &d.query.item.to_string().replace("{purl}", &esc(&purl)).replace("{version}", &esc(&version)),
                    )
                }
            }
            .unwrap_or(Value::Null)
        })
        .collect();
    serde_json::json!({ d.query.wrap.clone(): items })
}

/// Advisory identifiers per component, from a query response.
pub fn ids_per_component(d: &Descriptor, response: &Value, count: usize) -> Vec<Vec<String>> {
    let results: Vec<&Value> = extract(response, &d.query.results)
        .into_iter()
        .flat_map(|r| match r {
            Value::Array(items) => items.iter().collect::<Vec<_>>(),
            other => vec![other],
        })
        .collect();
    (0..count).map(|i| results.get(i).map(|r| texts(r, &d.query.ids)).unwrap_or_default()).collect()
}

// ── Organisation choices, descriptors ────────────────────────────────────

pub struct Source {
    pub descriptor: Descriptor,
    pub provided: bool,
    pub enabled: bool,
    pub mirror: Option<String>,
}

pub fn descriptors(conn: &Connection) -> Result<Vec<(Descriptor, bool)>> {
    let mut out: Vec<(Descriptor, bool)> =
        PROVIDED.iter().map(|y| (parse(y).expect("descripteur fourni"), true)).collect();
    let mut stmt = conn.prepare("SELECT descriptor FROM vuln_providers ORDER BY id")?;
    for yaml in stmt.query_map([], |r| r.get::<_, String>(0))? {
        match parse(&yaml?) {
            Ok(d) if !out.iter().any(|(o, _)| o.id == d.id) => out.push((d, false)),
            Ok(_) => {}
            Err(err) => tracing::warn!(error = %format!("{err:#}"), "descripteur de source illisible"),
        }
    }
    Ok(out)
}

/// Sources of the current organisation (provided ones are on by default).
pub fn sources(conn: &Connection) -> Result<Vec<Source>> {
    let mut stmt = conn.prepare("SELECT provider, enabled, mirror FROM org_providers")?;
    let choices: BTreeMap<String, (bool, Option<String>)> = stmt
        .query_map([], |r| Ok((r.get::<_, String>(0)?, (r.get::<_, i64>(1)? != 0, r.get(2)?))))?
        .collect::<Result<_, _>>()?;
    Ok(descriptors(conn)?
        .into_iter()
        .map(|(d, provided)| {
            let (enabled, mirror) = choices.get(&d.id).cloned().unwrap_or((provided, None));
            Source { descriptor: d, provided, enabled, mirror }
        })
        .collect())
}

pub fn choose(conn: &Connection, provider: &str, enabled: bool, mirror: Option<&str>) -> Result<()> {
    if let Some(m) = mirror {
        https(m)?;
    }
    if !descriptors(conn)?.iter().any(|(d, _)| d.id == provider) {
        bail!("source inconnue : {provider}");
    }
    conn.execute(
        "INSERT INTO org_providers (provider, enabled, mirror) VALUES (?1, ?2, ?3)
         ON CONFLICT (org_id, provider) DO UPDATE SET enabled = excluded.enabled, mirror = excluded.mirror",
        params![provider, enabled as i64, mirror],
    )?;
    Ok(())
}

pub fn add_descriptor(conn: &Connection, yaml: &str, by: &str) -> Result<String> {
    let d = parse(yaml)?;
    if PROVIDED.iter().any(|p| parse(p).is_ok_and(|o| o.id == d.id)) {
        bail!("« {} » est une source fournie", d.id);
    }
    conn.execute(
        "INSERT INTO vuln_providers (id, descriptor, added_at, added_by) VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT (id) DO UPDATE SET descriptor = excluded.descriptor, added_at = excluded.added_at, added_by = excluded.added_by",
        params![d.id, yaml, crate::db::now(), by],
    )?;
    Ok(d.id)
}

pub fn remove_descriptor(conn: &Connection, id: &str) -> Result<()> {
    if conn.execute("DELETE FROM vuln_providers WHERE id = ?1", [id])? == 0 {
        bail!("source ajoutée inconnue : {id}");
    }
    Ok(())
}

fn cached(conn: &Connection, provider: &str, id: &str) -> Result<Option<Value>> {
    let limit = (chrono::Utc::now() - chrono::Duration::hours(CACHE_HOURS)).to_rfc3339();
    let body: Option<String> = conn
        .query_row(
            "SELECT body FROM advisories_cache WHERE provider = ?1 AND id = ?2 AND fetched_at > ?3",
            params![provider, id, limit],
            |r| r.get(0),
        )
        .optional()?;
    Ok(body.and_then(|b| serde_json::from_str(&b).ok()))
}

fn store(conn: &Connection, provider: &str, id: &str, body: &Value) -> Result<()> {
    conn.execute(
        "INSERT INTO advisories_cache (provider, id, body, fetched_at) VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT (provider, id) DO UPDATE SET body = excluded.body, fetched_at = excluded.fetched_at",
        params![provider, id, body.to_string(), chrono::Utc::now().to_rfc3339()],
    )?;
    Ok(())
}

// ── Calls ────────────────────────────────────────────────────────────────

async fn call(http: &reqwest::Client, base: &str, method: &str, path: &str, body: Option<&Value>) -> Result<Value> {
    let url = format!("{}{}", base.trim_end_matches('/'), path);
    let request = match method {
        "POST" => http.post(&url).json(body.unwrap_or(&Value::Null)),
        _ => http.get(&url),
    };
    let response = request.timeout(Duration::from_secs(30)).send().await?.error_for_status()?;
    if response.content_length().is_some_and(|n| n as usize > MAX_BODY) {
        bail!("réponse trop volumineuse");
    }
    let bytes = response.bytes().await?;
    if bytes.len() > MAX_BODY {
        bail!("réponse trop volumineuse");
    }
    Ok(serde_json::from_slice(&bytes)?)
}

/// Check `components` against the organisation's active sources. Per-source
/// errors are returned next to the matches (one source failing does not
/// stop the others).
pub async fn check(state: &crate::state::AppState, components: Vec<Component>) -> Result<(Vec<Match>, Vec<String>)> {
    if !state.config.advisory_lookup {
        bail!("appels aux sources désactivés (PATHOS_ADVISORY_LOOKUP=false)");
    }
    if components.len() > MAX_COMPONENTS {
        bail!("{MAX_COMPONENTS} composants au plus par vérification");
    }
    let sources = crate::db::run(&state.pool, |conn| sources(conn)).await?;
    let mut found: BTreeMap<usize, Vec<Advisory>> = BTreeMap::new();
    let mut problems = Vec::new();
    for source in sources.into_iter().filter(|s| s.enabled) {
        let d = source.descriptor;
        let base = source.mirror.clone().unwrap_or_else(|| d.base_url.clone());
        // Components this source can be asked about, with their place in the list.
        let asked: Vec<(usize, Component)> = components
            .iter()
            .enumerate()
            .filter(|(_, c)| if c.ecosystem.is_empty() { !c.purl.is_empty() } else { d.query.item_ecosystem.is_some() })
            .map(|(i, c)| (i, c.clone()))
            .collect();
        for chunk in asked.chunks(d.query.batch) {
            let indices: Vec<usize> = chunk.iter().map(|(i, _)| *i).collect();
            let chunk: Vec<Component> = chunk.iter().map(|(_, c)| c.clone()).collect();
            let chunk = chunk.as_slice();
            let response =
                match call(&state.http, &base, &d.query.method, &d.query.path, Some(&query_body(&d, chunk))).await {
                    Ok(r) => r,
                    Err(err) => {
                        problems.push(format!("{} : {err:#}", d.name));
                        break;
                    }
                };
            for (i, ids) in ids_per_component(&d, &response, chunk.len()).into_iter().enumerate() {
                for id in ids {
                    let advisory = match advisory(state, &d, &base, &id).await {
                        Ok(a) => a,
                        Err(err) => {
                            problems.push(format!("{} {id} : {err:#}", d.name));
                            Advisory { id: id.clone(), provider: d.id.clone(), ..Default::default() }
                        }
                    };
                    found.entry(indices[i]).or_default().push(advisory);
                }
            }
        }
    }
    let matches = components
        .into_iter()
        .enumerate()
        .filter_map(|(i, component)| {
            let mut advisories = found.remove(&i)?;
            merge(&mut advisories);
            Some(Match { component, advisories })
        })
        .collect();
    Ok((matches, problems))
}

/// One advisory, from the cache or the source's detail call.
async fn advisory(state: &crate::state::AppState, d: &Descriptor, base: &str, id: &str) -> Result<Advisory> {
    let (provider, key) = (d.id.clone(), id.to_owned());
    if let Some(body) = crate::db::run(&state.pool, move |conn| cached(conn, &provider, &key)).await? {
        return Ok(Advisory::from_json(d, id, &body));
    }
    let Some(detail) = &d.detail else {
        return Ok(Advisory { id: id.to_owned(), provider: d.id.clone(), ..Default::default() });
    };
    let path = detail
        .path
        .replace("{id}", &percent_encoding::utf8_percent_encode(id, percent_encoding::NON_ALPHANUMERIC).to_string());
    let body = call(&state.http, base, &detail.method, &path, None).await?;
    let (provider, key, stored) = (d.id.clone(), id.to_owned(), body.clone());
    crate::db::run(&state.pool, move |conn| store(conn, &provider, &key, &stored)).await?;
    Ok(Advisory::from_json(d, id, &body))
}

/// Same advisory from two sources (shared id or alias): one entry.
pub fn merge(advisories: &mut Vec<Advisory>) {
    let mut out: Vec<Advisory> = Vec::new();
    for a in advisories.drain(..) {
        let names: Vec<&String> = std::iter::once(&a.id).chain(&a.aliases).collect();
        match out.iter_mut().find(|o| std::iter::once(&o.id).chain(&o.aliases).any(|n| names.contains(&n))) {
            Some(o) => {
                if !o.provider.split(", ").any(|p| p == a.provider) {
                    o.provider = format!("{}, {}", o.provider, a.provider);
                }
                for alias in a.aliases {
                    if !o.aliases.contains(&alias) && alias != o.id {
                        o.aliases.push(alias);
                    }
                }
            }
            None => out.push(a),
        }
    }
    *advisories = out;
}

// ── Page and API ─────────────────────────────────────────────────────────

use askama::Template;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};

use crate::auth::CurrentUser;
use crate::views::{AppError, Layout, PageResult, layout, render};

pub struct SourceView {
    pub id: String,
    pub name: String,
    pub base_url: String,
    pub provided: bool,
    pub enabled: bool,
    pub mirror: String,
}

#[derive(Template)]
#[template(path = "sources.html")]
pub struct SourcesPage {
    pub layout: Layout,
    pub sources: Vec<SourceView>,
    pub lookup: bool,
    pub platform: bool,
    pub can_write: bool,
}

pub async fn page(State(state): State<crate::state::AppState>, Extension(user): Extension<CurrentUser>) -> PageResult {
    let sources = crate::db::run(&state.pool, |conn| sources(conn)).await?;
    render(&SourcesPage {
        layout: layout(&state, &user, "Sources de vulnérabilités", "admin").await?,
        sources: sources
            .into_iter()
            .map(|s| SourceView {
                id: s.descriptor.id,
                name: s.descriptor.name,
                base_url: s.descriptor.base_url,
                provided: s.provided,
                enabled: s.enabled,
                mirror: s.mirror.unwrap_or_default(),
            })
            .collect(),
        lookup: state.config.advisory_lookup,
        platform: user.admin,
        can_write: user.access.can(crate::tenant::Domain::Connectors, crate::tenant::WRITE),
    })
}

fn unprocessable(err: impl std::fmt::Display) -> Response {
    (StatusCode::UNPROCESSABLE_ENTITY, Json(serde_json::json!({ "error": err.to_string() }))).into_response()
}

#[derive(Deserialize)]
pub struct Choice {
    enabled: bool,
    #[serde(default)]
    mirror: String,
}

pub async fn api_choose(
    State(state): State<crate::state::AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(id): Path<String>,
    Json(body): Json<Choice>,
) -> Result<Response, AppError> {
    let mirror = body.mirror.trim().to_owned();
    let result = crate::db::run(&state.pool, move |conn| {
        Ok(choose(conn, &id, body.enabled, (!mirror.is_empty()).then_some(mirror.as_str())))
    })
    .await?;
    Ok(match result {
        Ok(()) => {
            tracing::info!(user = %user.name, org = user.org, "source de vulnérabilités modifiée");
            StatusCode::NO_CONTENT.into_response()
        }
        Err(err) => unprocessable(err),
    })
}

#[derive(Deserialize)]
pub struct CheckBody {
    components: Vec<Component>,
}

/// `POST /api/v1/components/check`: the vulnerabilities of components (spec 018).
pub async fn api_check(
    State(state): State<crate::state::AppState>,
    Json(body): Json<CheckBody>,
) -> Result<Response, AppError> {
    Ok(match check(&state, body.components).await {
        Ok((matches, problems)) => {
            Json(serde_json::json!({ "matches": matches, "problems": problems })).into_response()
        }
        Err(err) => unprocessable(format!("{err:#}")),
    })
}

#[derive(Deserialize)]
pub struct TestBody {
    purl: String,
}

/// Query one source only with an example component.
pub async fn api_test(
    State(state): State<crate::state::AppState>,
    Path(id): Path<String>,
    Json(body): Json<TestBody>,
) -> Result<Response, AppError> {
    if !state.config.advisory_lookup {
        return Ok(unprocessable("appels aux sources désactivés (PATHOS_ADVISORY_LOOKUP=false)"));
    }
    let all = crate::db::run(&state.pool, |conn| sources(conn)).await?;
    let Some(source) = all.into_iter().find(|s| s.descriptor.id == id) else {
        return Ok(unprocessable("source inconnue"));
    };
    let d = source.descriptor;
    let base = source.mirror.unwrap_or_else(|| d.base_url.clone());
    let component = Component { purl: body.purl.trim().to_owned(), ..Default::default() };
    let response =
        match call(&state.http, &base, &d.query.method, &d.query.path, Some(&query_body(&d, &[component]))).await {
            Ok(r) => r,
            Err(err) => return Ok(unprocessable(format!("{err:#}"))),
        };
    let ids = ids_per_component(&d, &response, 1).remove(0);
    Ok(Json(serde_json::json!({ "ids": ids })).into_response())
}

#[derive(Deserialize)]
pub struct DescriptorBody {
    yaml: String,
}

pub async fn api_add(
    State(state): State<crate::state::AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<DescriptorBody>,
) -> Result<Response, AppError> {
    if !user.admin {
        return Ok((StatusCode::FORBIDDEN, "réservé aux administrateurs de la plateforme").into_response());
    }
    let by = user.name.clone();
    let result = crate::db::run(&state.pool, move |conn| Ok(add_descriptor(conn, &body.yaml, &by))).await?;
    Ok(match result {
        Ok(id) => {
            tracing::info!(user = %user.name, source = %id, "descripteur de source ajouté");
            (StatusCode::CREATED, Json(serde_json::json!({ "id": id }))).into_response()
        }
        Err(err) => unprocessable(format!("{err:#}")),
    })
}

pub async fn api_remove(
    State(state): State<crate::state::AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(id): Path<String>,
) -> Result<Response, AppError> {
    if !user.admin {
        return Ok((StatusCode::FORBIDDEN, "réservé aux administrateurs de la plateforme").into_response());
    }
    let result = crate::db::run(&state.pool, move |conn| Ok(remove_descriptor(conn, &id))).await?;
    Ok(match result {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(err) => unprocessable(err),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn osv() -> Descriptor {
        parse(PROVIDED[0]).unwrap()
    }

    #[test]
    fn osv_descriptor_reads_a_recorded_answer() {
        let d = osv();
        let components = vec![
            Component { purl: "pkg:npm/lodash@4.17.20".into(), ..Default::default() },
            Component { purl: "pkg:npm/left-pad".into(), version: "1.3.0".into(), ..Default::default() },
        ];
        let body = query_body(&d, &components);
        assert_eq!(body["queries"][0]["package"]["purl"], "pkg:npm/lodash");
        let os = Component {
            name: "openssl".into(),
            version: "3.0.11-1~deb12u2".into(),
            ecosystem: "Debian:12".into(),
            ..Default::default()
        };
        let os_body = query_body(&d, &[os]);
        assert_eq!(os_body["queries"][0]["package"]["ecosystem"], "Debian:12");
        assert_eq!(os_body["queries"][0]["package"]["name"], "openssl");
        assert_eq!(body["queries"][0]["version"], "4.17.20");
        let response = serde_json::json!({ "results": [ { "vulns": [ { "id": "GHSA-35jh-r3h4-6jhm" } ] }, {} ] });
        assert_eq!(ids_per_component(&d, &response, 2), vec![vec!["GHSA-35jh-r3h4-6jhm".to_owned()], vec![]]);
        let detail = serde_json::json!({
            "id": "GHSA-35jh-r3h4-6jhm", "aliases": ["CVE-2021-23337"], "summary": "Command Injection in lodash",
            "database_specific": { "severity": "HIGH" },
            "severity": [ { "type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H" } ],
            "affected": [ { "ranges": [ { "events": [ { "introduced": "0" }, { "fixed": "4.17.21" } ] } ] },
                          { "ranges": [ { "events": [ { "fixed": "4.17.21" } ] } ] } ]
        });
        let a = Advisory::from_json(&d, "GHSA-35jh-r3h4-6jhm", &detail);
        assert_eq!(a.cve(), Some("CVE-2021-23337"));
        assert_eq!(a.severity.as_deref(), Some("HIGH"));
        assert_eq!(a.fixed, ["4.17.21"]);
        assert!(a.score.unwrap().starts_with("CVSS:3.1"));
    }

    #[test]
    fn descriptors_are_checked() {
        let good = PROVIDED[0];
        assert!(parse(&good.replace("https://api.osv.dev", "http://api.osv.dev")).is_err(), "http refusé");
        assert!(parse(&good.replace("id: osv", "id: OSV!")).is_err());
        assert!(parse(&good.replace("batch: 500", "batch: 0")).is_err());
        assert!(parse(&good.replace("purl: \"{purl}\"", "purl: \"x\"")).is_err());
        assert!(parse("pas: [du yaml").is_err());
    }

    #[test]
    fn paths_and_merge() {
        let v = serde_json::json!({ "a": [ { "t": "x", "v": 1 }, { "t": "y", "v": 2 } ] });
        assert_eq!(texts(&v, "a[t=y].v"), ["2"]);
        assert_eq!(texts(&v, "a[].t"), ["x", "y"]);
        assert!(texts(&v, "nope.deep[]").is_empty());
        let mut list = vec![
            Advisory {
                id: "GHSA-1".into(),
                provider: "osv".into(),
                aliases: vec!["CVE-1".into()],
                ..Default::default()
            },
            Advisory { id: "CVE-1".into(), provider: "miroir".into(), ..Default::default() },
        ];
        merge(&mut list);
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].provider, "osv, miroir");
        let scoped = Component { purl: "pkg:npm/%40angular/core@17.0.0".into(), ..Default::default() };
        assert_eq!(scoped.split(), ("pkg:npm/%40angular/core".into(), "17.0.0".into()));
    }

    #[test]
    fn organisations_choose_their_sources() {
        let pool = crate::db::test_pool();
        let conn = pool.get().unwrap();
        assert!(sources(&conn).unwrap().iter().any(|s| s.descriptor.id == "osv" && s.enabled));
        choose(&conn, "osv", false, None).unwrap();
        assert!(!sources(&conn).unwrap()[0].enabled);
        assert!(choose(&conn, "inconnue", true, None).is_err());
        assert!(choose(&conn, "osv", true, Some("http://miroir")).is_err());
        let own = PROVIDED[0].replace("id: osv", "id: miroir-osv").replace("name: OSV.dev", "name: Miroir");
        add_descriptor(&conn, &own, "admin").unwrap();
        assert_eq!(descriptors(&conn).unwrap().len(), 2);
        assert!(add_descriptor(&conn, PROVIDED[0], "admin").is_err(), "source fournie");
        remove_descriptor(&conn, "miroir-osv").unwrap();
    }
}
