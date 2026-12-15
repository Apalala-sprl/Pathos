//! Code browser: every project of the connectors (SonarQube, GitLab, Gitea),
//! linked to an image or not, browsed from the code index
//! (tree, files, README) and searched on several criteria at once (text,
//! path, extension, import, function called). Files the index does not keep
//! (README, configuration…) are read from SonarQube or GitLab on demand.

use std::collections::BTreeMap;

use anyhow::{Result, bail};
use pulldown_cmark::{CowStr, Event, LinkType, Options, Parser, Tag};
use serde::Serialize;

use crate::db::{self, sql::Connection, sql::OptionalExtension, sql::params};
use crate::state::AppState;
use crate::usage::{CodeSource, FileFacts, symbol_name};

/// Files listed in a search result, at most.
pub const MAX_RESULT_FILES: usize = 200;
/// Matching lines shown per file.
const MAX_LINES_PER_FILE: usize = 20;
/// Characters of a line shown in results.
const SNIPPET: usize = 220;

#[derive(Clone, Debug, Serialize)]
pub struct Project {
    pub key: String,
    pub name: String,
    pub source: &'static str,
    pub repositories: Vec<String>,
    pub files: usize,
    pub indexed_files: usize,
    pub indexed_at: Option<String>,
    pub revision: Option<String>,
    pub job: Option<Job>,
}

#[derive(Clone, Debug, Serialize)]
pub struct Job {
    pub status: String,
    pub started_at: String,
    pub started_by: String,
    pub finished_at: Option<String>,
    pub error: Option<String>,
}

pub fn source_label(key: &str) -> &'static str {
    if crate::gitlab::project_id(key).is_some() {
        "GitLab"
    } else if crate::gitea::project_id(key).is_some() {
        "Gitea"
    } else {
        "SonarQube"
    }
}

fn job(conn: &Connection, key: &str) -> Result<Option<Job>> {
    // An indexing run older than an hour never finished (restart).
    let stale = (chrono::Utc::now() - chrono::Duration::hours(1)).format("%Y-%m-%dT%H:%M:%SZ").to_string();
    Ok(conn
        .query_row(
            "SELECT status, started_at, started_by, finished_at, error, status = 'running' AND started_at < ?2
               FROM code_index_jobs WHERE project_key = ?1",
            params![key, stale],
            |r| {
                let stale: bool = r.get(5)?;
                Ok(Job {
                    status: if stale { "failed".into() } else { r.get(0)? },
                    started_at: r.get(1)?,
                    started_by: r.get(2)?,
                    finished_at: r.get(3)?,
                    error: if stale { Some("indexation interrompue (redémarrage ?)".into()) } else { r.get(4)? },
                })
            },
        )
        .optional()?)
}

fn new_project(key: &str, name: &str) -> Project {
    Project {
        source: source_label(key),
        key: key.to_owned(),
        name: name.to_owned(),
        repositories: Vec::new(),
        files: 0,
        indexed_files: 0,
        indexed_at: None,
        revision: None,
        job: None,
    }
}

/// Catalogued and linked projects with the state of their index.
pub fn projects(conn: &Connection) -> Result<Vec<Project>> {
    let mut by_key: BTreeMap<String, Project> = BTreeMap::new();
    let mut stmt = conn.prepare("SELECT project_key, name FROM code_catalog")?;
    for row in stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))? {
        let (key, name) = row?;
        by_key.insert(key.clone(), new_project(&key, &name));
    }
    for link in crate::sonar::links(conn)? {
        by_key
            .entry(link.project_key.clone())
            .or_insert_with(|| new_project(&link.project_key, &link.project_name))
            .repositories
            .push(link.repository_name);
    }
    for p in by_key.values_mut() {
        p.files = conn
            .query_row("SELECT COUNT(*) FROM code_files WHERE project_key = ?1", [&p.key], |r| r.get::<_, i64>(0))?
            as usize;
        p.indexed_files = conn
            .query_row("SELECT COUNT(*) FROM code_index WHERE project_key = ?1", [&p.key], |r| r.get::<_, i64>(0))?
            as usize;
        let meta: Option<(String, String)> = conn
            .query_row("SELECT indexed_at, revision FROM code_index_meta WHERE project_key = ?1", [&p.key], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .optional()?;
        if let Some((at, rev)) = meta {
            p.indexed_at = Some(at);
            p.revision = Some(rev);
        }
        p.job = job(conn, &p.key)?;
    }
    let mut out: Vec<Project> = by_key.into_values().collect();
    out.sort_by_key(|p| p.name.to_lowercase());
    Ok(out)
}

pub fn project(conn: &Connection, key: &str) -> Result<Option<Project>> {
    Ok(projects(conn)?.into_iter().find(|p| p.key == key))
}

// ── catalog ─────────────────────────────────────────────────────────────

/// `meta` key holding when the catalog was last read from the connectors.
const CATALOG_AT: &str = "code_catalog_at";
/// The catalog is read again from the connectors when older than this.
const CATALOG_MAX_AGE_MINUTES: i64 = 15;

pub fn catalog_refreshed_at(conn: &Connection) -> Result<Option<String>> {
    Ok(db::meta_get(conn, CATALOG_AT)?)
}

/// Whether the catalog should be read again from the connectors.
pub fn catalog_stale(refreshed_at: Option<&str>) -> bool {
    let limit = chrono::Utc::now() - chrono::Duration::minutes(CATALOG_MAX_AGE_MINUTES);
    refreshed_at.and_then(db::parse_ts).is_none_or(|at| at < limit)
}

/// Read the project list of every configured connector into the catalog.
/// A connector that fails keeps its previous projects; the problems are returned.
pub async fn refresh_catalog(state: &AppState) -> Result<Vec<String>> {
    let secrets = state.secrets.clone();
    let (sonar, gitlab, gitea) = db::run(&state.pool, move |conn| {
        Ok((
            crate::sonar::load(conn, &secrets)?,
            crate::gitlab::load(conn, &secrets)?,
            crate::gitea::load(conn, &secrets)?,
        ))
    })
    .await?;
    let mut fetched: Vec<(&'static str, Vec<(String, String)>)> = Vec::new();
    let mut problems = Vec::new();
    if let Some(server) = &sonar {
        match crate::sonar::projects(&state.http, server).await {
            Ok(list) => fetched.push(("SonarQube", list.into_iter().map(|p| (p.key, p.name)).collect())),
            Err(e) => problems.push(format!("SonarQube : {e:#}")),
        }
    }
    if let Some(server) = &gitlab {
        match crate::gitlab::projects(&state.http, server).await {
            Ok(list) => fetched.push((
                "GitLab",
                list.into_iter().map(|p| (crate::gitlab::link_key(p.id), p.path_with_namespace)).collect(),
            )),
            Err(e) => problems.push(format!("GitLab : {e:#}")),
        }
    }
    if let Some(server) = &gitea {
        match crate::gitea::projects(&state.http, server).await {
            Ok(list) => {
                fetched.push(("Gitea", list.into_iter().map(|p| (crate::gitea::link_key(p.id), p.full_name)).collect()))
            }
            Err(e) => problems.push(format!("Gitea : {e:#}")),
        }
    }
    let configured: Vec<&'static str> =
        [(sonar.is_some(), "SonarQube"), (gitlab.is_some(), "GitLab"), (gitea.is_some(), "Gitea")]
            .into_iter()
            .filter_map(|(on, label)| on.then_some(label))
            .collect();
    db::run(&state.pool, move |conn| {
        let tx = conn.transaction()?;
        let keys: Vec<String> = tx
            .prepare("SELECT project_key FROM code_catalog")?
            .query_map([], |r| r.get(0))?
            .collect::<std::result::Result<_, _>>()?;
        // Projects of a connector read again, or removed since, are replaced.
        for key in keys {
            let source = source_label(&key);
            if !configured.contains(&source) || fetched.iter().any(|(s, _)| *s == source) {
                tx.execute("DELETE FROM code_catalog WHERE project_key = ?1", [&key])?;
            }
        }
        for (_, list) in &fetched {
            for (key, name) in list {
                tx.execute(
                    "INSERT INTO code_catalog (project_key, name) VALUES (?1, ?2)
                     ON CONFLICT(org_id, project_key) DO UPDATE SET name = excluded.name",
                    params![key, name],
                )?;
            }
        }
        db::meta_set(&tx, CATALOG_AT, &db::now())?;
        tx.commit()?;
        Ok(())
    })
    .await?;
    Ok(problems)
}

// ── tree ────────────────────────────────────────────────────────────────

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct Entry {
    pub name: String,
    pub path: String,
    pub is_dir: bool,
    /// Files below a directory.
    pub count: usize,
}

/// `a/b/` for a directory path given as `a/b`, `/a/b/` or empty.
pub fn normalize_dir(dir: &str) -> String {
    let d = dir.trim().trim_matches('/');
    if d.is_empty() { String::new() } else { format!("{d}/") }
}

/// Children of a directory: sub-directories first, then files.
pub fn list_dir(conn: &Connection, key: &str, dir: &str) -> Result<Vec<Entry>> {
    let prefix = normalize_dir(dir);
    let mut stmt = conn.prepare("SELECT path FROM code_files WHERE project_key = ?1 AND substr(path, 1, ?3) = ?2")?;
    let mut dirs: BTreeMap<String, usize> = BTreeMap::new();
    let mut files = Vec::new();
    let rows = stmt.query_map(params![key, prefix, prefix.len() as i64], |r| r.get::<_, String>(0))?;
    for path in rows {
        let path = path?;
        let rest = &path[prefix.len()..];
        match rest.split_once('/') {
            Some((child, _)) => *dirs.entry(child.to_owned()).or_default() += 1,
            None => files.push(Entry { name: rest.to_owned(), path: path.clone(), is_dir: false, count: 0 }),
        }
    }
    files.sort_by_key(|e| e.name.to_lowercase());
    let mut out: Vec<Entry> = dirs
        .into_iter()
        .map(|(name, count)| Entry { path: format!("{prefix}{name}"), name, is_dir: true, count })
        .collect();
    out.sort_by_key(|e| e.name.to_lowercase());
    out.extend(files);
    Ok(out)
}

/// README of a directory, among its entries.
pub fn readme(entries: &[Entry]) -> Option<&Entry> {
    let rank = |name: &str| match name.to_ascii_lowercase().as_str() {
        "readme.md" => Some(0),
        "readme.markdown" => Some(1),
        "readme" | "readme.txt" => Some(2),
        "readme.rst" | "readme.adoc" => Some(3),
        _ => None,
    };
    entries
        .iter()
        .filter(|e| !e.is_dir)
        .filter_map(|e| rank(&e.name).map(|r| (r, e)))
        .min_by_key(|(r, _)| *r)
        .map(|(_, e)| e)
}

/// File key and indexed text of a file, if the project lists it.
pub fn file(conn: &Connection, key: &str, path: &str) -> Result<Option<(String, Option<String>)>> {
    let listed: Option<String> = conn
        .query_row("SELECT file_key FROM code_files WHERE project_key = ?1 AND path = ?2", params![key, path], |r| {
            r.get(0)
        })
        .optional()?;
    let indexed: Option<(String, Option<String>)> = conn
        .query_row(
            "SELECT file_key, content FROM code_index WHERE project_key = ?1 AND path = ?2",
            params![key, path],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    Ok(match (indexed, listed) {
        (Some((k, content)), _) => Some((k, content)),
        (None, Some(k)) => Some((k, None)),
        (None, None) => None,
    })
}

/// Text of a file: from the index, else read from SonarQube or GitLab.
pub async fn read_file(state: &AppState, key: &str, path: &str) -> Result<Option<(String, String)>> {
    let (k, p) = (key.to_owned(), path.to_owned());
    let Some((file_key, content)) = db::run(&state.pool, move |conn| file(conn, &k, &p)).await? else {
        return Ok(None);
    };
    if let Some(content) = content {
        return Ok(Some((file_key, content)));
    }
    let source = source(state, key).await?;
    let file = crate::sonar::SourceFile { key: file_key.clone(), path: path.to_owned(), revision: None };
    match source.read(&state.http, &file).await? {
        Some(text) if !text.contains('\0') => Ok(Some((file_key, text))),
        Some(_) => bail!("fichier binaire : il ne s'affiche pas"),
        None => bail!("fichier trop volumineux pour être affiché (plus de 1 Mo)"),
    }
}

/// Bytes of a file, read from SonarQube, GitLab or Gitea (images, PDF…).
pub async fn read_bytes(state: &AppState, key: &str, path: &str) -> Result<Option<Vec<u8>>> {
    let (k, p) = (key.to_owned(), path.to_owned());
    let Some((file_key, _)) = db::run(&state.pool, move |conn| file(conn, &k, &p)).await? else {
        return Ok(None);
    };
    let source = source(state, key).await?;
    let file = crate::sonar::SourceFile { key: file_key, path: path.to_owned(), revision: None };
    match source.read_bytes(&state.http, &file).await? {
        Some(bytes) => Ok(Some(bytes)),
        None => bail!("fichier trop volumineux pour être affiché (plus de 1 Mo)"),
    }
}

/// How a file is shown when rendering is on: by its extension.
pub fn view_kind(path: &str) -> &'static str {
    match media_type(path) {
        Some(m) if m.starts_with("image/") => "image",
        Some(m) if m.starts_with("video/") => "video",
        Some(m) if m.starts_with("audio/") => "audio",
        Some("application/pdf") => "pdf",
        _ => {
            let lower = path.to_ascii_lowercase();
            if lower.ends_with(".md") || lower.ends_with(".markdown") { "markdown" } else { "code" }
        }
    }
}

/// Media type of the files `/code/raw` serves; `None` for every other file.
pub fn media_type(path: &str) -> Option<&'static str> {
    let ext = path.rsplit_once('.').map(|(_, e)| e.to_ascii_lowercase())?;
    Some(match ext.as_str() {
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "avif" => "image/avif",
        "bmp" => "image/bmp",
        "ico" => "image/x-icon",
        "svg" => "image/svg+xml",
        "pdf" => "application/pdf",
        "mp4" => "video/mp4",
        "webm" => "video/webm",
        "mp3" => "audio/mpeg",
        "ogg" => "audio/ogg",
        "wav" => "audio/wav",
        _ => return None,
    })
}

/// Where the code of a linked project is read, with the stored connections.
pub async fn source(state: &AppState, key: &str) -> Result<CodeSource> {
    let secrets = state.secrets.clone();
    let (sonar, gitlab) = db::run(&state.pool, move |conn| {
        Ok((crate::sonar::load(conn, &secrets)?, crate::gitlab::load(conn, &secrets)?))
    })
    .await?;
    crate::api::code_source(state, key, sonar.as_ref(), gitlab.as_ref()).await
}

/// Web page of a file (and line) in SonarQube or GitLab.
pub async fn external_url(state: &AppState, key: &str, file_key: &str, path: &str) -> Option<String> {
    source(state, key).await.ok().map(|s| s.url(file_key, path, 1))
}

// ── indexing ────────────────────────────────────────────────────────────

/// Start (re)indexing a project in the background; `false` if one runs.
pub async fn start_index(state: &AppState, key: &str, force: bool, by: &str) -> Result<bool> {
    let (k, b) = (key.to_owned(), by.to_owned());
    let started = db::run(&state.pool, move |conn| {
        if job(conn, &k)?.is_some_and(|j| j.status == "running") {
            return Ok(false);
        }
        conn.execute(
            "INSERT INTO code_index_jobs (project_key, status, started_at, started_by) VALUES (?1, 'running', ?2, ?3)
             ON CONFLICT(org_id, project_key) DO UPDATE SET status = 'running', started_at = excluded.started_at,
               started_by = excluded.started_by, finished_at = NULL, error = NULL",
            params![k, db::now(), b],
        )?;
        Ok(true)
    })
    .await?;
    if !started {
        return Ok(false);
    }
    let (state, key) = (state.clone(), key.to_owned());
    crate::tenant::spawn(async move {
        let outcome = match source(&state, &key).await {
            Ok(src) => {
                crate::usage::refresh_index(&state.http, &state.pool, &src, force).await.map(|(files, _, read)| {
                    tracing::info!(project = %key, fichiers = files.len(), lus = read, "index du code à jour");
                })
            }
            Err(err) => Err(err),
        };
        let error = outcome.err().map(|e| format!("{e:#}"));
        if let Some(e) = &error {
            tracing::warn!(project = %key, error = %e, "indexation du code en échec");
        }
        let result = db::run(&state.pool, move |conn| {
            conn.execute(
                "UPDATE code_index_jobs SET status = ?2, finished_at = ?3, error = ?4 WHERE project_key = ?1",
                params![key, if error.is_some() { "failed" } else { "done" }, db::now(), error],
            )?;
            Ok(())
        })
        .await;
        if let Err(err) = result {
            tracing::error!(error = %err, "fin d'indexation non enregistrée");
        }
    });
    Ok(true)
}

// ── search ──────────────────────────────────────────────────────────────

#[derive(Clone, Debug, Default, Serialize)]
pub struct Criteria {
    /// Empty: every linked project.
    pub project: String,
    /// Text in the file (case-insensitive unless `case`).
    pub text: String,
    pub case: bool,
    /// Part of the path.
    pub path: String,
    /// Extensions, comma-separated (`java, kt`).
    pub ext: String,
    /// Prefix of an imported module (`org.springframework.web`).
    pub import: String,
    /// Function called (`yaml.load`, `addResourceHandler`).
    pub call: String,
}

impl Criteria {
    pub fn is_empty(&self) -> bool {
        [&self.text, &self.path, &self.ext, &self.import, &self.call].iter().all(|s| s.trim().is_empty())
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct Line {
    pub line: usize,
    pub text: String,
    /// What matched: texte, import, appel.
    pub kind: &'static str,
}

#[derive(Clone, Debug, Serialize)]
pub struct FileResult {
    pub project_key: String,
    pub path: String,
    pub lines: Vec<Line>,
    pub more: usize,
}

fn cut(line: &str) -> String {
    let t = line.trim();
    if t.chars().count() > SNIPPET {
        format!("{}…", t.chars().take(SNIPPET).collect::<String>())
    } else {
        t.to_owned()
    }
}

/// Files of the index matching every criterion given, with the lines that
/// matched; `true` when the list was cut at [`MAX_RESULT_FILES`].
pub fn search(conn: &Connection, c: &Criteria) -> Result<(Vec<FileResult>, bool)> {
    let exts: Vec<String> = c
        .ext
        .split([',', ' '])
        .map(|e| e.trim().trim_start_matches('.').to_ascii_lowercase())
        .filter(|e| !e.is_empty())
        .collect();
    let (text, path, import, call) = (c.text.trim(), c.path.trim().to_lowercase(), c.import.trim(), c.call.trim());
    let wanted_call = symbol_name(call);
    let needle = if c.case { text.to_owned() } else { text.to_lowercase() };
    // Path and extension alone: every listed file, indexed or not (README,
    // configuration…). Text, imports and calls need the index.
    let sql = if text.is_empty() && import.is_empty() && call.is_empty() {
        "SELECT project_key, path, '{}', NULL FROM code_files
          WHERE (?1 = '' OR project_key = ?1) ORDER BY project_key, path"
    } else {
        "SELECT project_key, path, facts, content FROM code_index
          WHERE (?1 = '' OR project_key = ?1) ORDER BY project_key, path"
    };
    let mut stmt = conn.prepare(sql)?;
    let rows = stmt.query_map([c.project.as_str()], |r| {
        Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?, r.get::<_, Option<String>>(3)?))
    })?;
    let mut out = Vec::new();
    for row in rows {
        let (project_key, file_path, facts, content) = row?;
        if !path.is_empty() && !file_path.to_lowercase().contains(&path) {
            continue;
        }
        if !exts.is_empty() {
            let ext = file_path.rsplit_once('.').map(|(_, e)| e.to_ascii_lowercase()).unwrap_or_default();
            if !exts.contains(&ext) {
                continue;
            }
        }
        let mut lines = Vec::new();
        if !text.is_empty() {
            let Some(content) = &content else { continue };
            let before = lines.len();
            for (i, l) in content.lines().enumerate() {
                let hay = if c.case { l.to_owned() } else { l.to_lowercase() };
                if hay.contains(&needle) {
                    lines.push(Line { line: i + 1, text: cut(l), kind: "texte" });
                }
            }
            if lines.len() == before {
                continue;
            }
        }
        if !import.is_empty() || !call.is_empty() {
            let facts: FileFacts = serde_json::from_str(&facts).unwrap_or_default();
            if !import.is_empty() {
                let before = lines.len();
                for (line, specs, snippet) in &facts.imports {
                    if specs.iter().any(|s| s.starts_with(import) || s.contains(import)) {
                        lines.push(Line { line: *line, text: snippet.clone(), kind: "import" });
                    }
                }
                if lines.len() == before {
                    continue;
                }
            }
            if !call.is_empty() {
                let before = lines.len();
                for (line, name, snippet) in &facts.calls {
                    if *name == wanted_call {
                        lines.push(Line { line: *line, text: snippet.clone(), kind: "appel" });
                    }
                }
                if lines.len() == before {
                    continue;
                }
            }
        }
        lines.sort_by_key(|l| l.line);
        lines.dedup_by(|a, b| a.line == b.line && a.kind == b.kind);
        let more = lines.len().saturating_sub(MAX_LINES_PER_FILE);
        lines.truncate(MAX_LINES_PER_FILE);
        out.push(FileResult { project_key, path: file_path, lines, more });
        if out.len() > MAX_RESULT_FILES {
            out.truncate(MAX_RESULT_FILES);
            return Ok((out, true));
        }
    }
    Ok((out, false))
}

// ── Markdown ────────────────────────────────────────────────────────────

/// Markdown to HTML, safely: raw HTML is shown as text, only http(s), mailto
/// and in-repository links are kept. Images of the repository are shown
/// (`image` gives their URL); others become links, so the page loads nothing
/// from elsewhere. `resolve` turns a repository-relative link into a browser URL.
pub fn render_markdown(md: &str, resolve: &dyn Fn(&str) -> String, image: &dyn Fn(&str) -> Option<String>) -> String {
    let safe = |dest: &str| -> String {
        let d = dest.trim();
        let lower = d.to_ascii_lowercase();
        if lower.starts_with("https://")
            || lower.starts_with("http://")
            || lower.starts_with("mailto:")
            || d.starts_with('#')
        {
            d.to_owned()
        } else if lower.contains(':') {
            // javascript:, data:, vbscript:… are dropped.
            "#".to_owned()
        } else {
            resolve(d)
        }
    };
    let parser =
        Parser::new_ext(md, Options::ENABLE_TABLES | Options::ENABLE_STRIKETHROUGH | Options::ENABLE_TASKLISTS);
    // Per open image: shown as an image (true) or turned into a link.
    let mut images: Vec<bool> = Vec::new();
    // Inside a ```mermaid block: drawn by the browser (pre.mermaid), its text still escaped.
    let mut diagram = false;
    let events = parser.map(|event| match event {
        Event::Start(Tag::CodeBlock(pulldown_cmark::CodeBlockKind::Fenced(lang)))
            if lang.trim().eq_ignore_ascii_case("mermaid") =>
        {
            diagram = true;
            Event::Html(CowStr::from("<pre class=\"mermaid\">"))
        }
        Event::End(pulldown_cmark::TagEnd::CodeBlock) if diagram => {
            diagram = false;
            Event::Html(CowStr::from(
                "</pre>
",
            ))
        }
        Event::Start(Tag::Image { link_type, dest_url, title, id })
            if !dest_url.contains(':') && media_type(&dest_url).is_some_and(|m| m.starts_with("image/")) =>
        {
            match image(dest_url.trim()) {
                Some(url) => {
                    images.push(true);
                    Event::Start(Tag::Image { link_type, dest_url: CowStr::from(url), title, id })
                }
                None => {
                    images.push(false);
                    Event::Start(Tag::Link { link_type: LinkType::Inline, dest_url: CowStr::from("#"), title, id })
                }
            }
        }
        Event::Html(html) | Event::InlineHtml(html) => Event::Text(html),
        Event::Start(Tag::Link { link_type, dest_url, title, id }) => {
            Event::Start(Tag::Link { link_type, dest_url: CowStr::from(safe(&dest_url)), title, id })
        }
        Event::Start(Tag::Image { dest_url, title, id, .. }) => {
            images.push(false);
            Event::Start(Tag::Link { link_type: LinkType::Inline, dest_url: CowStr::from(safe(&dest_url)), title, id })
        }
        Event::End(pulldown_cmark::TagEnd::Image) if images.pop() == Some(true) => {
            Event::End(pulldown_cmark::TagEnd::Image)
        }
        Event::End(pulldown_cmark::TagEnd::Image) => Event::End(pulldown_cmark::TagEnd::Link),
        other => other,
    });
    let mut html = String::new();
    pulldown_cmark::html::push_html(&mut html, events);
    html
}

/// `../docs/a.md` seen from `dir/README.md` → `docs/a.md` (clamped at the root).
pub fn join_path(dir: &str, rel: &str) -> String {
    let rel = rel.split(['#', '?']).next().unwrap_or_default();
    let mut parts: Vec<&str> =
        if rel.starts_with('/') { Vec::new() } else { dir.split('/').filter(|p| !p.is_empty()).collect() };
    for seg in rel.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            s => parts.push(s),
        }
    }
    parts.join("/")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seed(conn: &Connection) {
        for (path, content, facts) in [
            (
                "src/main/java/acme/Web.java",
                "import org.springframework.web.servlet.X;\nclass Web { void f() { r.addResourceHandler(\"/s\"); } }\n",
                r#"{"imports":[[1,["org.springframework.web.servlet.X"],"import org.springframework.web.servlet.X;"]],"calls":[[2,"addResourceHandler","class Web { void f() { r.addResourceHandler(\"/s\"); } }"]]}"#,
            ),
            (
                "src/main/java/acme/Other.java",
                "class Other { String SECRET = \"x\"; }\n",
                r#"{"imports":[],"calls":[]}"#,
            ),
            ("pom.xml", "<artifactId>spring-webmvc</artifactId>\n", r#"{"imports":[],"calls":[]}"#),
        ] {
            conn.execute(
                "INSERT INTO code_index (project_key, path, file_key, revision, facts, content) VALUES ('p', ?1, ?1, 'r', ?2, ?3)",
                params![path, facts, content],
            )
            .unwrap();
        }
        for path in
            ["README.md", "docs/guide.md", "pom.xml", "src/main/java/acme/Web.java", "src/main/java/acme/Other.java"]
        {
            conn.execute("INSERT INTO code_files (project_key, path, file_key) VALUES ('p', ?1, ?1)", [path]).unwrap();
        }
    }

    #[test]
    fn tree_lists_directories_then_files() {
        let pool = db::test_pool();
        let conn = pool.get().unwrap();
        seed(&conn);
        let root = list_dir(&conn, "p", "").unwrap();
        let names: Vec<_> = root.iter().map(|e| (e.name.as_str(), e.is_dir, e.count)).collect();
        assert_eq!(names, [("docs", true, 1), ("src", true, 2), ("pom.xml", false, 0), ("README.md", false, 0)]);
        assert_eq!(readme(&root).unwrap().path, "README.md");
        let acme = list_dir(&conn, "p", "/src/main/java/acme/").unwrap();
        assert_eq!(acme.len(), 2);
        assert_eq!(file(&conn, "p", "README.md").unwrap(), Some(("README.md".into(), None)));
        assert!(file(&conn, "p", "pom.xml").unwrap().unwrap().1.is_some());
        assert_eq!(file(&conn, "p", "nope").unwrap(), None);
    }

    #[test]
    fn catalog_projects_are_listed_without_link() {
        let pool = db::test_pool();
        let conn = pool.get().unwrap();
        conn.execute(
            "INSERT INTO code_catalog (project_key, name) VALUES ('acme_web', 'Acme Web'), ('acme_api', 'Acme API')",
            [],
        )
        .unwrap();
        crate::sonar::add_link(
            &conn,
            "acme/api",
            &crate::sonar::Project { key: "acme_api".into(), name: "Acme API".into() },
            "test",
        )
        .unwrap();
        let listed: Vec<_> = projects(&conn).unwrap().into_iter().map(|p| (p.key, p.source, p.repositories)).collect();
        assert_eq!(
            listed,
            [
                ("acme_api".to_owned(), "SonarQube", vec!["acme/api".to_owned()]),
                ("acme_web".to_owned(), "SonarQube", Vec::new())
            ]
        );
        assert!(catalog_stale(None));
        assert!(!catalog_stale(Some(&db::now())));
        assert!(catalog_stale(Some("2020-01-01T00:00:00Z")));
    }

    #[test]
    fn search_combines_criteria() {
        let pool = db::test_pool();
        let conn = pool.get().unwrap();
        seed(&conn);
        let c = |f: &dyn Fn(&mut Criteria)| {
            let mut c = Criteria::default();
            f(&mut c);
            search(&conn, &c).unwrap().0.into_iter().map(|r| r.path).collect::<Vec<_>>()
        };
        assert_eq!(c(&|c| c.text = "secret".into()), ["src/main/java/acme/Other.java"]);
        assert!(
            c(&|c| {
                c.text = "secret".into();
                c.case = true;
            })
            .is_empty()
        );
        assert_eq!(c(&|c| c.import = "org.springframework.web".into()), ["src/main/java/acme/Web.java"]);
        assert_eq!(c(&|c| c.call = "Registry.addResourceHandler".into()), ["src/main/java/acme/Web.java"]);
        assert_eq!(c(&|c| c.ext = ".xml".into()), ["pom.xml"]);
        assert_eq!(c(&|c| c.path = "ACME".into()).len(), 2);
        assert_eq!(c(&|c| c.path = "docs".into()), ["docs/guide.md"], "listed but not indexed");
        // All criteria must hold.
        assert!(
            c(&|c| {
                c.import = "org.springframework".into();
                c.text = "secret".into();
            })
            .is_empty()
        );
    }

    #[test]
    fn markdown_mermaid_blocks_are_drawn_escaped() {
        let md = "```mermaid
graph LR
  a[\"<b>x</b>\"] --> b
```

```rust
fn main() {}
```
";
        let html = render_markdown(md, &|p| p.to_owned(), &|_| None);
        assert!(
            html.contains(
                "<pre class=\"mermaid\">graph LR
  a[\"&lt;b&gt;x&lt;/b&gt;\"] --&gt; b
</pre>"
            ),
            "{html}"
        );
        assert!(html.contains("<code class=\"language-rust\">"), "{html}");
    }

    #[test]
    fn markdown_is_rendered_safely() {
        let md = "# Titre\n\n<script>alert(1)</script>\n\n[doc](docs/guide.md) [x](javascript:alert(1)) \
                  [web](https://example.com) ![logo](img/logo.png) ![ext](https://example.com/a.png)\n";
        let html = render_markdown(md, &|p| format!("/code/file?path={p}"), &|_| None);
        assert!(html.contains("<h1>Titre</h1>"));
        assert!(!html.contains("<script>"));
        assert!(html.contains("&lt;script&gt;"));
        assert!(html.contains(r#"href="/code/file?path=docs/guide.md""#));
        assert!(!html.contains("javascript:"));
        assert!(html.contains(r#"href="https://example.com""#));
        assert!(!html.contains("<img"));
        let html = render_markdown(md, &|p| format!("/code/file?path={p}"), &|p| Some(format!("/code/raw?path={p}")));
        assert!(html.contains(r#"<img src="/code/raw?path=img/logo.png" alt="logo""#), "{html}");
        assert!(!html.contains(r#"<img src="https://"#), "external images stay links");
        assert_eq!(view_kind("docs/README.MD"), "markdown");
        assert_eq!(view_kind("a/logo.svg"), "image");
        assert_eq!(view_kind("a/b.pdf"), "pdf");
        assert_eq!(view_kind("src/main.rs"), "code");
        assert_eq!(media_type("Makefile"), None);
        let html = render_markdown(md, &|p| format!("/code/file?path={p}"), &|p| Some(format!("/code/raw?path={p}")));
        assert!(html.contains(r#"<img src="/code/raw?path=img/logo.png" alt="logo""#), "{html}");
        assert!(!html.contains(r#"<img src="https://"#), "external images stay links");
        assert_eq!(view_kind("docs/README.MD"), "markdown");
        assert_eq!(view_kind("a/logo.svg"), "image");
        assert_eq!(view_kind("a/b.pdf"), "pdf");
        assert_eq!(view_kind("src/main.rs"), "code");
        assert_eq!(media_type("Makefile"), None);
        assert_eq!(join_path("a/b", "../c/d.md#x"), "a/c/d.md");
        assert_eq!(join_path("a", "../../x"), "x");
        assert_eq!(normalize_dir("/a/b/"), "a/b/");
    }
}
