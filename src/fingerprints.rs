//! Artifact fingerprints and image <-> project link suggestions (spec 001,
//! US3). An image and the project that built it share artifacts, not
//! sources: the Maven coordinates of the archive, its file name, the paths
//! its Dockerfile copies. Each common fingerprint adds points (research D4);
//! a suggestion only becomes a link when a person accepts it.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::LazyLock;

use anyhow::Result;
use regex::Regex;
use serde::{Deserialize, Serialize};

use crate::db::{self, sql::Connection, sql::params};
use crate::state::AppState;

/// Projects read per refresh.
const MAX_PROJECTS: usize = 300;
/// Manifests read per project.
const MAX_MANIFESTS: usize = 8;
/// Below this score nothing is proposed: a single common path (20) is not enough.
const MIN_SCORE: i64 = 25;

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Fingerprint {
    /// `maven`, `archive` (file name), `path` (absolute path in the image),
    /// `npm`, `go`, `composer`, `cargo`.
    pub kind: String,
    pub ident: String,
    pub version: Option<String>,
    pub location: String,
}

fn fp(kind: &str, ident: impl Into<String>, version: Option<String>, location: &str) -> Fingerprint {
    Fingerprint { kind: kind.to_owned(), ident: ident.into(), version, location: location.to_owned() }
}

// ── project side ────────────────────────────────────────────────────────

static POM_STRIP: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?s)<parent\b.*?</parent>|<dependencies\b.*?</dependencies>|<dependencyManagement\b.*?</dependencyManagement>|<build\b.*?</build>|<profiles\b.*?</profiles>|<modules\b.*?</modules>|<reporting\b.*?</reporting>|<pluginRepositories\b.*?</pluginRepositories>|<repositories\b.*?</repositories>",
    )
    .unwrap()
});
static POM_PARENT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?s)<parent\b.*?</parent>").unwrap());
static TAG: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"<(groupId|artifactId|version|finalName)>\s*([^<\s]+)\s*</").unwrap());
static GRADLE_GROUP: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?m)^\s*group\s*=?\s*['"]([^'"]+)['"]"#).unwrap());
static GRADLE_NAME: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"rootProject\.name\s*=\s*['"]([^'"]+)['"]"#).unwrap());
static GO_MODULE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?m)^module\s+(\S+)").unwrap());
static CARGO_NAME: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?s)\[package\][^\[]*?\bname\s*=\s*"([^"]+)""#).unwrap());

fn first_tag<'a>(text: &'a str, tag: &str) -> Option<&'a str> {
    TAG.captures_iter(text).find(|c| &c[1] == tag).map(|c| c.get(2).map_or("", |m| m.as_str()))
}

/// Fingerprints of one project file.
pub fn from_project_file(path: &str, text: &str) -> Vec<Fingerprint> {
    let name = path.rsplit('/').next().unwrap_or(path).to_ascii_lowercase();
    let mut out = Vec::new();
    match name.as_str() {
        "pom.xml" => {
            let own = POM_STRIP.replace_all(text, "");
            let parent = POM_PARENT.find(text).map(|m| m.as_str()).unwrap_or_default();
            let group = first_tag(&own, "groupId").or_else(|| first_tag(parent, "groupId"));
            if let (Some(group), Some(artifact)) = (group, first_tag(&own, "artifactId")) {
                let version = first_tag(&own, "version").map(str::to_owned);
                out.push(fp("maven", format!("{group}:{artifact}"), version, path));
            }
            if let Some(final_name) = first_tag(text, "finalName").filter(|n| !n.contains("${")) {
                out.push(fp("archive", final_name.to_owned(), None, path));
            }
        }
        "build.gradle" | "build.gradle.kts" => {
            if let Some(g) = GRADLE_GROUP.captures(text) {
                out.push(fp("maven-group", g[1].to_owned(), None, path));
            }
        }
        "settings.gradle" | "settings.gradle.kts" => {
            if let Some(n) = GRADLE_NAME.captures(text) {
                out.push(fp("artifact", n[1].to_owned(), None, path));
            }
        }
        "package.json" => {
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(text)
                && let Some(n) = v["name"].as_str()
            {
                out.push(fp("npm", n, v["version"].as_str().map(str::to_owned), path));
            }
        }
        "composer.json" => {
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(text)
                && let Some(n) = v["name"].as_str()
            {
                out.push(fp("composer", n, None, path));
            }
        }
        "go.mod" => {
            if let Some(m) = GO_MODULE.captures(text) {
                out.push(fp("go", m[1].to_owned(), None, path));
            }
        }
        "cargo.toml" => {
            if let Some(n) = CARGO_NAME.captures(text) {
                out.push(fp("cargo", n[1].to_owned(), None, path));
            }
        }
        _ if name == "dockerfile" || name.starts_with("dockerfile.") || name.ends_with(".dockerfile") => {
            out.extend(dockerfile(path, text));
        }
        _ => {}
    }
    out
}

/// Absolute destinations of `COPY` / `ADD`, and the archive names copied.
fn dockerfile(path: &str, text: &str) -> Vec<Fingerprint> {
    let mut out = Vec::new();
    let mut workdir = String::from("/");
    for line in text.lines() {
        let words: Vec<&str> = line.split_whitespace().filter(|w| !w.starts_with("--")).collect();
        let Some(op) = words.first().map(|w| w.to_ascii_uppercase()) else { continue };
        if op == "WORKDIR" {
            if let Some(dir) = words.get(1) {
                workdir = if dir.starts_with('/') {
                    (*dir).to_owned()
                } else {
                    format!("{}/{dir}", workdir.trim_end_matches('/'))
                };
            }
            continue;
        }
        if (op != "COPY" && op != "ADD") || words.len() < 3 {
            continue;
        }
        let dest = words[words.len() - 1].trim_matches(['"', '[', ']', ',']);
        let dest = if dest.starts_with('/') {
            dest.to_owned()
        } else {
            format!("{}/{}", workdir.trim_end_matches('/'), dest.trim_start_matches("./"))
        };
        for src in &words[1..words.len() - 1] {
            let file = src.trim_matches(['"', '[', ']', ',']).rsplit('/').next().unwrap_or_default();
            if is_archive(file) && !file.contains('*') {
                out.push(fp("archive", file.trim_end_matches(".jar").trim_end_matches(".war").to_owned(), None, path));
            }
        }
        let target = if dest.ends_with('/') {
            let file = words[words.len() - 2].trim_matches(['"', '[', ']', ',']).rsplit('/').next().unwrap_or_default();
            if is_archive(file) && !file.contains('*') { format!("{dest}{file}") } else { dest.clone() }
        } else {
            dest.clone()
        };
        out.push(fp("path", target.trim_end_matches('/').to_owned(), None, path));
    }
    out
}

fn is_archive(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    n.ends_with(".jar") || n.ends_with(".war") || n.ends_with(".ear")
}

/// Root-level manifests and Dockerfiles worth reading (at most two folders deep).
fn wanted(path: &str) -> bool {
    let depth = path.matches('/').count();
    let name = path.rsplit('/').next().unwrap_or(path).to_ascii_lowercase();
    depth <= 2
        && (matches!(
            name.as_str(),
            "pom.xml"
                | "build.gradle"
                | "build.gradle.kts"
                | "settings.gradle"
                | "settings.gradle.kts"
                | "package.json"
                | "composer.json"
                | "go.mod"
                | "cargo.toml"
                | "dockerfile"
        ) || name.starts_with("dockerfile.")
            || name.ends_with(".dockerfile"))
        && !path.contains("node_modules/")
        && !path.contains("vendor/")
}

// ── image side ──────────────────────────────────────────────────────────

/// Fingerprints of the images of a repository: archive paths and names from
/// Inspector, Maven coordinates from the cached binary analyses.
pub fn image_fingerprints(conn: &Connection, repository: &str) -> Result<Vec<Fingerprint>> {
    let mut out = BTreeSet::new();
    if let Some(current) = crate::queries::current_scans(conn)?.0 {
        let mut stmt = conn.prepare(
            "SELECT DISTINCT p.file_path FROM findings f JOIN finding_packages p ON p.finding_id = f.id
              WHERE f.scan_id = ?1 AND f.repository_name = ?2 AND p.file_path IS NOT NULL",
        )?;
        for path in stmt.query_map(params![current, repository], |r| r.get::<_, String>(0))? {
            let path = path?;
            if let Some((archive, _)) = crate::binary::split_path(&path) {
                let location = format!("/{archive}");
                out.insert(fp("path", location.clone(), None, &location));
                let file = archive.rsplit('/').next().unwrap_or_default();
                out.insert(fp("archive", strip_archive(file), None, &location));
            }
        }
    }
    let prefix = format!("{repository}@");
    let mut stmt = conn.prepare(
        "SELECT a.result, f.facts FROM binary_analyses a
           JOIN binary_facts f ON f.layer = a.result::jsonb ->> 'layer' AND f.archive = a.result::jsonb ->> 'archive'
          WHERE a.status = 'done' AND substr(a.target_key, 1, length(?1)) = ?1",
    )?;
    for row in stmt.query_map([&prefix], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))? {
        let (result, facts) = row?;
        let archive = serde_json::from_str::<serde_json::Value>(&result)
            .ok()
            .and_then(|v| v["archive"].as_str().map(str::to_owned))
            .unwrap_or_default();
        let Ok(facts) = serde_json::from_str::<crate::binary::ArchiveFacts>(&facts) else { continue };
        for m in facts.maven.iter().filter(|m| m.jar.is_none()) {
            let location = format!("/{archive}");
            out.insert(fp("maven", format!("{}:{}", m.group, m.artifact), m.version.clone(), &location));
        }
    }
    Ok(out.into_iter().collect())
}

/// `portal-api-2.3.1.jar` → `portal-api-2.3.1`.
fn strip_archive(file: &str) -> String {
    let lower = file.to_ascii_lowercase();
    for ext in [".jar", ".war", ".ear"] {
        if lower.ends_with(ext) {
            return file[..file.len() - ext.len()].to_owned();
        }
    }
    file.to_owned()
}

// ── scoring ─────────────────────────────────────────────────────────────

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Evidence {
    pub kind: String,
    pub image_side: String,
    pub project_side: String,
    pub points: i64,
}

fn simple_name(s: &str) -> String {
    s.rsplit('/').next().unwrap_or(s).to_ascii_lowercase().replace(['_', '.', ' '], "-")
}

/// Score of a project for an image, with the evidence behind it.
pub fn score(
    repository: &str,
    image: &[Fingerprint],
    project_name: &str,
    project: &[Fingerprint],
) -> (i64, Vec<Evidence>) {
    let mut evidence = Vec::new();
    let mut add = |kind: &str, i: String, p: String, points: i64| {
        if !evidence.iter().any(|e: &Evidence| e.kind == kind && e.image_side == i) {
            evidence.push(Evidence { kind: kind.to_owned(), image_side: i, project_side: p, points });
        }
    };
    let of = |fps: &[Fingerprint], kind: &str| fps.iter().filter(|f| f.kind == kind).cloned().collect::<Vec<_>>();
    let (img_maven, img_archives, img_paths) = (of(image, "maven"), of(image, "archive"), of(image, "path"));
    let proj_maven = of(project, "maven");
    for im in &img_maven {
        let (ig, ia) = im.ident.split_once(':').unwrap_or(("", &im.ident));
        for pm in &proj_maven {
            let (pg, pa) = pm.ident.split_once(':').unwrap_or(("", &pm.ident));
            if ia == pa && ig == pg {
                add(
                    "maven",
                    format!("{} contient {}", im.location, im.ident),
                    format!("{} déclare {}", pm.location, pm.ident),
                    60,
                );
            } else if ia == pa {
                add(
                    "artifact",
                    format!("{} contient {}", im.location, im.ident),
                    format!("{} déclare {}", pm.location, pm.ident),
                    35,
                );
            }
        }
        for g in of(project, "maven-group").iter().filter(|g| g.ident == ig) {
            add(
                "group",
                format!("{} contient {}", im.location, im.ident),
                format!("{} : group {}", g.location, g.ident),
                15,
            );
        }
    }
    // Archive names: `finalName`, the artifactId, or a copied archive.
    let mut names: Vec<(String, String)> = Vec::new();
    for f in project.iter().filter(|f| matches!(f.kind.as_str(), "archive" | "artifact")) {
        names.push((f.ident.to_ascii_lowercase(), format!("{} : {}", f.location, f.ident)));
    }
    for m in &proj_maven {
        let artifact = m.ident.split_once(':').map_or(m.ident.as_str(), |(_, a)| a);
        names.push((artifact.to_ascii_lowercase(), format!("{} : artifactId {artifact}", m.location)));
    }
    for ia in &img_archives {
        let file = ia.ident.to_ascii_lowercase();
        let generic = matches!(file.as_str(), "app" | "application" | "service" | "server" | "main" | "root");
        if let Some((_, where_)) = names.iter().find(|(n, _)| {
            !generic && (file == *n || file.strip_prefix(n.as_str()).is_some_and(|r| r.starts_with('-')))
        }) {
            add("archive", format!("archive {}", ia.location), where_.clone(), 25);
        }
    }
    for pp in of(project, "path") {
        if let Some(ip) =
            img_paths.iter().find(|ip| ip.ident == pp.ident || ip.ident.starts_with(&format!("{}/", pp.ident)))
        {
            add("path", format!("fichier {}", ip.ident), format!("{} copie vers {}", pp.location, pp.ident), 20);
        }
    }
    if simple_name(repository) == simple_name(project_name) {
        add("name", format!("dépôt {repository}"), format!("projet {project_name}"), 10);
    }
    let total = evidence.iter().map(|e| e.points).sum::<i64>().min(100);
    (total, evidence)
}

// ── refresh and decisions ───────────────────────────────────────────────

#[derive(Clone, Debug, Serialize)]
pub struct Suggestion {
    pub repository: String,
    pub project_key: String,
    pub project_name: String,
    pub score: i64,
    pub evidence: Vec<Evidence>,
    pub state: String,
    pub computed_at: String,
}

/// Suggestions of one repository, or the proposed ones of all repositories.
pub fn suggestions(conn: &Connection, repository: Option<&str>) -> Result<Vec<Suggestion>> {
    let mut stmt = conn.prepare(
        "SELECT repository, project_key, project_name, score, evidence, state, computed_at FROM link_suggestions
          WHERE (?1 IS NULL AND state = 'proposed') OR repository = ?1
          ORDER BY repository, score DESC, project_name",
    )?;
    let rows = stmt.query_map([repository], |r| {
        let evidence: String = r.get(4)?;
        Ok(Suggestion {
            repository: r.get(0)?,
            project_key: r.get(1)?,
            project_name: r.get(2)?,
            score: r.get(3)?,
            evidence: serde_json::from_str(&evidence).unwrap_or_default(),
            state: r.get(5)?,
            computed_at: r.get(6)?,
        })
    })?;
    Ok(rows.collect::<Result<_, _>>()?)
}

/// Accept (creates the link) or reject (never proposed again) a suggestion.
pub fn decide(conn: &Connection, repository: &str, project_key: &str, accept: bool, by: &str) -> Result<bool> {
    let name: Option<String> = conn
        .query_row(
            "SELECT project_name FROM link_suggestions WHERE repository = ?1 AND project_key = ?2",
            params![repository, project_key],
            |r| r.get(0),
        )
        .ok();
    let Some(name) = name else { return Ok(false) };
    conn.execute(
        "UPDATE link_suggestions SET state = ?3, decided_by = ?4, decided_at = ?5 WHERE repository = ?1 AND project_key = ?2",
        params![repository, project_key, if accept { "accepted" } else { "rejected" }, by, db::now()],
    )?;
    if accept {
        let project = crate::sonar::Project { key: project_key.to_owned(), name };
        crate::sonar::add_link(conn, repository, &project, by)?;
    }
    Ok(true)
}

static REFRESHING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

pub fn try_start_refresh() -> bool {
    !REFRESHING.swap(true, std::sync::atomic::Ordering::SeqCst)
}

/// Status of the last refresh, shown on the Projects page.
pub fn status(conn: &Connection) -> Result<Option<serde_json::Value>> {
    Ok(db::meta_get(conn, "link_suggestions_status")?.and_then(|s| serde_json::from_str(&s).ok()))
}

async fn set_status(state: &AppState, value: serde_json::Value) {
    let _ =
        db::run(&state.pool, move |conn| Ok(db::meta_set(conn, "link_suggestions_status", &value.to_string())?)).await;
}

/// Read the manifests of every visible project (cached per revision), then
/// score every repository of the current scan. Background task; the caller
/// must have won [`try_start_refresh`].
pub async fn refresh(state: AppState, by: String) {
    set_status(&state, serde_json::json!({ "running": true, "started_at": db::now(), "by": by })).await;
    let outcome = refresh_inner(&state).await;
    REFRESHING.store(false, std::sync::atomic::Ordering::SeqCst);
    let value = match &outcome {
        Ok((projects, repos, problems)) => {
            tracing::info!(
                projets = projects,
                depots = repos,
                problemes = problems.len(),
                "suggestions de liens calculées"
            );
            serde_json::json!({ "running": false, "finished_at": db::now(), "by": by, "projects": projects,
                                "repositories": repos, "problems": problems.iter().take(10).collect::<Vec<_>>() })
        }
        Err(err) => {
            tracing::warn!(error = %format!("{err:#}"), "suggestions de liens en échec");
            serde_json::json!({ "running": false, "finished_at": db::now(), "by": by, "error": format!("{err:#}") })
        }
    };
    set_status(&state, value).await;
}

async fn refresh_inner(state: &AppState) -> Result<(usize, usize, Vec<String>)> {
    let secrets = state.secrets.clone();
    let (sonar, gitlab) = db::run(&state.pool, move |conn| {
        Ok((crate::sonar::load(conn, &secrets)?, crate::gitlab::load(conn, &secrets)?))
    })
    .await?;
    let mut projects: Vec<(String, String)> = Vec::new();
    let mut problems = Vec::new();
    if let Some(server) = &sonar {
        match crate::sonar::projects(&state.http, server).await {
            Ok(list) => projects.extend(list.into_iter().map(|p| (p.key, p.name))),
            Err(e) => problems.push(format!("SonarQube : {e:#}")),
        }
    }
    if let Some(server) = &gitlab {
        match crate::gitlab::projects(&state.http, server).await {
            Ok(list) => {
                projects.extend(list.into_iter().map(|p| (crate::gitlab::link_key(p.id), p.path_with_namespace)))
            }
            Err(e) => problems.push(format!("GitLab : {e:#}")),
        }
    }
    let secrets = state.secrets.clone();
    let gitea = db::run(&state.pool, move |conn| crate::gitea::load(conn, &secrets)).await?;
    if let Some(server) = &gitea {
        match crate::gitea::projects(&state.http, server).await {
            Ok(list) => projects.extend(list.into_iter().map(|p| (crate::gitea::link_key(p.id), p.full_name))),
            Err(e) => problems.push(format!("Gitea : {e:#}")),
        }
    }
    projects.truncate(MAX_PROJECTS);

    let mut by_project: HashMap<String, Vec<Fingerprint>> = HashMap::new();
    for (key, name) in &projects {
        match project_fingerprints(state, key, sonar.as_ref(), gitlab.as_ref()).await {
            Ok(fps) => {
                by_project.insert(key.clone(), fps);
            }
            Err(e) => problems.push(format!("{name} : {e:#}")),
        }
    }

    let names: BTreeMap<String, String> = projects.into_iter().collect();
    let count = by_project.len();
    let repos = db::run(&state.pool, move |conn| {
        let Some(current) = crate::queries::current_scans(conn)?.0 else { return Ok(0) };
        let repos: Vec<String> = {
            let mut stmt = conn.prepare(
                "SELECT DISTINCT repository_name FROM findings WHERE scan_id = ?1 AND repository_name IS NOT NULL",
            )?;
            stmt.query_map([current], |r| r.get(0))?.collect::<Result<_, _>>()?
        };
        let linked: BTreeSet<(String, String)> =
            crate::sonar::links(conn)?.into_iter().map(|l| (l.repository_name, l.project_key)).collect();
        let now = db::now();
        for repo in &repos {
            let image = image_fingerprints(conn, repo)?;
            for (key, fps) in &by_project {
                let name = names.get(key).cloned().unwrap_or_else(|| key.clone());
                let (points, evidence) = score(repo, &image, &name, fps);
                if points < MIN_SCORE || linked.contains(&(repo.clone(), key.clone())) {
                    conn.execute(
                        "DELETE FROM link_suggestions WHERE repository = ?1 AND project_key = ?2 AND state = 'proposed'",
                        params![repo, key],
                    )?;
                    continue;
                }
                conn.execute(
                    "INSERT INTO link_suggestions (repository, project_key, project_name, score, evidence, state, computed_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, 'proposed', ?6)
                     ON CONFLICT(org_id, repository, project_key) DO UPDATE SET project_name = excluded.project_name,
                       score = excluded.score, evidence = excluded.evidence, computed_at = excluded.computed_at",
                    params![repo, key, name, points, serde_json::to_string(&evidence)?, now],
                )?;
            }
        }
        Ok(repos.len())
    })
    .await?;
    Ok((count, repos, problems))
}

/// Manifests of a project, cached in `artifact_fingerprints` per revision.
async fn project_fingerprints(
    state: &AppState,
    key: &str,
    sonar: Option<&crate::sonar::Server>,
    gitlab: Option<&crate::gitlab::Server>,
) -> Result<Vec<Fingerprint>> {
    let source = crate::api::code_source(state, key, sonar, gitlab).await?;
    let revision = source.revision(&state.http).await?;
    let owner = key.to_owned();
    if let Some(rev) = revision.clone() {
        let cached = db::run(&state.pool, move |conn| {
            let mut stmt = conn.prepare(
                "SELECT kind, ident, version, location, revision FROM artifact_fingerprints WHERE side = 'project' AND owner = ?1",
            )?;
            let rows = stmt
                .query_map([&owner], |r| {
                    Ok((fp(&r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get(2)?, &r.get::<_, String>(3)?), r.get::<_, Option<String>>(4)?))
                })?
                .collect::<Result<Vec<_>, _>>()?;
            Ok((!rows.is_empty() && rows.iter().all(|(_, r)| r.as_deref() == Some(rev.as_str())))
                .then(|| rows.into_iter().map(|(f, _)| f).filter(|f| f.kind != "none").collect::<Vec<_>>()))
        })
        .await?;
        if let Some(fps) = cached {
            return Ok(fps);
        }
    }
    let (files, _) = source.files(&state.http).await?;
    let mut out = Vec::new();
    for file in files.iter().filter(|f| wanted(&f.path)).take(MAX_MANIFESTS) {
        if let Some(text) = source.read(&state.http, file).await? {
            out.extend(from_project_file(&file.path, &text));
        }
    }
    let (owner, stored, rev) = (key.to_owned(), out.clone(), revision);
    db::run(&state.pool, move |conn| {
        conn.execute("DELETE FROM artifact_fingerprints WHERE side = 'project' AND owner = ?1", [&owner])?;
        // An empty marker keeps "nothing found" cached too.
        let rows = if stored.is_empty() { vec![fp("none", "", None, "")] } else { stored };
        for f in rows {
            conn.execute(
                "INSERT INTO artifact_fingerprints (side, owner, kind, ident, version, location, revision)
                 VALUES ('project', ?1, ?2, ?3, ?4, ?5, ?6)",
                params![owner, f.kind, f.ident, f.version, f.location, rev],
            )?;
        }
        Ok(())
    })
    .await?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const POM: &str = "<project>\n  <parent><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-parent</artifactId></parent>\n  <groupId>acme</groupId>\n  <artifactId>portal-api</artifactId>\n  <version>2.3.1</version>\n  <dependencies><dependency><groupId>x</groupId><artifactId>y</artifactId></dependency></dependencies>\n  <build><finalName>portal-api</finalName></build>\n</project>\n";

    #[test]
    fn reads_project_manifests() {
        let fps = from_project_file("pom.xml", POM);
        assert!(fps.contains(&fp("maven", "acme:portal-api", Some("2.3.1".into()), "pom.xml")));
        assert!(fps.iter().any(|f| f.kind == "archive" && f.ident == "portal-api"));
        // groupId inherited from the parent when the project has none.
        let inherited = "<project><parent><groupId>acme</groupId></parent><artifactId>child</artifactId></project>";
        assert_eq!(from_project_file("svc/pom.xml", inherited)[0].ident, "acme:child");
        assert_eq!(
            from_project_file("go.mod", "module github.com/acme/fb\n\ngo 1.22\n")[0].ident,
            "github.com/acme/fb"
        );
        assert_eq!(
            from_project_file("package.json", r#"{"name":"@acme/web","version":"1.0.0"}"#)[0].ident,
            "@acme/web"
        );
        assert_eq!(
            from_project_file("Cargo.toml", "[package]\nname = \"pathos\"\nversion = \"1\"\n")[0].ident,
            "pathos"
        );
        let docker = "FROM eclipse-temurin:21\nWORKDIR /app\nCOPY --chown=1000 target/portal-api.jar app.jar\nCOPY conf/ /etc/portal/\n";
        let d = from_project_file("Dockerfile", docker);
        assert!(d.contains(&fp("path", "/app/app.jar", None, "Dockerfile")));
        assert!(d.contains(&fp("archive", "portal-api", None, "Dockerfile")));
        assert!(d.contains(&fp("path", "/etc/portal", None, "Dockerfile")));
        assert!(
            wanted("pom.xml")
                && wanted("api/Dockerfile")
                && !wanted("a/b/c/pom.xml")
                && !wanted("node_modules/x/package.json")
        );
    }

    #[test]
    fn scores_common_artifacts() {
        let image = vec![
            fp("maven", "acme:portal-api", Some("2.3.1".into()), "/app/app.jar"),
            fp("path", "/app/app.jar", None, "/app/app.jar"),
            fp("archive", "app", None, "/app/app.jar"),
        ];
        let project = [
            from_project_file("pom.xml", POM),
            from_project_file("Dockerfile", "WORKDIR /app\nCOPY target/portal-api.jar app.jar\n"),
        ]
        .concat();
        let (points, evidence) = score("portal/api", &image, "acme/portal-api", &project);
        assert_eq!(points, 80, "{evidence:?}");
        assert!(evidence.iter().any(|e| e.kind == "maven"));
        assert!(evidence.iter().any(|e| e.kind == "path"));
        // A generic archive name (`app.jar`) proves nothing by itself.
        assert!(!evidence.iter().any(|e| e.kind == "archive"));
        let (other, _) = score(
            "portal/api",
            &image,
            "acme/billing",
            &from_project_file("pom.xml", "<project><groupId>acme</groupId><artifactId>billing</artifactId></project>"),
        );
        assert!(other < MIN_SCORE);
    }

    #[test]
    fn decisions_are_kept() {
        let pool = crate::db::test_pool();
        let conn = pool.get().unwrap();
        conn.execute(
            "INSERT INTO link_suggestions (repository, project_key, project_name, score, evidence, computed_at)
             VALUES ('portal/api', 'gitlab:101', 'acme/portal-api', 80, '[]', 'now')",
            [],
        )
        .unwrap();
        assert!(decide(&conn, "portal/api", "gitlab:101", true, "admin").unwrap());
        assert_eq!(suggestions(&conn, Some("portal/api")).unwrap()[0].state, "accepted");
        assert!(suggestions(&conn, None).unwrap().is_empty());
        assert_eq!(crate::sonar::links(&conn).unwrap()[0].project_key, "gitlab:101");
        assert!(!decide(&conn, "portal/api", "unknown", false, "admin").unwrap());
    }
}
