//! Layer of a vulnerable package: the operating system of the image, the
//! container (base image, runtimes, servers) or the application itself.
//! Decided when read, never stored, so that an administrator's rule applies
//! at once (spec 001, research D1–D3):
//!
//! 1. the most specific rule;
//! 2. an operating-system package type;
//! 3. a known runtime or server path (`/usr/local/tomcat/lib/`, JDK, npm…);
//! 4. a known application path (archives, `WEB-INF`, `node_modules`…);
//! 5. the origin of the image layer holding the file (base or application);
//! 6. otherwise unknown, saying what is missing.

use std::collections::{BTreeMap, HashMap};

use anyhow::{Result, anyhow, bail};
use serde::{Deserialize, Serialize};

use crate::db::{self, sql::Connection, sql::params};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Layer {
    Os,
    Container,
    Application,
    Unknown,
}

pub const LAYERS: [Layer; 4] = [Layer::Os, Layer::Container, Layer::Application, Layer::Unknown];

impl Layer {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Os => "os",
            Self::Container => "container",
            Self::Application => "application",
            Self::Unknown => "unknown",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Os => "OS",
            Self::Container => "Conteneur",
            Self::Application => "Application",
            Self::Unknown => "Indéterminé",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        LAYERS.into_iter().find(|l| l.as_str() == s.trim().to_ascii_lowercase())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Source {
    Rule,
    PackageType,
    RuntimePath,
    AppPath,
    LayerOrigin,
    Missing,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Classification {
    pub value: Layer,
    pub reason: String,
    pub source: Source,
}

fn class(value: Layer, source: Source, reason: impl Into<String>) -> Classification {
    Classification { value, reason: reason.into(), source }
}

// ── rules ───────────────────────────────────────────────────────────────

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Rule {
    pub id: i64,
    pub repository: Option<String>,
    pub path_prefix: Option<String>,
    pub package_manager: Option<String>,
    pub layer: Layer,
    pub note: String,
    pub created_by: String,
    pub created_at: String,
}

impl Rule {
    /// Higher is more specific: a repository, then the longest prefix, then a
    /// package type.
    fn specificity(&self) -> (bool, usize, bool) {
        (self.repository.is_some(), self.path_prefix.as_ref().map_or(0, String::len), self.package_manager.is_some())
    }

    fn matches(&self, repo: Option<&str>, manager: Option<&str>, path: Option<&str>) -> bool {
        if let Some(r) = &self.repository
            && repo != Some(r.as_str())
        {
            return false;
        }
        if let Some(m) = &self.package_manager
            && !manager.is_some_and(|x| x.eq_ignore_ascii_case(m))
        {
            return false;
        }
        if let Some(prefix) = &self.path_prefix {
            let Some(path) = path else { return false };
            if !(path == prefix || path.strip_prefix(prefix.as_str()).is_some_and(|rest| rest.starts_with('/'))) {
                return false;
            }
        }
        true
    }
}

/// `/usr/local/tomcat/webapps/` → `/usr/local/tomcat/webapps`.
pub fn normalize_prefix(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return None;
    }
    Some(if trimmed.starts_with('/') { trimmed.to_owned() } else { format!("/{trimmed}") })
}

#[derive(Clone, Debug, Default)]
pub struct Rules(pub Vec<Rule>);

impl Rules {
    pub fn load(conn: &Connection) -> Result<Self> {
        let mut stmt = conn.prepare(
            "SELECT id, repository, path_prefix, package_manager, layer, note, created_by, created_at
               FROM layer_rules ORDER BY id",
        )?;
        let rows = stmt.query_map([], |r| {
            let layer: String = r.get(4)?;
            Ok(Rule {
                id: r.get(0)?,
                repository: r.get(1)?,
                path_prefix: r.get(2)?,
                package_manager: r.get(3)?,
                layer: Layer::parse(&layer).unwrap_or(Layer::Unknown),
                note: r.get::<_, Option<String>>(5)?.unwrap_or_default(),
                created_by: r.get(6)?,
                created_at: r.get(7)?,
            })
        })?;
        Ok(Self(rows.collect::<Result<_, _>>()?))
    }

    fn find(&self, repo: Option<&str>, manager: Option<&str>, path: Option<&str>) -> Option<&Rule> {
        self.0.iter().filter(|r| r.matches(repo, manager, path)).max_by_key(|r| (r.specificity(), r.id))
    }

    /// Rules with the same criteria specificity and scope that disagree on the
    /// layer, by rule id.
    pub fn conflicts(&self) -> BTreeMap<i64, Vec<i64>> {
        let mut out: BTreeMap<i64, Vec<i64>> = BTreeMap::new();
        for a in &self.0 {
            for b in &self.0 {
                let same = a.id != b.id
                    && a.repository == b.repository
                    && a.path_prefix == b.path_prefix
                    && a.package_manager.as_deref().map(str::to_ascii_uppercase)
                        == b.package_manager.as_deref().map(str::to_ascii_uppercase)
                    && a.layer != b.layer;
                if same {
                    out.entry(a.id).or_default().push(b.id);
                }
            }
        }
        out
    }
}

pub struct NewRule {
    pub repository: Option<String>,
    pub path_prefix: Option<String>,
    pub package_manager: Option<String>,
    pub layer: Layer,
    pub note: String,
}

pub fn add_rule(conn: &Connection, rule: &NewRule, by: &str) -> Result<i64> {
    if rule.path_prefix.is_none() && rule.package_manager.is_none() {
        bail!("une règle demande un préfixe de chemin ou un type de paquet");
    }
    conn.execute(
        "INSERT INTO layer_rules (repository, path_prefix, package_manager, layer, note, created_by, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![rule.repository, rule.path_prefix, rule.package_manager, rule.layer.as_str(), rule.note, by, db::now()],
    )?;
    Ok(conn.last_insert_rowid()?)
}

pub fn delete_rule(conn: &Connection, id: i64) -> Result<()> {
    let n = conn.execute("DELETE FROM layer_rules WHERE id = ?1", [id])?;
    if n == 0 {
        return Err(anyhow!("règle inconnue"));
    }
    Ok(())
}

// ── image layer origins ─────────────────────────────────────────────────

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Origin {
    Base,
    Application,
    Unknown,
}

impl Origin {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Base => "base",
            Self::Application => "application",
            Self::Unknown => "unknown",
        }
    }

    fn parse(s: &str) -> Self {
        match s {
            "base" => Self::Base,
            "application" => Self::Application,
            _ => Self::Unknown,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ImageLayer {
    pub position: usize,
    pub digest: String,
    pub origin: Origin,
    pub reason: String,
}

/// Origin of each layer from the manifests of several images: a layer shared
/// by images of at least two repositories comes from a common base image,
/// and so does everything below the highest shared layer of an image.
pub fn origins(manifests: &[(String, String, Vec<String>)]) -> HashMap<String, Vec<ImageLayer>> {
    let mut repos_of: HashMap<&str, std::collections::BTreeSet<&str>> = HashMap::new();
    for (repo, _, layers) in manifests {
        for digest in layers {
            repos_of.entry(digest.as_str()).or_default().insert(repo.as_str());
        }
    }
    let shared = |d: &str| repos_of.get(d).map_or(0, |r| r.len());
    let mut out = HashMap::new();
    for (_, hash, layers) in manifests {
        let top_shared = layers.iter().rposition(|d| shared(d) >= 2);
        let list = layers
            .iter()
            .enumerate()
            .map(|(i, d)| {
                let n = shared(d);
                let (origin, reason) = match top_shared {
                    _ if n >= 2 => (Origin::Base, format!("couche partagée avec {n} dépôts")),
                    Some(top) if i < top => {
                        (Origin::Base, format!("sous la couche {} partagée avec d'autres dépôts", top + 1))
                    }
                    Some(_) => (Origin::Application, "ajoutée au-dessus de l'image de base".to_owned()),
                    None => (Origin::Unknown, "aucune couche partagée avec un autre dépôt".to_owned()),
                };
                ImageLayer { position: i, digest: d.clone(), origin, reason }
            })
            .collect();
        out.insert(hash.clone(), list);
    }
    out
}

pub fn store_layers(conn: &Connection, repository: &str, hash: &str, layers: &[ImageLayer]) -> Result<()> {
    conn.execute("DELETE FROM image_layers WHERE image_hash = ?1", [hash])?;
    let now = db::now();
    for l in layers {
        conn.execute(
            "INSERT INTO image_layers (image_hash, repository, position, digest, origin, reason, read_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![hash, repository, l.position as i64, l.digest, l.origin.as_str(), l.reason, now],
        )?;
    }
    Ok(())
}

pub fn image_layers(conn: &Connection, hash: &str) -> Result<(Option<String>, Vec<ImageLayer>)> {
    let mut stmt = conn.prepare(
        "SELECT position, digest, origin, reason, read_at FROM image_layers WHERE image_hash = ?1 ORDER BY position",
    )?;
    let mut read_at = None;
    let rows = stmt
        .query_map([hash], |r| {
            Ok((
                ImageLayer {
                    position: r.get::<_, i64>(0)? as usize,
                    digest: r.get(1)?,
                    origin: Origin::parse(&r.get::<_, String>(2)?),
                    reason: r.get(3)?,
                },
                r.get::<_, String>(4)?,
            ))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    let layers = rows
        .into_iter()
        .map(|(l, at)| {
            read_at = Some(at);
            l
        })
        .collect();
    Ok((read_at, layers))
}

/// Layer digests of an image manifest, bottom first.
pub fn manifest_layers(manifest: &str) -> Result<Vec<String>> {
    let value: serde_json::Value = serde_json::from_str(manifest).map_err(|e| anyhow!("manifeste illisible : {e}"))?;
    let layers =
        value["layers"].as_array().ok_or_else(|| anyhow!("manifeste sans couches (index multi-plateforme ?)"))?;
    Ok(layers.iter().filter_map(|l| l["digest"].as_str().map(str::to_owned)).collect())
}

/// One refresh of the layer origins at a time.
static REFRESHING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// `false` when a refresh is already running.
pub fn try_start_refresh() -> bool {
    !REFRESHING.swap(true, std::sync::atomic::Ordering::SeqCst)
}

/// Read the manifests of every ECR image of the current scan (one
/// `ecr:BatchGetImage` per 100 images of a repository, no layer download),
/// then classify their layers. Returns the images read and the problems met.
/// The caller must have won [`try_start_refresh`].
pub async fn refresh_origins(state: &crate::state::AppState) -> Result<(usize, Vec<String>)> {
    let outcome = refresh_inner(state).await;
    REFRESHING.store(false, std::sync::atomic::Ordering::SeqCst);
    outcome
}

async fn refresh_inner(state: &crate::state::AppState) -> Result<(usize, Vec<String>)> {
    let images: Vec<(String, String, String)> = db::run(&state.pool, |conn| {
        let Some(current) = crate::queries::current_scans(conn)?.0 else { return Ok(Vec::new()) };
        let mut stmt = conn.prepare(
            "SELECT repository_name, image_hash, MIN(resource_arn) FROM findings
              WHERE scan_id = ?1 AND repository_name IS NOT NULL AND image_hash LIKE 'sha256:%'
                AND resource_arn LIKE 'arn:aws:ecr:%'
              GROUP BY repository_name, image_hash",
        )?;
        let rows = stmt.query_map([current], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
        Ok(rows.collect::<Result<_, _>>()?)
    })
    .await?;
    let mut groups: BTreeMap<(String, String, String), Vec<String>> = BTreeMap::new();
    for (repo, hash, arn) in images {
        if let Some((region, account)) = crate::binary::ecr_arn(&arn) {
            groups.entry((region, account, repo)).or_default().push(hash);
        }
    }
    let (_, keys) = state.credentials.select().await?;
    let mut manifests: Vec<(String, String, Vec<String>)> = Vec::new();
    let mut problems = Vec::new();
    for ((region, account, repo), hashes) in groups {
        let ecr = crate::aws::ecr_client(state.credentials.base(), keys.as_ref(), &region);
        for chunk in hashes.chunks(100) {
            let ids = chunk
                .iter()
                .map(|h| aws_sdk_ecr::types::ImageIdentifier::builder().image_digest(h).build())
                .collect::<Vec<_>>();
            let out = ecr
                .batch_get_image()
                .registry_id(&account)
                .repository_name(&repo)
                .set_image_ids(Some(ids))
                .accepted_media_types("application/vnd.docker.distribution.manifest.v2+json")
                .accepted_media_types("application/vnd.oci.image.manifest.v1+json")
                .send()
                .await;
            let out = match out {
                Ok(o) => o,
                Err(e) => {
                    problems.push(format!("{repo} : ecr:BatchGetImage : {}", crate::aws::error_text(&e)));
                    continue;
                }
            };
            for image in out.images() {
                let hash = image.image_id().and_then(|i| i.image_digest()).unwrap_or_default().to_owned();
                match image.image_manifest().map(manifest_layers) {
                    Some(Ok(layers)) if !hash.is_empty() => manifests.push((repo.clone(), hash, layers)),
                    Some(Err(e)) => problems.push(format!("{repo}@{hash} : {e:#}")),
                    _ => {}
                }
            }
            for f in out.failures() {
                problems.push(format!("{repo} : {}", f.failure_reason().unwrap_or("image illisible")));
            }
        }
    }
    let count = manifests.len();
    let computed = origins(&manifests);
    db::run(&state.pool, move |conn| {
        for (repo, hash, _) in &manifests {
            if let Some(layers) = computed.get(hash) {
                store_layers(conn, repo, hash, layers)?;
            }
        }
        Ok(())
    })
    .await?;
    Ok((count, problems))
}

/// Read once per listing: rules and layer origins of every image.
#[derive(Clone, Debug, Default)]
pub struct Context {
    pub rules: Rules,
    /// (image hash, layer digest) → (position, count, origin, reason).
    origins: HashMap<(String, String), (usize, usize, Origin, String)>,
}

impl Context {
    pub fn load(conn: &Connection) -> Result<Self> {
        let mut counts: HashMap<String, usize> = HashMap::new();
        let mut stmt = conn.prepare("SELECT image_hash, digest, position, origin, reason FROM image_layers")?;
        let rows = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)? as usize,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                ))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        for (hash, ..) in &rows {
            *counts.entry(hash.clone()).or_default() += 1;
        }
        let origins = rows
            .into_iter()
            .map(|(hash, digest, pos, origin, reason)| {
                let n = counts[&hash];
                ((hash, digest), (pos, n, Origin::parse(&origin), reason))
            })
            .collect();
        Ok(Self { rules: Rules::load(conn)?, origins })
    }
}

// ── classification ──────────────────────────────────────────────────────

/// Runtimes, servers and tools of the image (prefix, what it is).
const RUNTIME_PATHS: &[(&str, &str)] = &[
    ("/usr/local/tomcat/lib/", "Tomcat"),
    ("/usr/local/tomcat/bin/", "Tomcat"),
    ("/opt/tomcat/lib/", "Tomcat"),
    ("/usr/share/tomcat", "Tomcat"),
    ("/opt/jboss/", "JBoss / WildFly"),
    ("/opt/wildfly/modules/", "WildFly"),
    ("/opt/keycloak/", "Keycloak"),
    ("/usr/lib/jvm/", "JDK / JRE"),
    ("/opt/java/", "JDK / JRE"),
    ("/usr/local/openjdk", "JDK / JRE"),
    ("/opt/jdk", "JDK / JRE"),
    ("/usr/local/lib/node_modules/npm/", "npm"),
    ("/usr/local/lib/node_modules/corepack/", "Node.js (corepack)"),
    ("/usr/lib/node_modules/npm/", "npm"),
    ("/usr/local/lib/node_modules/yarn/", "Yarn"),
    ("/opt/yarn", "Yarn"),
    ("/usr/local/bin/node", "Node.js"),
    ("/usr/local/lib/php/", "PHP"),
    ("/usr/local/bin/php", "PHP"),
    ("/usr/local/go/", "Go"),
    ("/usr/local/cargo/", "Rust (cargo)"),
    ("/usr/local/rustup/", "Rust (rustup)"),
    ("/usr/lib/python3", "Python du système"),
    ("/opt/bitnami/", "Bitnami"),
    ("/usr/share/", "fichiers du système"),
];

/// Where applications live (substring, what it is).
const APP_MARKERS: &[(&str, &str)] = &[
    ("/web-inf/", "archive web de l'application"),
    ("/boot-inf/", "archive Spring Boot de l'application"),
    ("/usr/local/tomcat/webapps/", "application déployée dans Tomcat"),
    ("/var/task/", "code de la fonction Lambda"),
    ("/var/www/", "application web"),
    ("/usr/src/app/", "répertoire de l'application"),
    ("/opt/app/", "répertoire de l'application"),
    ("/app/", "répertoire de l'application"),
    ("/srv/", "répertoire de l'application"),
    ("/home/", "répertoire de l'application"),
    ("/node_modules/", "dépendance npm de l'application"),
    ("/vendor/", "dépendance Composer de l'application"),
    ("/site-packages/", "dépendance Python installée"),
];

pub(crate) fn is_os_manager(manager: Option<&str>) -> bool {
    matches!(manager.unwrap_or_default().to_ascii_uppercase().as_str(), "OS" | "DPKG" | "RPM" | "APK")
}

fn is_archive(segment: &str) -> bool {
    let s = segment.to_ascii_lowercase();
    s.ends_with(".jar") || s.ends_with(".war") || s.ends_with(".ear")
}

/// Classify one package of one image. `layer_hash` is the image layer that
/// holds the file, when Inspector gives it.
pub fn classify(
    ctx: &Context,
    repo: Option<&str>,
    image_hash: Option<&str>,
    manager: Option<&str>,
    path: Option<&str>,
    layer_hash: Option<&str>,
) -> Classification {
    if let Some(rule) = ctx.rules.find(repo, manager, path) {
        let scope = rule.repository.as_deref().map_or_else(|| "toutes les images".to_owned(), |r| format!("dépôt {r}"));
        let what = rule
            .path_prefix
            .as_deref()
            .map(|p| format!("chemin {p}"))
            .or_else(|| rule.package_manager.as_deref().map(|m| format!("type {m}")))
            .unwrap_or_default();
        return class(rule.layer, Source::Rule, format!("règle n° {} ({scope}, {what})", rule.id));
    }
    if is_os_manager(manager) {
        return class(
            Layer::Os,
            Source::PackageType,
            format!("paquet du système ({})", manager.unwrap_or_default().to_ascii_lowercase()),
        );
    }
    if repo.is_some_and(|r| r.starts_with(crate::aws::LAMBDA_PREFIX)) {
        return class(Layer::Application, Source::AppPath, "code de la fonction Lambda (zip)");
    }
    if let Some(path) = path {
        let lower = path.to_ascii_lowercase();
        let lower = if lower.starts_with('/') { lower } else { format!("/{lower}") };
        // An application deployed under a runtime folder wins over the runtime.
        if let Some((_, what)) = APP_MARKERS.iter().take(3).find(|(m, _)| lower.contains(m)) {
            return class(Layer::Application, Source::AppPath, format!("{what} ({path})"));
        }
        if let Some((prefix, what)) = RUNTIME_PATHS.iter().find(|(p, _)| lower.starts_with(p)) {
            return class(Layer::Container, Source::RuntimePath, format!("{what} : chemin sous {prefix}"));
        }
        if let Some((_, what)) = APP_MARKERS.iter().skip(3).find(|(m, _)| lower.contains(m)) {
            return class(Layer::Application, Source::AppPath, format!("{what} ({path})"));
        }
        if lower.split('/').any(is_archive) {
            return class(
                Layer::Application,
                Source::AppPath,
                format!("archive hors des dossiers d'un runtime ({path})"),
            );
        }
    }
    if let (Some(hash), Some(digest)) = (image_hash, layer_hash)
        && let Some((pos, n, origin, reason)) = ctx.origins.get(&(hash.to_owned(), digest.to_owned()))
    {
        {
            let at = format!("couche {}/{n}", pos + 1);
            match origin {
                Origin::Base => {
                    return class(Layer::Container, Source::LayerOrigin, format!("{at}, image de base : {reason}"));
                }
                Origin::Application => {
                    return class(Layer::Application, Source::LayerOrigin, format!("{at}, ajoutée par l'application"));
                }
                Origin::Unknown => {}
            }
        }
    }
    let missing = match (path, layer_hash) {
        (None, None) => "Inspector ne donne ni chemin ni couche d'origine",
        (None, Some(_)) => "pas de chemin, origine de la couche non lue",
        (Some(_), None) => "chemin hors des dossiers connus, couche d'origine inconnue",
        (Some(_), Some(_)) => "chemin hors des dossiers connus, origine de la couche non lue",
    };
    class(Layer::Unknown, Source::Missing, missing)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn c(ctx: &Context, repo: &str, manager: &str, path: Option<&str>) -> (Layer, Source) {
        let r = classify(ctx, Some(repo), Some("sha256:img"), Some(manager), path, Some("sha256:l2"));
        (r.value, r.source)
    }

    #[test]
    fn classifies_by_type_and_path() {
        let ctx = Context::default();
        let cases: &[(&str, &str, Option<&str>, Layer, Source)] = &[
            ("portal/front", "DPKG", Some("/var/lib/dpkg/status"), Layer::Os, Source::PackageType),
            ("portal/front", "APK", None, Layer::Os, Source::PackageType),
            ("portal/front", "JAVA", Some("/usr/local/tomcat/lib/catalina.jar"), Layer::Container, Source::RuntimePath),
            (
                "portal/front",
                "JAVA",
                Some("/usr/local/tomcat/webapps/portal.war/WEB-INF/lib/spring-webmvc-6.1.10.jar"),
                Layer::Application,
                Source::AppPath,
            ),
            (
                "portal/api",
                "JAVA",
                Some("/app/app.jar/BOOT-INF/lib/httpclient5-5.4.1.jar"),
                Layer::Application,
                Source::AppPath,
            ),
            (
                "web",
                "NODEPKG",
                Some("/usr/local/lib/node_modules/npm/node_modules/ip/package.json"),
                Layer::Container,
                Source::RuntimePath,
            ),
            (
                "web",
                "NODEPKG",
                Some("/usr/src/app/node_modules/lodash/package.json"),
                Layer::Application,
                Source::AppPath,
            ),
            (
                "auth/keycloak",
                "JAVA",
                Some("/opt/keycloak/lib/lib/main/io.netty.netty-common-4.1.115.Final.jar"),
                Layer::Container,
                Source::RuntimePath,
            ),
            ("lambda/billing", "NPM", Some("/node_modules/x/package.json"), Layer::Application, Source::AppPath),
            ("tool", "JAVA", Some("/opt/tool.jar"), Layer::Application, Source::AppPath),
            ("tool", "GOBINARY", Some("/usr/local/bin/tool"), Layer::Unknown, Source::Missing),
        ];
        for (repo, manager, path, layer, source) in cases {
            assert_eq!(c(&ctx, repo, manager, *path), (*layer, *source), "{repo} {manager} {path:?}");
        }
    }

    #[test]
    fn layer_origin_decides_the_rest() {
        let mut ctx = Context::default();
        ctx.origins.insert(("sha256:img".into(), "sha256:l2".into()), (1, 3, Origin::Base, "partagée".into()));
        assert_eq!(c(&ctx, "tool", "GOBINARY", Some("/usr/local/bin/tool")), (Layer::Container, Source::LayerOrigin));
        ctx.origins.insert(("sha256:img".into(), "sha256:l2".into()), (2, 3, Origin::Application, String::new()));
        assert_eq!(c(&ctx, "tool", "GOBINARY", Some("/usr/local/bin/tool")), (Layer::Application, Source::LayerOrigin));
    }

    fn rule(id: i64, repo: Option<&str>, prefix: Option<&str>, manager: Option<&str>, layer: Layer) -> Rule {
        Rule {
            id,
            repository: repo.map(Into::into),
            path_prefix: prefix.map(Into::into),
            package_manager: manager.map(Into::into),
            layer,
            note: String::new(),
            created_by: "t".into(),
            created_at: "t".into(),
        }
    }

    #[test]
    fn most_specific_rule_wins() {
        let ctx = Context {
            rules: Rules(vec![
                rule(1, None, Some("/usr/local/tomcat"), None, Layer::Container),
                rule(2, Some("portal/front"), Some("/usr/local/tomcat/lib"), None, Layer::Application),
                rule(3, None, None, Some("GOBINARY"), Layer::Application),
            ]),
            ..Default::default()
        };
        let path = Some("/usr/local/tomcat/lib/catalina.jar");
        assert_eq!(c(&ctx, "portal/front", "JAVA", path), (Layer::Application, Source::Rule));
        assert_eq!(c(&ctx, "other", "JAVA", path).0, Layer::Container);
        assert_eq!(c(&ctx, "x", "gobinary", Some("/bin/x")).0, Layer::Application);
        // A prefix only matches whole segments.
        assert_eq!(c(&ctx, "other", "JAVA", Some("/usr/local/tomcatx/a.jar")).1, Source::AppPath);
    }

    #[test]
    fn conflicting_rules_are_reported() {
        let rules = Rules(vec![
            rule(1, None, Some("/opt/x"), None, Layer::Container),
            rule(2, None, Some("/opt/x"), None, Layer::Application),
            rule(3, Some("r"), Some("/opt/x"), None, Layer::Application),
        ]);
        let conflicts = rules.conflicts();
        assert_eq!(conflicts.get(&1), Some(&vec![2]));
        assert!(!conflicts.contains_key(&3));
    }

    #[test]
    fn shared_layers_are_the_base() {
        let manifests = vec![
            ("portal/api".to_owned(), "h1".to_owned(), vec!["b1".into(), "b2".into(), "a1".into()]),
            ("portal/front".to_owned(), "h2".to_owned(), vec!["b1".into(), "x".into(), "b2".into(), "f1".into()]),
            ("solo".to_owned(), "h3".to_owned(), vec!["s1".into()]),
        ];
        let o = origins(&manifests);
        let origin = |h: &str| o[h].iter().map(|l| l.origin).collect::<Vec<_>>();
        assert_eq!(origin("h1"), [Origin::Base, Origin::Base, Origin::Application]);
        // `x` sits below a shared layer: it belongs to the base too.
        assert_eq!(origin("h2"), [Origin::Base, Origin::Base, Origin::Base, Origin::Application]);
        assert_eq!(origin("h3"), [Origin::Unknown]);
    }

    #[test]
    fn rules_round_trip_in_the_database() {
        let pool = crate::db::test_pool();
        let conn = pool.get().unwrap();
        let rule = NewRule {
            repository: Some("portal/front".into()),
            path_prefix: normalize_prefix("usr/local/tomcat/webapps/"),
            package_manager: None,
            layer: Layer::Application,
            note: "webapps".into(),
        };
        let id = add_rule(&conn, &rule, "admin").unwrap();
        let loaded = Rules::load(&conn).unwrap();
        assert_eq!(loaded.0[0].path_prefix.as_deref(), Some("/usr/local/tomcat/webapps"));
        let empty = NewRule { path_prefix: None, ..rule };
        assert!(add_rule(&conn, &empty, "admin").is_err());
        delete_rule(&conn, id).unwrap();
        assert!(Rules::load(&conn).unwrap().0.is_empty());
    }
}
