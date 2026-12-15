//! Binary analysis: is the vulnerable library inside a `.jar` / `.war` /
//! `.ear` of an image actually used by the application packed with it?
//!
//! Inspector names the file (`/app/app.jar/BOOT-INF/lib/x.jar`) and the image
//! layer that holds it. Pathos downloads that layer from ECR
//! (`ecr:GetDownloadUrlForLayer`, or `ecr:BatchGetImage` to list the layers
//! when Inspector gives none), extracts the archive, and reads the bytecode of
//! every class: classes referenced, methods invoked, source lines. Unlike the
//! source analysis, owners are exact: a call is attributed to the library
//! whose classes it targets.
//!
//! What is found is cached per (layer, archive): a layer never changes.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::io::{Cursor, Read, Seek};
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use serde::{Deserialize, Serialize};
use tokio::io::AsyncWriteExt;

use crate::classfile;
use crate::db::{self, DbPool, sql::Connection, sql::OptionalExtension, sql::params};
use crate::state::AppState;
use crate::usage::{self, Ecosystem, PackageInput};

/// Archives analysed per CVE.
pub const MAX_TARGETS: usize = 20;
const MAX_LAYER_BYTES: u64 = 4 << 30;
const MAX_ARCHIVE_BYTES: u64 = 2 << 30;
/// A library inside the archive is read in memory.
const MAX_NESTED_BYTES: u64 = 128 << 20;
const MAX_CLASS_BYTES: u64 = 8 << 20;
/// Zip entries read in one archive, nested ones included.
const MAX_ENTRIES: usize = 300_000;
const MAX_HITS: usize = 40;
const MAX_PROBLEMS: usize = 20;
/// Bump when [`ArchiveFacts`] changes: older cache rows are read again.
const FACTS_FORMAT: i64 = 2;

/// One download and extraction at a time: layers are large and the
/// container's memory is bounded.
static ONE_AT_A_TIME: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(1);

// ── targets ─────────────────────────────────────────────────────────────

fn is_archive(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    n.ends_with(".jar") || n.ends_with(".war") || n.ends_with(".ear")
}

/// `/app/app.jar/BOOT-INF/lib/x.jar` → (`app/app.jar`, `BOOT-INF/lib/x.jar`):
/// the outermost archive, as a path in the image, and the vulnerable
/// library inside it (`None` when the vulnerable file is the archive itself).
pub fn split_path(path: &str) -> Option<(String, Option<String>)> {
    let parts: Vec<&str> = path.split('/').filter(|p| !p.is_empty() && *p != ".").collect();
    let outer = parts.iter().position(|p| is_archive(p))?;
    let rest = &parts[outer + 1..];
    let inner = rest.iter().rposition(|p| is_archive(p)).map(|i| rest[..=i].join("/"));
    Some((parts[..=outer].join("/"), inner))
}

/// (region, account) of an ECR image ARN.
pub(crate) fn ecr_arn(arn: &str) -> Option<(String, String)> {
    let parts: Vec<&str> = arn.splitn(6, ':').collect();
    (parts.len() == 6 && parts[2] == "ecr" && parts[5].starts_with("repository/"))
        .then(|| (parts[3].to_owned(), parts[4].to_owned()))
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct TargetPackage {
    pub name: String,
    pub version: Option<String>,
    pub manager: Option<String>,
    /// Vulnerable library inside the archive (`BOOT-INF/lib/x.jar`).
    pub inner: Option<String>,
}

/// An archive of an image holding a vulnerable Java package.
#[derive(Clone, Debug, Serialize)]
pub struct Target {
    pub key: String,
    pub repository: String,
    pub image_hash: String,
    #[serde(skip)]
    pub registry_id: String,
    #[serde(skip)]
    pub region: String,
    /// Path of the archive in the image, without the leading `/`.
    pub archive: String,
    /// Layer holding it, when Inspector tells.
    pub layer: Option<String>,
    pub packages: Vec<TargetPackage>,
    /// Why it cannot be analysed.
    pub reason: Option<String>,
}

impl Target {
    pub fn label(&self) -> String {
        format!("{} · /{}", self.repository, self.archive)
    }
}

/// Archives of the CVE's ECR images that hold a vulnerable Java package.
pub fn targets(conn: &Connection, cve: &str) -> Result<Vec<Target>> {
    let Some(current) = crate::queries::current_scans(conn)?.0 else { return Ok(Vec::new()) };
    let mut stmt = conn.prepare(
        "SELECT DISTINCT f.repository_name, f.image_hash, f.resource_arn, p.name, p.version, p.package_manager,
                p.file_path, p.source_layer_hash
           FROM findings f JOIN finding_packages p ON p.finding_id = f.id
          WHERE f.scan_id = ?1 AND f.status = 'ACTIVE' AND f.cve = ?2 AND p.file_path IS NOT NULL
            AND f.repository_name IS NOT NULL AND f.image_hash IS NOT NULL
          ORDER BY f.repository_name, f.image_hash, p.file_path",
    )?;
    #[allow(clippy::type_complexity)]
    let rows: Vec<(
        String,
        String,
        Option<String>,
        Option<String>,
        Option<String>,
        Option<String>,
        String,
        Option<String>,
    )> = stmt
        .query_map(params![current, cve], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?, r.get(7)?))
        })?
        .collect::<Result<_, _>>()?;
    let mut out: Vec<Target> = Vec::new();
    for (repo, hash, arn, name, version, manager, path, layer) in rows {
        if Ecosystem::from_manager(manager.as_deref()) != Ecosystem::Maven {
            continue;
        }
        let Some((archive, inner)) = split_path(&path) else { continue };
        let Some(name) = name.filter(|n| !n.trim().is_empty()) else { continue };
        let key = format!("{repo}@{hash}:{archive}");
        let package = TargetPackage { name, version, manager, inner };
        if let Some(t) = out.iter_mut().find(|t| t.key == key) {
            if !t.packages.contains(&package) {
                t.packages.push(package);
            }
            if t.layer.is_none() {
                t.layer = layer;
            }
            continue;
        }
        let (region, registry_id, reason) = match arn.as_deref().and_then(ecr_arn) {
            Some((region, account)) => (region, account, None),
            None => (String::new(), String::new(), Some("image hors ECR : couche non téléchargeable".to_owned())),
        };
        out.push(Target {
            key,
            repository: repo,
            image_hash: hash,
            registry_id,
            region,
            archive,
            layer,
            packages: vec![package],
            reason,
        });
    }
    for t in &mut out {
        if t.reason.is_none() && t.packages.iter().all(|p| p.inner.is_none()) {
            t.reason = Some(
                "le fichier vulnérable est l'archive elle-même (librairie du serveur ou de l'image) : \
                 aucune application à l'intérieur"
                    .to_owned(),
            );
        }
    }
    out.truncate(MAX_TARGETS);
    Ok(out)
}

// ── facts ───────────────────────────────────────────────────────────────

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CallFact {
    pub caller: String,
    pub line: Option<u32>,
    pub owner: String,
    pub name: String,
}

/// A class and what it uses outside its own archive and the JDK.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClassUse {
    pub class: String,
    pub source: Option<String>,
    pub refs: Vec<String>,
    pub calls: Vec<CallFact>,
}

/// The application's classes (`jar: None`) or one library of the archive.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Group {
    pub jar: Option<String>,
    pub classes: usize,
    /// Java packages it defines (`org/apache/hc/client5/http`).
    pub packages: BTreeSet<String>,
    /// Its classes that use something external.
    pub uses: Vec<ClassUse>,
}

/// Maven coordinates found in `META-INF/maven/**/pom.properties`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MavenCoord {
    pub group: String,
    pub artifact: String,
    pub version: Option<String>,
    /// Bundled library holding it; `None` for the archive itself.
    pub jar: Option<String>,
}

fn pom_properties(text: &str, jar: Option<&str>) -> Option<MavenCoord> {
    let value = |key: &str| {
        text.lines().find_map(|l| {
            let (k, v) = l.split_once('=')?;
            (k.trim() == key).then(|| v.trim().to_owned()).filter(|v| !v.is_empty())
        })
    };
    Some(MavenCoord {
        group: value("groupId")?,
        artifact: value("artifactId")?,
        version: value("version"),
        jar: jar.map(str::to_owned),
    })
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ArchiveFacts {
    pub classes: usize,
    pub jars: usize,
    /// Maven coordinates of the archive and of its bundled libraries.
    #[serde(default)]
    pub maven: Vec<MavenCoord>,
    /// Entries that could not be read (size, format), first ones only.
    pub problems: Vec<String>,
    pub groups: Vec<Group>,
}

fn jdk(owner: &str) -> bool {
    ["java/", "jdk/", "sun/", "com/sun/"].iter().any(|p| owner.starts_with(p))
}

fn package_of(class: &str) -> &str {
    class.rsplit_once('/').map_or("", |(p, _)| p)
}

/// A library bundled in an application archive: under a `lib*` folder
/// (`BOOT-INF/lib/`, `WEB-INF/lib/`, `lib/` of an EAR).
fn in_lib_folder(path: &str) -> bool {
    let parts: Vec<&str> = path.split('/').collect();
    parts[..parts.len().saturating_sub(1)].iter().any(|p| p.to_ascii_lowercase().starts_with("lib"))
}

#[derive(Default)]
struct GroupBuild {
    classes: usize,
    packages: BTreeSet<String>,
    own: HashSet<String>,
    parsed: Vec<classfile::ClassFacts>,
}

impl GroupBuild {
    fn add(&mut self, facts: classfile::ClassFacts) {
        self.classes += 1;
        self.packages.insert(package_of(&facts.name).to_owned());
        self.own.insert(facts.name.clone());
        self.parsed.push(facts);
    }

    /// Keep what each class uses outside the group and the JDK.
    fn finish(self, jar: Option<String>) -> Group {
        let external = |owner: &str| !jdk(owner) && !self.own.contains(owner);
        let uses = self
            .parsed
            .into_iter()
            .filter_map(|c| {
                let refs: Vec<String> = c.refs.into_iter().filter(|r| external(r)).collect();
                if refs.is_empty() {
                    return None;
                }
                let calls = c
                    .calls
                    .into_iter()
                    .filter(|call| external(&call.owner))
                    .map(|call| CallFact { caller: call.caller, line: call.line, owner: call.owner, name: call.name })
                    .collect();
                Some(ClassUse { class: c.name, source: c.source_file, refs, calls })
            })
            .collect();
        Group { jar, classes: self.classes, packages: self.packages, uses }
    }
}

struct Walk {
    entries: usize,
    facts: ArchiveFacts,
    app: GroupBuild,
}

impl Walk {
    fn problem(&mut self, text: String) {
        if self.facts.problems.len() < MAX_PROBLEMS {
            self.facts.problems.push(text);
        }
    }
}

fn read_capped(reader: impl Read, size: u64, cap: u64) -> std::io::Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(usize::try_from(size.min(cap)).unwrap_or(0));
    reader.take(cap + 1).read_to_end(&mut buf)?;
    if buf.len() as u64 > cap {
        return Err(std::io::Error::other("taille au-delà de la limite"));
    }
    Ok(buf)
}

/// Read one archive: application classes go to the app group, each bundled
/// library becomes its own group. EAR modules (`.war`, EJB `.jar` outside
/// `lib/`) are application code.
fn walk<R: Read + Seek>(w: &mut Walk, reader: R, prefix: &str, lib: Option<&str>, depth: u8) -> Result<()> {
    let mut zip = zip::ZipArchive::new(reader).context("archive zip illisible")?;
    let mut group = lib.map(|_| GroupBuild::default());
    for i in 0..zip.len() {
        w.entries += 1;
        if w.entries > MAX_ENTRIES {
            w.problem(format!("plus de {MAX_ENTRIES} entrées : la suite n'est pas lue"));
            break;
        }
        let mut entry = match zip.by_index(i) {
            Ok(e) => e,
            Err(err) => {
                w.problem(format!("{prefix}#{i} : {err}"));
                continue;
            }
        };
        if entry.is_dir() {
            continue;
        }
        let name = entry.name().to_owned();
        let lower = name.to_ascii_lowercase();
        if lower.starts_with("meta-inf/maven/") && lower.ends_with("/pom.properties") {
            let size = entry.size();
            if let Ok(bytes) = read_capped(&mut entry, size, 64 << 10)
                && let Some(coord) = pom_properties(&String::from_utf8_lossy(&bytes), lib)
            {
                w.facts.maven.push(coord);
            }
            continue;
        }
        if lower.ends_with(".class") {
            if lower.ends_with("module-info.class") || lower.ends_with("package-info.class") {
                continue;
            }
            let size = entry.size();
            let parsed = read_capped(&mut entry, size, MAX_CLASS_BYTES)
                .map_err(anyhow::Error::from)
                .and_then(|bytes| classfile::parse(&bytes));
            match parsed {
                Ok(facts) => match group.as_mut() {
                    Some(g) => g.add(facts),
                    None => w.app.add(facts),
                },
                Err(err) => w.problem(format!("{prefix}{name} : {err:#}")),
            }
        } else if is_archive(&lower) && lib.is_none() && depth < 2 {
            let size = entry.size();
            let bytes = match read_capped(&mut entry, size, MAX_NESTED_BYTES) {
                Ok(b) => b,
                Err(err) => {
                    w.problem(format!("{prefix}{name} : {err}"));
                    continue;
                }
            };
            drop(entry);
            let path = format!("{prefix}{name}");
            let nested_lib = in_lib_folder(&name).then_some(path.as_str());
            if nested_lib.is_some() {
                w.facts.jars += 1;
            }
            if let Err(err) = walk(w, Cursor::new(bytes), &format!("{path}/"), nested_lib, depth + 1) {
                w.problem(format!("{path} : {err:#}"));
            }
        }
    }
    if let (Some(g), Some(jar)) = (group, lib) {
        w.facts.classes += g.classes;
        w.facts.groups.push(g.finish(Some(jar.to_owned())));
    }
    Ok(())
}

/// Facts of an archive file (outer `.jar` / `.war` / `.ear`).
pub fn read_archive<R: Read + Seek>(reader: R) -> Result<ArchiveFacts> {
    let mut w = Walk { entries: 0, facts: ArchiveFacts::default(), app: GroupBuild::default() };
    walk(&mut w, reader, "", None, 0)?;
    let app = std::mem::take(&mut w.app);
    w.facts.classes += app.classes;
    w.facts.groups.insert(0, app.finish(None));
    Ok(w.facts)
}

// ── matching ────────────────────────────────────────────────────────────

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct BinHit {
    /// Dotted class name.
    pub class: String,
    /// Probable source path (`acme/Client.java`), for the code search.
    pub source: Option<String>,
    pub method: Option<String>,
    pub line: Option<u32>,
    /// What of the library it uses (`HttpClients.createDefault`, or the classes).
    pub member: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Dependent {
    pub jar: String,
    /// Its classes that reference the library.
    pub classes: usize,
    /// Calls of the named functions.
    pub calls: usize,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum BinVerdict {
    /// The application calls a named vulnerable function.
    Called,
    /// Another library of the archive calls it.
    CalledByDependency,
    /// The application uses the library (other functions, or none named).
    Referenced,
    /// Only other libraries of the archive use it.
    ReferencedByDependency,
    /// Bundled but used by nothing in the archive.
    NotFound,
    /// The Java packages of the library are not known.
    Unsupported,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BinaryPackage {
    pub name: String,
    pub version: Option<String>,
    pub inner: Option<String>,
    pub verdict: BinVerdict,
    /// Java packages looked for, dotted.
    pub searched: Vec<String>,
    /// `searched` comes from the classes of the bundled library itself,
    /// not from its name.
    pub searched_exact: bool,
    pub calls: Vec<BinHit>,
    pub calls_total: usize,
    pub refs: Vec<BinHit>,
    pub refs_total: usize,
    /// Members of the library used by the application, with their count.
    pub members: Vec<(String, usize)>,
    pub dependents: Vec<Dependent>,
    pub dependents_total: usize,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct BinaryResult {
    pub archive: String,
    pub layer: String,
    /// Taken from the cache, nothing downloaded.
    pub cached: bool,
    pub downloaded_bytes: u64,
    pub classes: usize,
    pub app_classes: usize,
    pub jars: usize,
    pub problems: Vec<String>,
    pub packages: Vec<BinaryPackage>,
}

fn dotted(class: &str) -> String {
    class.replace('/', ".")
}

fn simple(class: &str) -> &str {
    class.rsplit(['/', '$']).next().unwrap_or(class)
}

fn member_label(call: &CallFact) -> String {
    if call.name == "<init>" {
        format!("new {}", simple(&call.owner))
    } else {
        format!("{}.{}", simple(&call.owner), call.name)
    }
}

/// `HttpClients.createDefault` matches a call of `createDefault` on a class
/// named `HttpClients`; a bare `createDefault` matches any owner. A class
/// name alone (`XmlStreamReader`) matches its constructors.
fn symbol_matches(symbol: &str, call: &CallFact) -> bool {
    let wanted = usage::symbol_name(symbol);
    let name = if call.name == "<init>" { simple(&call.owner) } else { call.name.as_str() };
    if wanted != name {
        return false;
    }
    let qualifier = symbol.trim().trim_end_matches("()").rsplit_once('.').map(|(q, _)| q);
    match qualifier.and_then(|q| q.rsplit('.').next()) {
        Some(q) if q.starts_with(|c: char| c.is_ascii_uppercase()) => simple(&call.owner) == q || call.name == "<init>",
        _ => true,
    }
}

struct Matcher {
    exact: BTreeSet<String>,
    prefixes: Vec<String>,
}

impl Matcher {
    fn matches(&self, owner: &str) -> bool {
        self.exact.contains(package_of(owner)) || self.prefixes.iter().any(|p| owner.starts_with(p.as_str()))
    }
}

fn source_path(class: &ClassUse) -> Option<String> {
    let file = class.source.as_deref()?;
    let dir = package_of(&class.class);
    Some(if dir.is_empty() { file.to_owned() } else { format!("{dir}/{file}") })
}

pub fn match_package(facts: &ArchiveFacts, package: &TargetPackage, symbols: &[String]) -> BinaryPackage {
    let bundled =
        package.inner.as_deref().and_then(|inner| facts.groups.iter().find(|g| g.jar.as_deref() == Some(inner)));
    let (matcher, exact) = match bundled.filter(|g| !g.packages.is_empty()) {
        Some(g) => (Matcher { exact: g.packages.clone(), prefixes: Vec::new() }, true),
        None => {
            let input = PackageInput {
                name: package.name.clone(),
                version: package.version.clone(),
                manager: package.manager.clone(),
            };
            let prefixes = usage::java_packages(&input).iter().map(|p| format!("{}/", p.replace('.', "/"))).collect();
            (Matcher { exact: BTreeSet::new(), prefixes }, false)
        }
    };
    let searched: Vec<String> = if exact {
        matcher.exact.iter().map(|p| dotted(p)).collect()
    } else {
        matcher.prefixes.iter().map(|p| dotted(p.trim_end_matches('/'))).collect()
    };
    let mut out = BinaryPackage {
        name: package.name.clone(),
        version: package.version.clone(),
        inner: package.inner.clone(),
        verdict: BinVerdict::Unsupported,
        searched,
        searched_exact: exact,
        calls: Vec::new(),
        calls_total: 0,
        refs: Vec::new(),
        refs_total: 0,
        members: Vec::new(),
        dependents: Vec::new(),
        dependents_total: 0,
    };
    if matcher.exact.is_empty() && matcher.prefixes.is_empty() {
        return out;
    }

    let mut members: BTreeMap<String, usize> = BTreeMap::new();
    let mut dependents = Vec::new();
    for group in &facts.groups {
        if group.jar.is_some() && group.jar == package.inner {
            continue;
        }
        let (mut classes, mut calls) = (0, 0);
        for class in &group.uses {
            let used: Vec<&String> = class.refs.iter().filter(|r| matcher.matches(r)).collect();
            if used.is_empty() {
                continue;
            }
            classes += 1;
            for call in class.calls.iter().filter(|c| matcher.matches(&c.owner)) {
                let named = symbols.iter().any(|s| symbol_matches(s, call));
                if named {
                    calls += 1;
                }
                if group.jar.is_some() {
                    continue;
                }
                *members.entry(member_label(call)).or_default() += 1;
                if named {
                    out.calls_total += 1;
                    if out.calls.len() < MAX_HITS {
                        out.calls.push(BinHit {
                            class: dotted(&class.class),
                            source: source_path(class),
                            method: (!call.caller.is_empty()).then(|| call.caller.clone()),
                            line: call.line,
                            member: member_label(call),
                        });
                    }
                }
            }
            if group.jar.is_none() {
                out.refs_total += 1;
                if out.refs.len() < MAX_HITS {
                    let names: Vec<&str> = used.iter().take(4).map(|r| simple(r)).collect();
                    let more = if used.len() > 4 { format!(" (+{})", used.len() - 4) } else { String::new() };
                    out.refs.push(BinHit {
                        class: dotted(&class.class),
                        source: source_path(class),
                        method: None,
                        line: None,
                        member: format!("{}{more}", names.join(", ")),
                    });
                }
            }
        }
        if let (Some(jar), true) = (&group.jar, classes > 0) {
            dependents.push(Dependent { jar: jar.clone(), classes, calls });
        }
    }
    dependents.sort_by(|a, b| b.calls.cmp(&a.calls).then(b.classes.cmp(&a.classes)).then(a.jar.cmp(&b.jar)));
    out.dependents_total = dependents.len();
    dependents.truncate(MAX_HITS);
    let mut members: Vec<(String, usize)> = members.into_iter().collect();
    members.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    members.truncate(MAX_HITS);
    out.members = members;
    out.verdict = if out.calls_total > 0 {
        BinVerdict::Called
    } else if dependents.iter().any(|d| d.calls > 0) {
        BinVerdict::CalledByDependency
    } else if out.refs_total > 0 {
        BinVerdict::Referenced
    } else if !dependents.is_empty() {
        BinVerdict::ReferencedByDependency
    } else {
        BinVerdict::NotFound
    };
    out.dependents = dependents;
    out
}

// ── layers ──────────────────────────────────────────────────────────────

/// Removed when dropped, success or not.
struct TempFile(PathBuf);

impl Drop for TempFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

fn work_dir(state: &AppState) -> Result<PathBuf> {
    let dir = state.config.data_dir.join("work");
    std::fs::create_dir_all(&dir).with_context(|| format!("création de {}", dir.display()))?;
    Ok(dir)
}

fn random_name(dir: &Path, ext: &str) -> PathBuf {
    let mut bytes = [0u8; 8];
    let _ = getrandom::getrandom(&mut bytes);
    let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    dir.join(format!("{hex}.{ext}"))
}

/// Copy `archive` out of a layer (tar, gzip or not) into `out`.
/// `Ok(false)`: not in this layer.
pub fn extract(layer: &Path, archive: &str, out: &Path) -> Result<bool> {
    let mut file = std::fs::File::open(layer)?;
    let mut magic = [0u8; 4];
    let n = file.read(&mut magic)?;
    file.rewind()?;
    let reader: Box<dyn Read> = if n >= 2 && magic[..2] == [0x1f, 0x8b] {
        Box::new(flate2::read::MultiGzDecoder::new(std::io::BufReader::new(file)))
    } else if n == 4 && magic == [0x28, 0xb5, 0x2f, 0xfd] {
        bail!("couche compressée en zstd : non prise en charge");
    } else {
        Box::new(std::io::BufReader::new(file))
    };
    let mut tar = tar::Archive::new(reader);
    for entry in tar.entries().context("couche illisible")? {
        let entry = entry.context("couche illisible")?;
        let path = entry.path().context("chemin illisible dans la couche")?.to_string_lossy().into_owned();
        let path = path.trim_start_matches("./").trim_start_matches('/').trim_end_matches('/');
        if path != archive {
            continue;
        }
        let kind = entry.header().entry_type();
        if kind.is_dir() {
            bail!("/{archive} est un dossier dans l'image (archive déployée « éclatée ») : non pris en charge");
        }
        if !kind.is_file() {
            bail!("/{archive} est un lien dans l'image : non pris en charge");
        }
        if entry.size() > MAX_ARCHIVE_BYTES {
            bail!("/{archive} dépasse {} Mo", MAX_ARCHIVE_BYTES >> 20);
        }
        let mut target = std::fs::File::create(out)?;
        std::io::copy(&mut entry.take(MAX_ARCHIVE_BYTES), &mut target)?;
        return Ok(true);
    }
    Ok(false)
}

async fn download(state: &AppState, url: &str, to: &Path, progress: &Progress<'_>) -> Result<u64> {
    let fail = |e: reqwest::Error| anyhow!("téléchargement de la couche : {}", e.without_url());
    let mut resp = state.http.get(url).timeout(Duration::from_secs(1800)).send().await.map_err(fail)?;
    if !resp.status().is_success() {
        bail!("téléchargement de la couche : HTTP {}", resp.status());
    }
    if resp.content_length().is_some_and(|l| l > MAX_LAYER_BYTES) {
        bail!("couche de plus de {} Mo : non téléchargée", MAX_LAYER_BYTES >> 20);
    }
    let mut file = tokio::fs::File::create(to).await?;
    let (mut total, mut report) = (0u64, 32u64 << 20);
    while let Some(chunk) = resp.chunk().await.map_err(fail)? {
        total += chunk.len() as u64;
        if total > MAX_LAYER_BYTES {
            bail!("couche de plus de {} Mo : téléchargement arrêté", MAX_LAYER_BYTES >> 20);
        }
        file.write_all(&chunk).await?;
        if total >= report {
            progress.set(format!("téléchargement de la couche : {} Mo", total >> 20)).await;
            report += 32 << 20;
        }
    }
    file.flush().await?;
    Ok(total)
}

/// Layers of the image, top first (the last layer wins for a path).
async fn layers(ecr: &aws_sdk_ecr::Client, target: &Target) -> Result<Vec<String>> {
    let out = ecr
        .batch_get_image()
        .registry_id(&target.registry_id)
        .repository_name(&target.repository)
        .image_ids(aws_sdk_ecr::types::ImageIdentifier::builder().image_digest(&target.image_hash).build())
        .accepted_media_types("application/vnd.docker.distribution.manifest.v2+json")
        .accepted_media_types("application/vnd.oci.image.manifest.v1+json")
        .send()
        .await
        .map_err(|e| anyhow!("ecr:BatchGetImage : {}", crate::aws::error_text(&e)))?;
    let manifest = out
        .images()
        .first()
        .and_then(|i| i.image_manifest())
        .ok_or_else(|| anyhow!("image {} introuvable dans ECR", target.image_hash))?;
    let manifest: serde_json::Value = serde_json::from_str(manifest).context("manifeste illisible")?;
    let mut layers: Vec<String> = manifest["layers"]
        .as_array()
        .ok_or_else(|| anyhow!("manifeste sans couches (index multi-plateforme ?)"))?
        .iter()
        .filter_map(|l| l["digest"].as_str().map(str::to_owned))
        .collect();
    layers.reverse();
    Ok(layers)
}

/// Writes the progress of a running analysis.
pub struct Progress<'a> {
    pub pool: &'a DbPool,
    pub cve: &'a str,
    pub key: &'a str,
}

impl Progress<'_> {
    async fn set(&self, text: String) {
        let (cve, key) = (self.cve.to_owned(), self.key.to_owned());
        let _ = db::run(self.pool, move |conn| {
            conn.execute(
                "UPDATE binary_analyses SET progress = ?3 WHERE cve = ?1 AND target_key = ?2",
                params![cve, key, text],
            )?;
            Ok(())
        })
        .await;
    }
}

fn load_facts(conn: &Connection, layer: &str, archive: &str) -> Result<Option<ArchiveFacts>> {
    let row: Option<String> = conn
        .query_row(
            "SELECT facts FROM binary_facts WHERE layer = ?1 AND archive = ?2 AND format = ?3",
            params![layer, archive, FACTS_FORMAT],
            |r| r.get(0),
        )
        .optional()?;
    Ok(row.and_then(|s| serde_json::from_str(&s).ok()))
}

fn save_facts(conn: &Connection, layer: &str, archive: &str, facts: &ArchiveFacts) -> Result<()> {
    conn.execute(
        "INSERT INTO binary_facts (layer, archive, format, facts, analysed_at) VALUES (?1, ?2, ?3, ?4, ?5)
         ON CONFLICT(org_id, layer, archive) DO UPDATE SET format = excluded.format, facts = excluded.facts,
           analysed_at = excluded.analysed_at",
        params![layer, archive, FACTS_FORMAT, serde_json::to_string(facts)?, db::now()],
    )?;
    // Layers of images no longer scanned: forgotten after 90 days.
    let old = (chrono::Utc::now() - chrono::Duration::days(90)).to_rfc3339();
    conn.execute("DELETE FROM binary_facts WHERE analysed_at < ?1", params![old])?;
    Ok(())
}

/// Analyse one archive: from the cache, or by downloading its layer.
pub async fn analyze(
    state: &AppState,
    target: &Target,
    symbols: &[String],
    refresh: bool,
    progress: &Progress<'_>,
) -> Result<BinaryResult> {
    if let Some(reason) = &target.reason {
        bail!("{reason}");
    }
    progress.set("en attente d'une autre analyse de binaires…".into()).await;
    let _permit = ONE_AT_A_TIME.acquire().await.context("analyse interrompue")?;
    let (_, keys) = state.credentials.select().await.context("identifiants AWS")?;
    let ecr = crate::aws::ecr_client(state.credentials.base(), keys.as_ref(), &target.region);
    let candidates = match &target.layer {
        Some(layer) => vec![layer.clone()],
        None => {
            progress.set("lecture du manifeste de l'image…".into()).await;
            layers(&ecr, target).await?
        }
    };

    let mut found: Option<(String, ArchiveFacts, bool, u64)> = None;
    if !refresh {
        for layer in &candidates {
            let (l, a) = (layer.clone(), target.archive.clone());
            if let Some(facts) = db::run(&state.pool, move |conn| load_facts(conn, &l, &a)).await? {
                found = Some((layer.clone(), facts, true, 0));
                break;
            }
        }
    }
    if found.is_none() {
        let dir = work_dir(state)?;
        // Leftovers of a run killed mid-way; nothing else runs (semaphore).
        if let Ok(entries) = std::fs::read_dir(&dir) {
            for e in entries.flatten() {
                let _ = std::fs::remove_file(e.path());
            }
        }
        for (i, layer) in candidates.iter().enumerate() {
            progress.set(format!("couche {}/{} : demande d'accès…", i + 1, candidates.len())).await;
            let url = ecr
                .get_download_url_for_layer()
                .registry_id(&target.registry_id)
                .repository_name(&target.repository)
                .layer_digest(layer)
                .send()
                .await
                .map_err(|e| anyhow!("ecr:GetDownloadUrlForLayer : {}", crate::aws::error_text(&e)))?
                .download_url()
                .map(str::to_owned)
                .ok_or_else(|| anyhow!("ECR ne donne pas d'adresse de téléchargement"))?;
            let layer_file = TempFile(random_name(&dir, "layer"));
            let bytes = download(state, &url, &layer_file.0, progress).await?;
            progress.set(format!("extraction de /{} ({} Mo de couche)…", target.archive, bytes >> 20)).await;
            let archive_file = TempFile(random_name(&dir, "archive"));
            let (lp, ap, name) = (layer_file.0.clone(), archive_file.0.clone(), target.archive.clone());
            let present = tokio::task::spawn_blocking(move || extract(&lp, &name, &ap)).await??;
            drop(layer_file);
            if !present {
                continue;
            }
            progress.set("lecture des classes…".into()).await;
            let ap = archive_file.0.clone();
            let facts =
                tokio::task::spawn_blocking(move || read_archive(std::io::BufReader::new(std::fs::File::open(&ap)?)))
                    .await??;
            let (l, a, f) = (layer.clone(), target.archive.clone(), facts.clone());
            db::run(&state.pool, move |conn| save_facts(conn, &l, &a, &f)).await?;
            found = Some((layer.clone(), facts, false, bytes));
            break;
        }
    }
    let Some((layer, facts, cached, downloaded_bytes)) = found else {
        bail!("/{} absent des couches de l'image", target.archive);
    };
    Ok(BinaryResult {
        archive: target.archive.clone(),
        layer,
        cached,
        downloaded_bytes,
        classes: facts.classes,
        app_classes: facts.groups.iter().find(|g| g.jar.is_none()).map_or(0, |g| g.classes),
        jars: facts.jars,
        problems: facts.problems.clone(),
        packages: target.packages.iter().map(|p| match_package(&facts, p, symbols)).collect(),
    })
}

// ── persistence ─────────────────────────────────────────────────────────

#[derive(Clone, Debug, Serialize)]
pub struct Analysis {
    pub target_key: String,
    pub label: String,
    pub status: String,
    pub progress: Option<String>,
    pub symbols: Vec<String>,
    pub started_at: String,
    pub started_by: String,
    pub finished_at: Option<String>,
    pub error: Option<String>,
    pub result: Option<BinaryResult>,
}

/// Analyses of a CVE, one per archive. A run older than two hours that
/// never finished (restart) is reported as failed.
pub fn analyses(conn: &Connection, cve: &str) -> Result<Vec<Analysis>> {
    let mut stmt = conn.prepare(
        "SELECT target_key, label, status, progress, symbols, started_at, started_by, finished_at, error, result,
                status = 'running' AND started_at < ?2
           FROM binary_analyses WHERE cve = ?1 ORDER BY label",
    )?;
    let stale = (chrono::Utc::now() - chrono::Duration::hours(2)).to_rfc3339();
    let rows = stmt.query_map(params![cve, stale], |r| {
        let stale: bool = r.get(10)?;
        let symbols: String = r.get(4)?;
        let result: Option<String> = r.get(9)?;
        Ok(Analysis {
            target_key: r.get(0)?,
            label: r.get(1)?,
            status: if stale { "failed".into() } else { r.get(2)? },
            progress: r.get(3)?,
            symbols: serde_json::from_str(&symbols).unwrap_or_default(),
            started_at: r.get(5)?,
            started_by: r.get(6)?,
            finished_at: r.get(7)?,
            error: if stale { Some("analyse interrompue (redémarrage ?)".into()) } else { r.get(8)? },
            result: result.and_then(|s| serde_json::from_str(&s).ok()),
        })
    })?;
    Ok(rows.collect::<Result<_, _>>()?)
}

/// Mark the archives as running; `false` when one already runs for this CVE.
pub fn start(conn: &Connection, cve: &str, targets: &[(String, String)], symbols: &[String], by: &str) -> Result<bool> {
    if analyses(conn, cve)?.iter().any(|a| a.status == "running") {
        return Ok(false);
    }
    let symbols = serde_json::to_string(symbols)?;
    let now = db::now();
    for (key, label) in targets {
        conn.execute(
            "INSERT INTO binary_analyses (cve, target_key, label, status, progress, symbols, started_at, started_by)
             VALUES (?1, ?2, ?3, 'running', 'en file d''attente', ?4, ?5, ?6)
             ON CONFLICT(org_id, cve, target_key) DO UPDATE SET label = excluded.label, status = 'running',
               progress = excluded.progress, symbols = excluded.symbols, started_at = excluded.started_at,
               started_by = excluded.started_by, finished_at = NULL, error = NULL, result = NULL",
            params![cve, key, label, symbols, now, by],
        )?;
    }
    Ok(true)
}

pub fn finish(conn: &Connection, cve: &str, key: &str, outcome: &Result<BinaryResult, String>) -> Result<()> {
    let (status, result, error) = match outcome {
        Ok(r) => ("done", Some(serde_json::to_string(r)?), None),
        Err(e) => ("failed", None, Some(e.clone())),
    };
    conn.execute(
        "UPDATE binary_analyses SET status = ?3, result = ?4, error = ?5, finished_at = ?6, progress = NULL
          WHERE cve = ?1 AND target_key = ?2",
        params![cve, key, status, result, error, db::now()],
    )?;
    Ok(())
}

/// Run the analyses of a CVE one archive after the other (background task).
pub async fn run_all(state: AppState, cve: String, targets: Vec<Target>, symbols: Vec<String>, refresh: bool) {
    for target in targets {
        let progress = Progress { pool: &state.pool, cve: &cve, key: &target.key };
        let outcome = analyze(&state, &target, &symbols, refresh, &progress).await.map_err(|e| format!("{e:#}"));
        match &outcome {
            Ok(r) => tracing::info!(
                cve = %cve, archive = %target.archive, image = %target.repository, classes = r.classes,
                cache = r.cached, "analyse des binaires terminée"
            ),
            Err(e) => tracing::warn!(
                cve = %cve, archive = %target.archive, image = %target.repository, error = %e,
                "analyse des binaires en échec"
            ),
        }
        let (c, k) = (cve.clone(), target.key.clone());
        let finished = db::run(&state.pool, move |conn| {
            finish(conn, &c, &k, &outcome)?;
            crate::pretriage::apply(conn, &c).map(|_| ())
        });
        if let Err(err) = finished.await {
            tracing::error!(error = %err, "enregistrement de l'analyse des binaires impossible");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const APP_JAR: &[u8] = include_bytes!("testdata/app.jar");

    fn pkg(inner: Option<&str>) -> TargetPackage {
        TargetPackage {
            name: "httpclient5".into(),
            version: Some("5.4.1".into()),
            manager: Some("JAR".into()),
            inner: inner.map(Into::into),
        }
    }

    #[test]
    fn splits_inspector_paths() {
        assert_eq!(
            split_path("/app/app.jar/BOOT-INF/lib/httpclient5-5.4.1.jar"),
            Some(("app/app.jar".into(), Some("BOOT-INF/lib/httpclient5-5.4.1.jar".into())))
        );
        assert_eq!(
            split_path("/srv/x.ear/web.war/WEB-INF/lib/a.jar/META-INF/MANIFEST.MF"),
            Some(("srv/x.ear".into(), Some("web.war/WEB-INF/lib/a.jar".into())))
        );
        assert_eq!(
            split_path("/usr/local/tomcat/lib/catalina.jar"),
            Some(("usr/local/tomcat/lib/catalina.jar".into(), None))
        );
        assert_eq!(split_path("/usr/lib/python3/site-packages/x.py"), None);
        assert_eq!(
            ecr_arn("arn:aws:ecr:eu-west-3:111122223333:repository/team/app/sha256:abc"),
            Some(("eu-west-3".into(), "111122223333".into()))
        );
        assert_eq!(ecr_arn("arn:aws:lambda:eu-west-3:1:function:f"), None);
    }

    #[test]
    fn reads_a_spring_boot_jar() {
        let facts = read_archive(Cursor::new(APP_JAR)).unwrap();
        assert!(facts.problems.is_empty(), "{:?}", facts.problems);
        assert_eq!(facts.jars, 2);
        let app = &facts.groups[0];
        assert_eq!((app.jar.as_deref(), app.classes), (None, 2));
        let lib = facts.groups.iter().find(|g| g.jar.as_deref() == Some("BOOT-INF/lib/httpclient5-5.4.1.jar")).unwrap();
        assert!(lib.packages.contains("org/apache/hc/client5/http/impl/classic"));
        // Calls inside the library itself are not kept.
        assert!(lib.uses.is_empty());
        // Plain.java only uses the JDK.
        assert_eq!(app.uses.len(), 1);
        let own = facts.maven.iter().find(|m| m.jar.is_none()).unwrap();
        assert_eq!(
            (own.group.as_str(), own.artifact.as_str(), own.version.as_deref()),
            ("acme", "portal-api", Some("2.3.1"))
        );
        assert!(
            facts
                .maven
                .iter()
                .any(|m| m.artifact == "httpclient5" && m.jar.as_deref() == Some("BOOT-INF/lib/httpclient5-5.4.1.jar"))
        );
    }

    #[test]
    fn matches_calls_with_exact_owners() {
        let facts = read_archive(Cursor::new(APP_JAR)).unwrap();
        let symbols = vec!["HttpClients.createDefault".to_owned()];
        let r = match_package(&facts, &pkg(Some("BOOT-INF/lib/httpclient5-5.4.1.jar")), &symbols);
        assert_eq!(r.verdict, BinVerdict::Called);
        assert!(r.searched_exact);
        assert_eq!(r.calls_total, 1);
        let hit = &r.calls[0];
        assert_eq!((hit.class.as_str(), hit.method.as_deref(), hit.line), ("acme.Client", Some("make"), Some(11)));
        assert_eq!(hit.source.as_deref(), Some("acme/Client.java"));
        assert!(r.members.iter().any(|(m, _)| m == "CloseableHttpClient.close"));
        assert_eq!(r.dependents, [Dependent { jar: "BOOT-INF/lib/other-lib-1.0.jar".into(), classes: 1, calls: 1 }]);

        // A function the application does not call, the dependency neither.
        let r = match_package(&facts, &pkg(Some("BOOT-INF/lib/httpclient5-5.4.1.jar")), &["Other.nothing".into()]);
        assert_eq!(r.verdict, BinVerdict::Referenced);
        // A wrong class qualifier does not match.
        let r = match_package(&facts, &pkg(Some("BOOT-INF/lib/httpclient5-5.4.1.jar")), &["Foo.createDefault".into()]);
        assert_eq!(r.calls_total, 0);
        // Without the bundled jar: the name mapping (httpclient5 → org.apache.hc.client5).
        let r = match_package(&facts, &pkg(None), &symbols);
        assert!(!r.searched_exact);
        assert_eq!(r.verdict, BinVerdict::Called);
    }

    #[test]
    fn extracts_from_a_gzip_layer() {
        let dir = std::env::temp_dir().join(format!("pathos-binary-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let layer = dir.join("layer.tar.gz");
        {
            let gz = flate2::write::GzEncoder::new(std::fs::File::create(&layer).unwrap(), flate2::Compression::fast());
            let mut tar = tar::Builder::new(gz);
            let mut header = tar::Header::new_gnu();
            header.set_size(APP_JAR.len() as u64);
            header.set_mode(0o644);
            tar.append_data(&mut header, "app/app.jar", APP_JAR).unwrap();
            tar.into_inner().unwrap().finish().unwrap();
        }
        let out = dir.join("out.jar");
        assert!(extract(&layer, "app/app.jar", &out).unwrap());
        assert_eq!(std::fs::read(&out).unwrap(), APP_JAR);
        assert!(!extract(&layer, "app/other.jar", &out).unwrap());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn rejects_garbage_archives() {
        assert!(read_archive(Cursor::new(b"not a zip".to_vec())).is_err());
    }
}
