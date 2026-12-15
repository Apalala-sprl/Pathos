//! Usage analysis: is a vulnerable package actually used by the code that
//! builds an image? For each SonarQube project linked to the affected images,
//! Pathos reads the sources through the SonarQube API and, with ast-grep
//! (tree-sitter), looks for three levels of evidence:
//!
//! 1. **declared**: the package appears in a manifest (package.json, pom.xml…);
//! 2. **imported**: an import / require / using names it;
//! 3. **called**: a call to one of the vulnerable functions the user named,
//!    in a file that imports the package.
//!
//! Level 3 matches by name, without type resolution: strong hints, not proof.
//! A package found nowhere usually comes from the base image or another
//! dependency.

use std::collections::BTreeSet;
use std::sync::Arc;

use anyhow::{Context, Result};
use ast_grep_language::{LanguageExt, SupportLang};
use serde::{Deserialize, Serialize};

use crate::db::{self, sql::Connection, sql::OptionalExtension, sql::params};
use crate::gitea;
use crate::gitlab;
use crate::sonar::{self, SourceFile};

/// Source files read per project.
pub const MAX_SCANNED: usize = 5_000;
/// Hits kept per package and level.
const MAX_HITS: usize = 40;
/// Concurrent source downloads per project.
const PARALLEL: usize = 8;
/// Functions the user may name.
pub const MAX_SYMBOLS: usize = 10;

// ── packages ────────────────────────────────────────────────────────────

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Ecosystem {
    Npm,
    Pypi,
    Maven,
    Go,
    Nuget,
    Composer,
    Rubygems,
    Cargo,
    /// Operating-system package of the image (dpkg, rpm, apk).
    System,
    Unknown,
}

impl Ecosystem {
    /// Inspector `packageManager` values.
    pub fn from_manager(manager: Option<&str>) -> Self {
        match manager.unwrap_or_default().to_ascii_uppercase().as_str() {
            "NPM" | "NODEPKG" | "YARN" | "PNPM" => Self::Npm,
            "PIP" | "PIPENV" | "POETRY" | "PYTHONPKG" | "PYTHON" => Self::Pypi,
            "JAR" | "JAVA" | "POM" | "GRADLE" | "MAVEN" => Self::Maven,
            "GOBINARY" | "GOMOD" | "GO" => Self::Go,
            "NUGET" | "DOTNET_CORE" => Self::Nuget,
            "COMPOSER" => Self::Composer,
            "BUNDLER" | "GEMSPEC" => Self::Rubygems,
            "CARGO" => Self::Cargo,
            "OS" | "DPKG" | "RPM" | "APK" => Self::System,
            _ => Self::Unknown,
        }
    }

    fn extensions(self) -> &'static [&'static str] {
        match self {
            Self::Npm => &["js", "jsx", "mjs", "cjs", "ts", "mts", "cts", "tsx"],
            Self::Pypi => &["py"],
            Self::Maven => &["java", "kt", "kts", "scala"],
            Self::Go => &["go"],
            Self::Nuget => &["cs"],
            Self::Composer => &["php"],
            Self::Rubygems => &["rb"],
            Self::Cargo => &["rs"],
            Self::System | Self::Unknown => &[],
        }
    }

    fn is_manifest(self, file_name: &str) -> bool {
        let f = file_name.to_ascii_lowercase();
        match self {
            Self::Npm => f == "package.json",
            Self::Pypi => {
                (f.starts_with("requirements") && f.ends_with(".txt"))
                    || matches!(f.as_str(), "pyproject.toml" | "setup.py" | "setup.cfg" | "pipfile")
            }
            Self::Maven => matches!(f.as_str(), "pom.xml" | "build.gradle" | "build.gradle.kts"),
            Self::Go => f == "go.mod",
            Self::Nuget => {
                f.ends_with(".csproj") || matches!(f.as_str(), "packages.config" | "directory.packages.props")
            }
            Self::Composer => f == "composer.json",
            Self::Rubygems => f == "gemfile" || f.ends_with(".gemspec"),
            Self::Cargo => f == "cargo.toml",
            Self::System | Self::Unknown => false,
        }
    }
}

/// A vulnerable package of the CVE, as Inspector reports it.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct PackageInput {
    pub name: String,
    pub version: Option<String>,
    pub manager: Option<String>,
}

/// What to look for, derived from one package.
#[derive(Clone, Debug)]
struct Target {
    ecosystem: Ecosystem,
    /// Import prefixes (module, package or namespace names).
    modules: Vec<String>,
    /// Names looked for in manifests.
    manifest_names: Vec<String>,
}

/// PyPI distributions whose import name differs from the distribution name.
const PYPI_MODULES: &[(&str, &str)] = &[
    ("pyyaml", "yaml"),
    ("beautifulsoup4", "bs4"),
    ("pillow", "PIL"),
    ("scikit-learn", "sklearn"),
    ("python-dateutil", "dateutil"),
    ("opencv-python", "cv2"),
    ("opencv-python-headless", "cv2"),
    ("protobuf", "google.protobuf"),
    ("pyjwt", "jwt"),
    ("attrs", "attr"),
    ("pycryptodome", "Crypto"),
    ("pyopenssl", "OpenSSL"),
    ("python-jose", "jose"),
    ("python-multipart", "multipart"),
    ("msgpack-python", "msgpack"),
    ("setuptools", "pkg_resources"),
    ("djangorestframework", "rest_framework"),
    ("pymysql", "pymysql"),
    ("mysqlclient", "MySQLdb"),
    ("psycopg2-binary", "psycopg2"),
];

/// Java packages of common artifacts: (artifact, package prefixes). An
/// artifact is matched exactly, or by prefix when the entry ends with `-`.
/// The first matching entry wins, so specific artifacts come before families:
/// `spring-webmvc` must find `org.springframework.web.servlet` imports, not
/// every `org.springframework` one.
const MAVEN_PACKAGES: &[(&str, &[&str])] = &[
    ("spring-webmvc", &["org.springframework.web.servlet"]),
    ("spring-webflux", &["org.springframework.web.reactive"]),
    ("spring-websocket", &["org.springframework.web.socket"]),
    ("spring-web", &["org.springframework.web", "org.springframework.http"]),
    ("spring-core", &["org.springframework.core", "org.springframework.util", "org.springframework.lang"]),
    (
        "spring-context",
        &[
            "org.springframework.context",
            "org.springframework.stereotype",
            "org.springframework.scheduling",
            "org.springframework.cache",
            "org.springframework.validation",
            "org.springframework.format",
        ],
    ),
    ("spring-beans", &["org.springframework.beans"]),
    ("spring-expression", &["org.springframework.expression"]),
    ("spring-aop", &["org.springframework.aop"]),
    ("spring-jdbc", &["org.springframework.jdbc"]),
    ("spring-tx", &["org.springframework.transaction", "org.springframework.dao"]),
    ("spring-orm", &["org.springframework.orm"]),
    ("spring-messaging", &["org.springframework.messaging"]),
    ("spring-jms", &["org.springframework.jms"]),
    ("tomcat-", &["org.apache.catalina", "org.apache.coyote", "org.apache.tomcat"]),
    ("log4j-", &["org.apache.logging.log4j"]),
    ("jackson-databind", &["com.fasterxml.jackson.databind"]),
    ("jackson-core", &["com.fasterxml.jackson.core"]),
    ("jackson-annotations", &["com.fasterxml.jackson.annotation"]),
    ("commons-io", &["org.apache.commons.io"]),
    ("commons-lang3", &["org.apache.commons.lang3"]),
    ("commons-text", &["org.apache.commons.text"]),
    ("commons-collections4", &["org.apache.commons.collections4"]),
    ("commons-collections", &["org.apache.commons.collections"]),
    ("commons-compress", &["org.apache.commons.compress"]),
    ("commons-fileupload", &["org.apache.commons.fileupload"]),
    ("commons-beanutils", &["org.apache.commons.beanutils"]),
    ("commons-codec", &["org.apache.commons.codec"]),
    ("httpclient5", &["org.apache.hc.client5"]),
    ("httpcore5", &["org.apache.hc.core5"]),
    ("httpclient", &["org.apache.http"]),
    ("httpcore", &["org.apache.http"]),
    ("netty-codec-http2", &["io.netty.handler.codec.http2"]),
    ("netty-codec-http", &["io.netty.handler.codec.http"]),
    ("netty-handler", &["io.netty.handler"]),
    ("netty-", &["io.netty"]),
    ("snakeyaml", &["org.yaml.snakeyaml"]),
    ("guava", &["com.google.common"]),
    ("gson", &["com.google.gson"]),
    ("protobuf-java", &["com.google.protobuf"]),
    ("bcprov-", &["org.bouncycastle"]),
    ("bcpkix-", &["org.bouncycastle"]),
    ("postgresql", &["org.postgresql"]),
    ("logback-classic", &["ch.qos.logback.classic"]),
    ("logback-core", &["ch.qos.logback.core"]),
    ("slf4j-", &["org.slf4j"]),
    ("jetty-", &["org.eclipse.jetty"]),
    ("kafka-clients", &["org.apache.kafka"]),
    ("xstream", &["com.thoughtworks.xstream"]),
    ("okhttp", &["okhttp3"]),
    ("nimbus-jose-jwt", &["com.nimbusds"]),
    ("json-smart", &["net.minidev.json"]),
    ("hibernate-validator", &["org.hibernate.validator"]),
    ("hibernate-core", &["org.hibernate"]),
    ("undertow-", &["io.undertow"]),
    ("tika-", &["org.apache.tika"]),
    ("poi", &["org.apache.poi"]),
    ("poi-ooxml", &["org.apache.poi"]),
    ("activemq-", &["org.apache.activemq"]),
    ("avro", &["org.apache.avro"]),
];

fn maven_packages(artifact: &str) -> Vec<String> {
    let artifact = artifact.to_ascii_lowercase();
    let known = MAVEN_PACKAGES
        .iter()
        .find(|(pattern, _)| if pattern.ends_with('-') { artifact.starts_with(pattern) } else { artifact == *pattern });
    if let Some((_, packages)) = known {
        return packages.iter().map(|p| (*p).to_owned()).collect();
    }
    // Other Spring modules follow their artifact name:
    // spring-security-web → org.springframework.security.web.
    if let Some(rest) = artifact.strip_prefix("spring-") {
        return vec![format!("org.springframework.{}", rest.replace('-', "."))];
    }
    if let Some(rest) = artifact.strip_prefix("jackson-dataformat-") {
        return vec![format!("com.fasterxml.jackson.dataformat.{rest}")];
    }
    Vec::new()
}

impl Target {
    fn new(p: &PackageInput) -> Self {
        let ecosystem = Ecosystem::from_manager(p.manager.as_deref());
        let name = p.name.trim();
        let (modules, manifest_names) = match ecosystem {
            Ecosystem::Npm | Ecosystem::Go | Ecosystem::Nuget => (vec![name.to_owned()], vec![name.to_owned()]),
            Ecosystem::Pypi => {
                let lower = name.to_ascii_lowercase();
                let module = PYPI_MODULES
                    .iter()
                    .find(|(dist, _)| *dist == lower.replace('_', "-"))
                    .map_or_else(|| lower.replace(['-', '.'], "_"), |(_, m)| (*m).to_owned());
                (vec![module], vec![lower.replace('_', "-"), lower.replace('-', "_")])
            }
            Ecosystem::Maven => match name.split_once(':') {
                // groupId:artifactId — the artifact's own packages when known,
                // else the groupId (Java packages usually start with it).
                Some((group, artifact)) => {
                    let mut modules = maven_packages(artifact);
                    if modules.is_empty() {
                        modules.push(group.to_owned());
                    }
                    (modules, vec![artifact.to_owned()])
                }
                None => (maven_packages(name), vec![name.to_owned()]),
            },
            Ecosystem::Rubygems => (vec![name.to_owned(), name.replace('-', "/")], vec![name.to_owned()]),
            Ecosystem::Cargo => (vec![name.replace('-', "_")], vec![name.to_owned()]),
            // Composer names (vendor/package) do not tell the PHP namespace.
            Ecosystem::Composer => (Vec::new(), vec![name.to_owned()]),
            Ecosystem::System | Ecosystem::Unknown => (Vec::new(), Vec::new()),
        };
        Self { ecosystem, modules, manifest_names }
    }

    fn imports(&self, spec: &str) -> bool {
        let spec = spec.trim();
        self.modules.iter().any(|m| {
            let sep = match self.ecosystem {
                Ecosystem::Npm | Ecosystem::Go | Ecosystem::Rubygems => '/',
                Ecosystem::Cargo => ':',
                _ => '.',
            };
            spec == m || spec.strip_prefix(m.as_str()).is_some_and(|rest| rest.starts_with(sep))
        })
    }

    fn declared_in(&self, line: &str) -> bool {
        let line = line.to_ascii_lowercase();
        self.manifest_names.iter().any(|n| contains_word(&line, &n.to_ascii_lowercase()))
    }
}

/// Java packages of a Maven package, dotted (`org.springframework.web.servlet`);
/// empty for another ecosystem or an unknown artifact.
pub fn java_packages(p: &PackageInput) -> Vec<String> {
    let target = Target::new(p);
    if target.ecosystem == Ecosystem::Maven { target.modules } else { Vec::new() }
}

/// `needle` in `haystack`, not as part of a longer package name.
fn contains_word(haystack: &str, needle: &str) -> bool {
    if needle.is_empty() {
        return false;
    }
    let ident = |c: char| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '@' | '/');
    haystack.match_indices(needle).any(|(i, _)| {
        let before = haystack[..i].chars().next_back();
        let after = haystack[i + needle.len()..].chars().next();
        !before.is_some_and(ident) && !after.is_some_and(|c| ident(c) && c != '.' && c != '/')
    })
}

// ── results ─────────────────────────────────────────────────────────────

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Hit {
    pub path: String,
    /// 1-based.
    pub line: usize,
    pub snippet: String,
    pub url: String,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    /// A named vulnerable function is called.
    Called,
    /// A function of that name is called, but the package's imports cannot
    /// be recognised: it may belong to another library.
    CalledUnverified,
    Imported,
    DeclaredOnly,
    /// Not in the code read: base image or transitive dependency.
    NotFound,
    /// Operating-system package: not the application's code.
    System,
    /// Ecosystem whose imports Pathos cannot recognise.
    Unsupported,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PackageUsage {
    pub name: String,
    pub version: Option<String>,
    pub manager: Option<String>,
    pub verdict: Verdict,
    /// Import prefixes looked for (empty: imports not recognisable).
    #[serde(default)]
    pub searched_imports: Vec<String>,
    /// Names looked for in manifests.
    #[serde(default)]
    pub searched_manifests: Vec<String>,
    pub declared: Vec<Hit>,
    pub imports: Vec<Hit>,
    pub imports_total: usize,
    pub calls: Vec<Hit>,
    pub calls_total: usize,
    /// Calls of a named function in files that do not import the package:
    /// shown apart, they may belong to another library.
    #[serde(default)]
    pub calls_elsewhere: Vec<Hit>,
    #[serde(default)]
    pub calls_elsewhere_total: usize,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ProjectResult {
    pub files_listed: usize,
    /// Files downloaded by this run.
    pub files_read: usize,
    /// Files taken from the code index, unchanged since they were read.
    #[serde(default)]
    pub files_cached: usize,
    /// Code version analysed (SonarQube analysis date, GitLab commit).
    #[serde(default)]
    pub revision: Option<String>,
    /// Files skipped: over the size limit, or beyond [`MAX_SCANNED`].
    pub files_skipped: usize,
    pub list_truncated: bool,
    pub packages: Vec<PackageUsage>,
}

// ── scanning ────────────────────────────────────────────────────────────

fn language(path: &str) -> Option<SupportLang> {
    let ext = path.rsplit_once('.')?.1.to_ascii_lowercase();
    Some(match ext.as_str() {
        "js" | "jsx" | "mjs" | "cjs" => SupportLang::JavaScript,
        "ts" | "mts" | "cts" => SupportLang::TypeScript,
        "tsx" => SupportLang::Tsx,
        "py" => SupportLang::Python,
        "java" => SupportLang::Java,
        "kt" | "kts" => SupportLang::Kotlin,
        "scala" => SupportLang::Scala,
        "go" => SupportLang::Go,
        "cs" => SupportLang::CSharp,
        "php" => SupportLang::Php,
        "rb" => SupportLang::Ruby,
        "rs" => SupportLang::Rust,
        _ => return None,
    })
}

/// Node kinds holding an import, per language.
fn import_kinds(lang: SupportLang) -> &'static [&'static str] {
    use SupportLang::*;
    match lang {
        JavaScript | TypeScript | Tsx => &["import_statement", "export_statement", "call_expression"],
        Python => &["import_statement", "import_from_statement"],
        Java | Scala => &["import_declaration"],
        Kotlin => &["import_header"],
        Go => &["import_spec"],
        CSharp => &["using_directive"],
        Php => &["namespace_use_clause"],
        Ruby => &["call"],
        Rust => &["use_declaration", "extern_crate_declaration"],
        _ => &[],
    }
}

fn call_kinds(lang: SupportLang) -> &'static [&'static str] {
    use SupportLang::*;
    match lang {
        JavaScript | TypeScript | Tsx => &["call_expression", "new_expression"],
        Python => &["call"],
        Java => &["method_invocation", "object_creation_expression"],
        Kotlin | Scala | Go | Rust => &["call_expression"],
        CSharp => &["invocation_expression", "object_creation_expression"],
        Php => &["function_call_expression", "member_call_expression", "scoped_call_expression"],
        Ruby => &["call"],
        _ => &[],
    }
}

/// First quoted string of `text`, without its quotes.
fn quoted(text: &str) -> Option<String> {
    let start = text.find(['"', '\'', '`'])?;
    let quote = text[start..].chars().next()?;
    let rest = &text[start + 1..];
    Some(rest[..rest.find(quote)?].to_owned())
}

/// Module names an import node refers to.
fn import_specs(lang: SupportLang, kind: &str, text: &str) -> Vec<String> {
    use SupportLang::*;
    let text = text.trim();
    let strip = |t: &str, words: &[&str]| {
        let mut t = t.trim().trim_end_matches(';').trim();
        loop {
            let before = t;
            for w in words {
                if let Some(rest) = t.strip_prefix(w)
                    && rest.starts_with(char::is_whitespace)
                {
                    t = rest.trim_start();
                }
            }
            if t == before {
                return t.to_owned();
            }
        }
    };
    match lang {
        JavaScript | TypeScript | Tsx => {
            if kind == "call_expression" {
                let callee = text.split('(').next().unwrap_or_default().trim();
                if callee != "require" && callee != "import" {
                    return Vec::new();
                }
            } else if kind == "export_statement" && !text.contains(" from ") {
                return Vec::new();
            }
            // The module is the last string of an import statement.
            let last = text.rfind(['"', '\'']).and_then(|end| {
                let q = text[end..].chars().next()?;
                let start = text[..end].rfind(q)?;
                Some(text[start + 1..end].to_owned())
            });
            last.or_else(|| quoted(text)).into_iter().collect()
        }
        Python => {
            if let Some(rest) = text.strip_prefix("from") {
                rest.split(" import").next().map(|m| m.trim().to_owned()).into_iter().collect()
            } else {
                text.trim_start_matches("import")
                    .split(',')
                    .map(|p| p.split(" as ").next().unwrap_or_default().trim().to_owned())
                    .filter(|p| !p.is_empty())
                    .collect()
            }
        }
        Java | Kotlin | Scala => {
            let t = strip(text, &["import", "static"]);
            let t = t.split(['{', ' ']).next().unwrap_or_default();
            vec![t.trim_end_matches(".*").trim_end_matches('.').to_owned()]
        }
        Go => quoted(text).into_iter().collect(),
        CSharp => {
            let t = strip(text, &["global", "using", "static"]);
            vec![t.rsplit('=').next().unwrap_or_default().trim().to_owned()]
        }
        Php => {
            let t = text.split(" as ").next().unwrap_or_default().trim().trim_start_matches('\\');
            vec![t.replace('\\', ".")]
        }
        Ruby => {
            let callee = text.split(['(', ' ']).next().unwrap_or_default();
            if callee == "require" { quoted(text).into_iter().collect() } else { Vec::new() }
        }
        Rust => {
            let t = strip(text, &["pub", "pub(crate)", "use", "extern", "crate"]);
            let t = t.trim_start_matches("::");
            vec![t.split(['{', ' ', ';']).next().unwrap_or_default().to_owned()]
        }
        _ => Vec::new(),
    }
}

/// Name called by a call node: its last identifier (`load` for `yaml.load(x)`).
fn callee_name(node_text: &str, callee: Option<&str>) -> String {
    let head = callee.unwrap_or_else(|| node_text.split('(').next().unwrap_or_default());
    let head = head.trim().trim_start_matches("new ").trim();
    let head = head.split('<').next().unwrap_or_default();
    head.rsplit(|c: char| !(c.is_alphanumeric() || c == '_' || c == '$'))
        .find(|s| !s.is_empty())
        .unwrap_or_default()
        .to_owned()
}

/// Last segment of a symbol the user typed: `ObjectMapper.readValue` → `readValue`.
pub fn symbol_name(symbol: &str) -> String {
    callee_name(symbol.trim().trim_end_matches("()"), None)
}

#[derive(Default)]
struct FileHits {
    declared: Vec<Vec<Hit>>,
    imports: Vec<Vec<Hit>>,
    calls: Vec<Vec<Hit>>,
    /// Calls of a named function in files that do not import the package.
    elsewhere: Vec<Vec<Hit>>,
}

fn snippet(line: &str) -> String {
    let t = line.trim();
    if t.chars().count() > 160 { format!("{}…", t.chars().take(160).collect::<String>()) } else { t.to_owned() }
}

/// Version of what the index stores, part of its revision: a new format
/// makes every project read again once (1.6 added file text and the tree).
const INDEX_FORMAT: &str = "v2";

/// Manifest text kept in the index, at most.
const MAX_MANIFEST_BYTES: usize = 256 * 1024;

const ALL_ECOSYSTEMS: &[Ecosystem] = &[
    Ecosystem::Npm,
    Ecosystem::Pypi,
    Ecosystem::Maven,
    Ecosystem::Go,
    Ecosystem::Nuget,
    Ecosystem::Composer,
    Ecosystem::Rubygems,
    Ecosystem::Cargo,
];

fn file_name(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

fn extension(path: &str) -> String {
    path.rsplit_once('.').map(|(_, e)| e.to_ascii_lowercase()).unwrap_or_default()
}

fn is_manifest(path: &str) -> bool {
    ALL_ECOSYSTEMS.iter().any(|e| e.is_manifest(file_name(path)))
}

/// Files the index keeps: sources of a supported language and manifests.
fn indexable(path: &str) -> bool {
    language(path).is_some() || is_manifest(path)
}

/// What one file says, whatever the package looked for: this is what the
/// code index stores, so another CVE on the same code needs no download.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct FileFacts {
    /// (1-based line, module names, snippet).
    pub imports: Vec<(usize, Vec<String>, String)>,
    /// (1-based line, called name, snippet).
    pub calls: Vec<(usize, String, String)>,
    /// Full text of a manifest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manifest: Option<String>,
}

pub fn extract(path: &str, text: &str) -> FileFacts {
    let lines: Vec<&str> = text.lines().collect();
    let line_text = |l: usize| snippet(lines.get(l).copied().unwrap_or_default());
    let mut facts = FileFacts::default();
    if is_manifest(path) && text.len() <= MAX_MANIFEST_BYTES {
        facts.manifest = Some(text.to_owned());
    }
    let Some(lang) = language(path) else { return facts };
    let grep = lang.ast_grep(text);
    let root = grep.root();
    let (imports, calls) = (import_kinds(lang), call_kinds(lang));
    for node in root.dfs() {
        let kind = node.kind();
        let line = node.start_pos().line();
        if imports.contains(&kind.as_ref()) {
            let specs: Vec<String> =
                import_specs(lang, &kind, &node.text()).into_iter().filter(|s| !s.is_empty()).collect();
            if !specs.is_empty() {
                facts.imports.push((line + 1, specs, line_text(line)));
            }
        }
        if calls.contains(&kind.as_ref()) {
            let callee = ["function", "name", "method", "constructor", "type"]
                .iter()
                .find_map(|f| node.field(f))
                .map(|c| c.text().into_owned());
            let name = callee_name(&node.text(), callee.as_deref());
            if !name.is_empty() {
                facts.calls.push((line + 1, name, line_text(line)));
            }
        }
    }
    facts
}

/// Everything one file's facts say about the targets.
fn match_facts(
    path: &str,
    facts: &FileFacts,
    targets: &[Target],
    symbols: &[String],
    url: &dyn Fn(usize) -> String,
) -> FileHits {
    let n = targets.len();
    let mut out = FileHits {
        declared: vec![Vec::new(); n],
        imports: vec![Vec::new(); n],
        calls: vec![Vec::new(); n],
        elsewhere: vec![Vec::new(); n],
    };
    let hit =
        |line: usize, snippet: &str| Hit { path: path.to_owned(), line, snippet: snippet.to_owned(), url: url(line) };

    if let Some(manifest) = &facts.manifest {
        for (i, t) in targets.iter().enumerate() {
            if t.ecosystem.is_manifest(file_name(path)) {
                for (l, line) in manifest.lines().enumerate() {
                    if t.declared_in(line) {
                        out.declared[i].push(hit(l + 1, &snippet(line)));
                    }
                }
            }
        }
    }

    let ext = extension(path);
    let relevant: Vec<usize> = (0..n).filter(|&i| targets[i].ecosystem.extensions().contains(&ext.as_str())).collect();
    if relevant.is_empty() {
        return out;
    }
    for (line, specs, text) in &facts.imports {
        for &i in &relevant {
            if specs.iter().any(|s| targets[i].imports(s)) {
                out.imports[i].push(hit(*line, text));
            }
        }
    }
    let wanted: BTreeSet<String> = symbols.iter().map(|s| symbol_name(s)).filter(|s| !s.is_empty()).collect();
    if wanted.is_empty() {
        return out;
    }
    // Calls count only in files that import the package, unless its imports
    // cannot be recognised (Maven artifact without group, Composer).
    for &i in &relevant {
        let counted = !out.imports[i].is_empty() || targets[i].modules.is_empty();
        for (line, name, text) in &facts.calls {
            if wanted.contains(name) {
                if counted { &mut out.calls[i] } else { &mut out.elsewhere[i] }.push(hit(*line, text));
            }
        }
    }
    out
}

#[cfg(test)]
fn scan_file(
    path: &str,
    text: &str,
    targets: &[Target],
    symbols: &[String],
    url: &dyn Fn(usize) -> String,
) -> FileHits {
    match_facts(path, &extract(path, text), targets, symbols, url)
}

/// Where the code of a project is read: SonarQube, GitLab or Gitea.
#[derive(Clone, Debug)]
pub enum CodeSource {
    Sonar { server: sonar::Server, project: String },
    Gitlab { server: gitlab::Server, id: u64, branch: String, web_url: String },
    Gitea { server: gitea::Server, id: u64, full_name: String, branch: String, web_url: String },
}

impl CodeSource {
    /// Key of the project in the links table and in the code index.
    fn key(&self) -> String {
        match self {
            Self::Sonar { project, .. } => project.clone(),
            Self::Gitlab { id, .. } => gitlab::link_key(*id),
            Self::Gitea { id, .. } => gitea::link_key(*id),
        }
    }

    /// Version of the code: last SonarQube analysis, or GitLab / Gitea branch head.
    pub(crate) async fn revision(&self, http: &reqwest::Client) -> Result<Option<String>> {
        match self {
            // Without the analysis date the index is simply read again.
            Self::Sonar { server, project } => match sonar::analysis_date(http, server, project).await {
                Ok(date) => Ok(date),
                Err(err) => {
                    tracing::info!(project = %project, error = %format!("{err:#}"), "date d'analyse SonarQube inconnue");
                    Ok(None)
                }
            },
            Self::Gitlab { server, id, branch, .. } => gitlab::branch_head(http, server, *id, branch).await.map(Some),
            Self::Gitea { server, full_name, branch, .. } => {
                gitea::branch_head(http, server, full_name, branch).await.map(Some)
            }
        }
    }

    pub(crate) async fn files(&self, http: &reqwest::Client) -> Result<(Vec<SourceFile>, bool)> {
        match self {
            Self::Sonar { server, project } => sonar::files(http, server, project).await,
            Self::Gitlab { server, id, branch, .. } => gitlab::files(http, server, *id, branch).await,
            Self::Gitea { server, full_name, branch, .. } => gitea::files(http, server, full_name, branch).await,
        }
    }

    pub async fn read(&self, http: &reqwest::Client, file: &SourceFile) -> Result<Option<String>> {
        match self {
            Self::Sonar { server, .. } => sonar::source(http, server, &file.key).await,
            Self::Gitlab { server, id, branch, .. } => gitlab::source(http, server, *id, branch, &file.path).await,
            Self::Gitea { server, full_name, branch, .. } => {
                gitea::source(http, server, full_name, branch, &file.path).await
            }
        }
    }

    /// Bytes of a file (images, PDF…), `None` when it is too large.
    pub async fn read_bytes(&self, http: &reqwest::Client, file: &SourceFile) -> Result<Option<Vec<u8>>> {
        match self {
            Self::Sonar { server, .. } => sonar::raw(http, server, &file.key).await,
            Self::Gitlab { server, id, branch, .. } => gitlab::raw(http, server, *id, branch, &file.path).await,
            Self::Gitea { server, full_name, branch, .. } => {
                gitea::raw(http, server, full_name, branch, &file.path).await
            }
        }
    }

    pub fn url(&self, file_key: &str, path: &str, line: usize) -> String {
        match self {
            Self::Sonar { server, project } => sonar::code_url(&server.url, project, file_key, line),
            Self::Gitlab { branch, web_url, .. } => gitlab::blob_url(web_url, branch, path, line),
            Self::Gitea { branch, web_url, .. } => gitea::blob_url(web_url, branch, path, line),
        }
    }
}

// ── code index ──────────────────────────────────────────────────────────

/// A file in the index.
#[derive(Clone, Debug)]
pub(crate) struct Indexed {
    pub path: String,
    pub file_key: String,
    revision: String,
    facts: FileFacts,
    /// Text of the file, for the code browser and its search.
    pub content: Option<String>,
}

#[derive(Clone, Debug)]
pub(crate) struct IndexMeta {
    pub revision: String,
    pub files_listed: usize,
    pub files_skipped: usize,
    pub list_truncated: bool,
}

pub(crate) fn load_index(conn: &Connection, project: &str) -> Result<(Option<IndexMeta>, Vec<Indexed>)> {
    let meta = conn
        .query_row(
            "SELECT revision, files_listed, files_skipped, list_truncated FROM code_index_meta WHERE project_key = ?1",
            [project],
            |r| {
                Ok(IndexMeta {
                    revision: r.get(0)?,
                    files_listed: r.get::<_, i64>(1)? as usize,
                    files_skipped: r.get::<_, i64>(2)? as usize,
                    list_truncated: r.get(3)?,
                })
            },
        )
        .optional()?;
    let mut stmt =
        conn.prepare("SELECT path, file_key, revision, facts, content FROM code_index WHERE project_key = ?1")?;
    let rows = stmt.query_map([project], |r| {
        let facts: String = r.get(3)?;
        Ok(Indexed {
            path: r.get(0)?,
            file_key: r.get(1)?,
            revision: r.get(2)?,
            facts: serde_json::from_str(&facts).unwrap_or_default(),
            content: r.get(4)?,
        })
    })?;
    Ok((meta, rows.collect::<Result<_, _>>()?))
}

/// Replace the index of a project by `files`, and its file list by
/// `listed` when given (one transaction).
fn save_index(
    conn: &mut Connection,
    project: &str,
    meta: &IndexMeta,
    files: &[Indexed],
    listed: Option<&[SourceFile]>,
) -> Result<()> {
    let tx = conn.transaction()?;
    tx.execute("DELETE FROM code_index WHERE project_key = ?1", [project])?;
    {
        let mut insert = tx.prepare(
            "INSERT INTO code_index (project_key, path, file_key, revision, facts, content)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        )?;
        for f in files {
            insert.execute(params![
                project,
                f.path,
                f.file_key,
                f.revision,
                serde_json::to_string(&f.facts)?,
                f.content
            ])?;
        }
    }
    if let Some(listed) = listed {
        tx.execute("DELETE FROM code_files WHERE project_key = ?1", [project])?;
        let mut insert = tx.prepare(
            "INSERT INTO code_files (project_key, path, file_key) VALUES (?1, ?2, ?3)
             ON CONFLICT(org_id, project_key, path) DO NOTHING",
        )?;
        for f in listed {
            insert.execute(params![project, f.path, f.key])?;
        }
    }
    tx.execute(
        "INSERT INTO code_index_meta (project_key, revision, files_listed, files_skipped, list_truncated, indexed_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)
         ON CONFLICT(org_id, project_key) DO UPDATE SET revision = excluded.revision, files_listed = excluded.files_listed,
           files_skipped = excluded.files_skipped, list_truncated = excluded.list_truncated,
           indexed_at = excluded.indexed_at",
        params![
            project,
            meta.revision,
            meta.files_listed as i64,
            meta.files_skipped as i64,
            meta.list_truncated,
            db::now()
        ],
    )?;
    tx.commit()?;
    Ok(())
}

/// Bring the index of a project up to date: nothing is read when the code
/// has not changed; on GitLab only changed files are read again.
/// Returns the indexed files, the metadata, and how many files were read.
pub(crate) async fn refresh_index(
    http: &reqwest::Client,
    pool: &db::DbPool,
    source: &CodeSource,
    force: bool,
) -> Result<(Vec<Indexed>, IndexMeta, usize)> {
    let key = source.key();
    let k = key.clone();
    let (meta, cached) = db::run(pool, move |conn| load_index(conn, &k)).await?;
    // No revision known: read everything again.
    let revision = source.revision(http).await?.unwrap_or_else(|| format!("inconnue-{}", db::now()));
    let revision = format!("{INDEX_FORMAT}:{revision}");
    if !force && let Some(meta) = meta.filter(|m| m.revision == revision) {
        return Ok((cached, meta, 0));
    }

    let (listed, list_truncated) = source.files(http).await?;
    let mut files: Vec<SourceFile> = listed.iter().filter(|f| indexable(&f.path)).cloned().collect();
    let over = files.len().saturating_sub(MAX_SCANNED);
    files.truncate(MAX_SCANNED);

    let mut kept = Vec::new();
    let mut to_read = Vec::new();
    for file in files {
        let file_revision = file.revision.clone().unwrap_or_else(|| revision.clone());
        match cached.iter().find(|c| c.path == file.path) {
            // Entries indexed before 1.6 have no text: read them again.
            Some(c) if !force && c.revision == file_revision && c.content.is_some() => kept.push(c.clone()),
            _ => to_read.push((file, file_revision)),
        }
    }

    let source = Arc::new(source.clone());
    let semaphore = Arc::new(tokio::sync::Semaphore::new(PARALLEL));
    let mut set = tokio::task::JoinSet::new();
    for (file, file_revision) in to_read {
        let (http, source, semaphore) = (http.clone(), source.clone(), semaphore.clone());
        set.spawn(async move {
            let _permit = semaphore.acquire_owned().await.ok()?;
            let text = match source.read(&http, &file).await {
                Ok(Some(text)) => text,
                Ok(None) => return Some(Err(None)),
                Err(err) => return Some(Err(Some(err))),
            };
            let path = file.path.clone();
            let (facts, text) = tokio::task::spawn_blocking(move || (extract(&path, &text), text)).await.ok()?;
            Some(Ok(Indexed {
                path: file.path,
                file_key: file.key,
                revision: file_revision,
                facts,
                content: Some(text),
            }))
        });
    }
    let (mut read, mut skipped) = (0usize, over);
    while let Some(done) = set.join_next().await {
        match done {
            Ok(Some(Ok(indexed))) => {
                read += 1;
                kept.push(indexed);
            }
            // A refused read (403) applies to every file: stop there, index unchanged.
            Ok(Some(Err(Some(err)))) => {
                set.abort_all();
                return Err(err);
            }
            Ok(Some(Err(None))) | Ok(None) | Err(_) => skipped += 1,
        }
    }
    let meta = IndexMeta { revision, files_listed: listed.len(), files_skipped: skipped, list_truncated };
    let (k, m, f) = (key, meta.clone(), kept.clone());
    db::run(pool, move |conn| save_index(conn, &k, &m, &f, Some(&listed))).await?;
    Ok((kept, meta, read))
}

/// Analyse one project (SonarQube or GitLab) for the given packages, from
/// its code index (refreshed first when the code changed, or on `force`).
pub async fn analyze_project(
    http: &reqwest::Client,
    pool: &db::DbPool,
    source: &CodeSource,
    packages: &[PackageInput],
    symbols: &[String],
    force: bool,
) -> Result<ProjectResult> {
    let targets: Vec<Target> = packages.iter().map(Target::new).collect();
    let searchable = targets.iter().any(|t| !t.ecosystem.extensions().is_empty());
    let (indexed, meta, read) = if searchable {
        refresh_index(http, pool, source, force).await?
    } else {
        (Vec::new(), IndexMeta { revision: String::new(), files_listed: 0, files_skipped: 0, list_truncated: false }, 0)
    };
    let cached = indexed.len().saturating_sub(read);
    let (source, symbols) = (source.clone(), symbols.to_vec());
    let packages = packages.to_vec();
    tokio::task::spawn_blocking(move || {
        let mut totals = FileHits {
            declared: vec![Vec::new(); targets.len()],
            imports: vec![Vec::new(); targets.len()],
            calls: vec![Vec::new(); targets.len()],
            elsewhere: vec![Vec::new(); targets.len()],
        };
        let mut counts = vec![(0usize, 0usize, 0usize); targets.len()];
        for f in &indexed {
            let url = |line: usize| source.url(&f.file_key, &f.path, line);
            let hits = match_facts(&f.path, &f.facts, &targets, &symbols, &url);
            for (i, count) in counts.iter_mut().enumerate() {
                count.0 += hits.imports[i].len();
                count.1 += hits.calls[i].len();
                count.2 += hits.elsewhere[i].len();
                for (all, new) in [
                    (&mut totals.declared[i], &hits.declared[i]),
                    (&mut totals.imports[i], &hits.imports[i]),
                    (&mut totals.calls[i], &hits.calls[i]),
                    (&mut totals.elsewhere[i], &hits.elsewhere[i]),
                ] {
                    all.extend(new.iter().cloned());
                }
            }
        }
        let packages = packages
            .iter()
            .zip(targets.iter())
            .enumerate()
            .map(|(i, (p, t))| {
                let tidy = |mut v: Vec<Hit>| {
                    v.sort_by(|a, b| (&a.path, a.line).cmp(&(&b.path, b.line)));
                    v.truncate(MAX_HITS);
                    v
                };
                let declared = tidy(std::mem::take(&mut totals.declared[i]));
                let imports = tidy(std::mem::take(&mut totals.imports[i]));
                let calls = tidy(std::mem::take(&mut totals.calls[i]));
                let calls_elsewhere = tidy(std::mem::take(&mut totals.elsewhere[i]));
                let verdict = if t.ecosystem == Ecosystem::System {
                    Verdict::System
                } else if !calls.is_empty() && t.modules.is_empty() {
                    Verdict::CalledUnverified
                } else if !calls.is_empty() {
                    Verdict::Called
                } else if !imports.is_empty() {
                    Verdict::Imported
                } else if !declared.is_empty() {
                    Verdict::DeclaredOnly
                } else if t.modules.is_empty() {
                    Verdict::Unsupported
                } else {
                    Verdict::NotFound
                };
                PackageUsage {
                    name: p.name.clone(),
                    version: p.version.clone(),
                    manager: p.manager.clone(),
                    verdict,
                    searched_imports: t.modules.clone(),
                    searched_manifests: t.manifest_names.clone(),
                    declared,
                    imports,
                    imports_total: counts[i].0,
                    calls,
                    calls_total: counts[i].1,
                    calls_elsewhere,
                    calls_elsewhere_total: counts[i].2,
                }
            })
            .collect();
        ProjectResult {
            files_listed: meta.files_listed,
            files_read: read,
            files_cached: cached,
            files_skipped: meta.files_skipped,
            list_truncated: meta.list_truncated,
            revision: Some(meta.revision),
            packages,
        }
    })
    .await
    .context("analyse interrompue")
}

/// Symbols typed by the user: `yaml.load, ObjectMapper.readValue`.
pub fn parse_symbols(raw: &str) -> Result<Vec<String>, String> {
    let symbols: Vec<String> =
        raw.split([',', '\n', ';']).map(|s| s.trim().to_owned()).filter(|s| !s.is_empty()).collect();
    if symbols.len() > MAX_SYMBOLS {
        return Err(format!("{MAX_SYMBOLS} fonctions au maximum"));
    }
    if symbols.iter().any(|s| s.len() > 200 || symbol_name(s).is_empty()) {
        return Err("fonction invalide : un nom comme yaml.load ou ObjectMapper.readValue".into());
    }
    Ok(symbols)
}

// ── persistence ─────────────────────────────────────────────────────────

#[derive(Clone, Debug, Serialize)]
pub struct Analysis {
    pub project_key: String,
    pub project_name: String,
    pub status: String,
    pub symbols: Vec<String>,
    pub started_at: String,
    pub started_by: String,
    pub finished_at: Option<String>,
    pub error: Option<String>,
    pub result: Option<ProjectResult>,
}

/// Analyses of a CVE, one per project. A run older than 30 minutes that
/// never finished (restart) is reported as failed.
pub fn analyses(conn: &Connection, cve: &str) -> Result<Vec<Analysis>> {
    let mut stmt = conn.prepare(
        "SELECT project_key, project_name, status, symbols, started_at, started_by, finished_at, error, result,
                status = 'running' AND started_at < ?2
           FROM usage_analyses WHERE cve = ?1 ORDER BY project_name",
    )?;
    let stale = (chrono::Utc::now() - chrono::Duration::minutes(30)).format("%Y-%m-%dT%H:%M:%SZ").to_string();
    let rows = stmt.query_map(params![cve, stale], |r| {
        let stale: bool = r.get(9)?;
        let symbols: String = r.get(3)?;
        let result: Option<String> = r.get(8)?;
        Ok(Analysis {
            project_key: r.get(0)?,
            project_name: r.get(1)?,
            status: if stale { "failed".into() } else { r.get(2)? },
            symbols: serde_json::from_str(&symbols).unwrap_or_default(),
            started_at: r.get(4)?,
            started_by: r.get(5)?,
            finished_at: r.get(6)?,
            error: if stale { Some("analyse interrompue (redémarrage ?)".into()) } else { r.get(7)? },
            result: result.and_then(|s| serde_json::from_str(&s).ok()),
        })
    })?;
    Ok(rows.collect::<Result<_, _>>()?)
}

/// Mark the projects as running; `false` when one already runs for this CVE.
pub fn start(
    conn: &Connection,
    cve: &str,
    projects: &[(String, String)],
    symbols: &[String],
    by: &str,
) -> Result<bool> {
    let running = analyses(conn, cve)?.iter().any(|a| a.status == "running");
    if running {
        return Ok(false);
    }
    let symbols = serde_json::to_string(symbols)?;
    let now = db::now();
    for (key, name) in projects {
        conn.execute(
            "INSERT INTO usage_analyses (cve, project_key, project_name, status, symbols, started_at, started_by)
             VALUES (?1, ?2, ?3, 'running', ?4, ?5, ?6)
             ON CONFLICT(org_id, cve, project_key) DO UPDATE SET project_name = excluded.project_name, status = 'running',
               symbols = excluded.symbols, started_at = excluded.started_at, started_by = excluded.started_by,
               finished_at = NULL, error = NULL, result = NULL",
            params![cve, key, name, symbols, now, by],
        )?;
    }
    Ok(true)
}

pub fn finish(conn: &Connection, cve: &str, project: &str, outcome: &Result<ProjectResult, String>) -> Result<()> {
    let (status, result, error) = match outcome {
        Ok(r) => ("done", Some(serde_json::to_string(r)?), None),
        Err(e) => ("failed", None, Some(e.clone())),
    };
    conn.execute(
        "UPDATE usage_analyses SET status = ?3, result = ?4, error = ?5, finished_at = ?6
          WHERE cve = ?1 AND project_key = ?2",
        params![cve, project, status, result, error, db::now()],
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pkg(name: &str, manager: &str) -> PackageInput {
        PackageInput { name: name.into(), version: Some("1.0".into()), manager: Some(manager.into()) }
    }

    fn scan(path: &str, text: &str, p: &PackageInput, symbols: &[&str]) -> FileHits {
        let targets = vec![Target::new(p)];
        let symbols: Vec<String> = symbols.iter().map(|s| (*s).to_owned()).collect();
        scan_file(path, text, &targets, &symbols, &|l| format!("u#{l}"))
    }

    #[test]
    fn javascript_imports_and_calls() {
        let src = "import _ from 'lodash';\nconst m = require(\"lodash/merge\");\nconst x = require('lodash-es');\n\
                   _.template(a);\nm(a, b);\n";
        let h = scan("web/app.js", src, &pkg("lodash", "NPM"), &["_.template"]);
        assert_eq!(h.imports[0].iter().map(|x| x.line).collect::<Vec<_>>(), [1, 2]);
        assert_eq!(h.calls[0].len(), 1);
        assert_eq!(h.calls[0][0].line, 4);
        assert_eq!(h.calls[0][0].url, "u#4");
    }

    #[test]
    fn python_imports_use_the_module_name() {
        let src = "import os, yaml as y\nfrom yaml.loader import SafeLoader\nimport yamllint\ny.load(data)\n";
        let h = scan("svc/main.py", src, &pkg("PyYAML", "PYTHONPKG"), &["yaml.load"]);
        assert_eq!(h.imports[0].iter().map(|x| x.line).collect::<Vec<_>>(), [1, 2]);
        assert_eq!(h.calls[0].iter().map(|x| x.line).collect::<Vec<_>>(), [4]);
    }

    #[test]
    fn java_imports_match_the_group() {
        let src = "package a;\nimport org.apache.logging.log4j.LogManager;\nimport org.apache.commons.lang3.StringUtils;\n\
                   class A { void f() { LogManager.getLogger(A.class).info(\"x\"); } }\n";
        let p = pkg("org.apache.logging.log4j:log4j-core", "JAR");
        let h = scan("src/main/java/a/A.java", src, &p, &["Logger.info"]);
        assert_eq!(h.imports[0].iter().map(|x| x.line).collect::<Vec<_>>(), [2]);
        assert_eq!(h.calls[0].len(), 1);
        let spring = Target::new(&pkg("spring-webmvc", "JAVA"));
        assert!(spring.imports("org.springframework.web.servlet.DispatcherServlet"));
        let webmvc = Target::new(&pkg("org.springframework:spring-webmvc", "JAR"));
        assert_eq!(webmvc.modules, ["org.springframework.web.servlet"]);
        assert!(!webmvc.imports("org.springframework.beans.factory.annotation.Autowired"));
        assert!(!webmvc.imports("org.springframework.web.bind.annotation.GetMapping"));
        let web = Target::new(&pkg("org.springframework:spring-web", "JAR"));
        assert!(web.imports("org.springframework.web.bind.annotation.GetMapping"));
        assert_eq!(
            Target::new(&pkg("org.springframework.security:spring-security-web", "JAR")).modules,
            ["org.springframework.security.web"]
        );
        assert_eq!(Target::new(&pkg("org.acme.libs:acme-utils", "JAR")).modules, ["org.acme.libs"]);
        assert!(Target::new(&pkg("unknown-lib", "JAR")).modules.is_empty());
        let jackson = Target::new(&pkg("com.fasterxml.jackson.core:jackson-databind", "JAR"));
        assert!(jackson.imports("com.fasterxml.jackson.databind.ObjectMapper"));
        assert!(!jackson.imports("com.fasterxml.jackson.annotation.JsonProperty"));
    }

    #[test]
    fn go_csharp_and_rust_imports() {
        let go = "package main\nimport (\n  \"fmt\"\n  h \"golang.org/x/net/html\"\n)\nfunc main() { h.Parse(r) }\n";
        let h = scan("cmd/main.go", go, &pkg("golang.org/x/net", "GOBINARY"), &["html.Parse"]);
        assert_eq!(h.imports[0].iter().map(|x| x.line).collect::<Vec<_>>(), [4]);
        assert_eq!(h.calls[0].len(), 1);

        let cs =
            "using System;\nusing Newtonsoft.Json.Linq;\nclass A { void F() { JsonConvert.DeserializeObject(s); } }\n";
        let h = scan("A.cs", cs, &pkg("Newtonsoft.Json", "NUGET"), &["JsonConvert.DeserializeObject"]);
        assert_eq!(h.imports[0].len(), 1);
        assert_eq!(h.calls[0].len(), 1);

        let rs = "use hyper::{Body, Client};\nuse hyperx::X;\nfn main() {}\n";
        let h = scan("src/main.rs", rs, &pkg("hyper", "CARGO"), &[]);
        assert_eq!(h.imports[0].iter().map(|x| x.line).collect::<Vec<_>>(), [1]);
    }

    #[test]
    fn manifests_declare_packages() {
        let pom = "<dependency>\n  <artifactId>log4j-core</artifactId>\n</dependency>\n<artifactId>log4j-core-extra</artifactId>\n";
        let h = scan("pom.xml", pom, &pkg("org.apache.logging.log4j:log4j-core", "JAR"), &[]);
        assert_eq!(h.declared[0].iter().map(|x| x.line).collect::<Vec<_>>(), [2]);
        let req = "requests==2.0\npyyaml>=5\n";
        let h = scan("requirements-dev.txt", req, &pkg("PyYAML", "PIP"), &[]);
        assert_eq!(h.declared[0].len(), 1);
        let pkg_json = "{ \"dependencies\": { \"lodash\": \"^4\", \"lodash.merge\": \"1\" } }";
        let h = scan("package.json", pkg_json, &pkg("lodash", "NPM"), &[]);
        assert_eq!(h.declared[0].len(), 1);
    }

    #[test]
    fn calls_need_an_import_and_other_languages_are_ignored() {
        let src = "def f():\n    load(x)\n";
        let h = scan("a.py", src, &pkg("PyYAML", "PIP"), &["yaml.load"]);
        assert!(h.calls[0].is_empty());
        assert_eq!(h.elsewhere[0].iter().map(|x| x.line).collect::<Vec<_>>(), [2]);
        assert!(scan("a.js", "import yaml from 'yaml'", &pkg("PyYAML", "PIP"), &[]).imports[0].is_empty());
    }

    #[test]
    fn ecosystems_and_symbols() {
        assert_eq!(Ecosystem::from_manager(Some("OS")), Ecosystem::System);
        assert_eq!(Ecosystem::from_manager(Some("GOBINARY")), Ecosystem::Go);
        assert_eq!(Ecosystem::from_manager(None), Ecosystem::Unknown);
        assert_eq!(symbol_name("ObjectMapper.readValue()"), "readValue");
        assert_eq!(symbol_name("Foo::bar"), "bar");
        assert_eq!(parse_symbols("yaml.load, ObjectMapper.readValue").unwrap().len(), 2);
        assert!(parse_symbols("...").is_err());
        assert!(contains_word("\"lodash\": \"^4\"", "lodash"));
        assert!(!contains_word("\"lodash-es\": \"^4\"", "lodash"));
    }

    #[test]
    fn facts_survive_the_index() {
        let src = "import yaml
yaml.load(x)
print(1)
";
        let facts = extract("svc/a.py", src);
        assert_eq!(facts.imports, [(1, vec!["yaml".to_owned()], "import yaml".to_owned())]);
        assert!(facts.calls.iter().any(|(l, n, _)| *l == 2 && n == "load"));
        assert!(
            extract(
                "requirements.txt",
                "pyyaml==5
"
            )
            .manifest
            .is_some()
        );
        assert!(!indexable("README.md") && indexable("pom.xml") && indexable("a/b.ts"));

        let pool = db::test_pool();
        let mut conn = pool.get().unwrap();
        let file = Indexed {
            path: "svc/a.py".into(),
            file_key: "k:svc/a.py".into(),
            revision: "r1".into(),
            facts,
            content: Some(src.into()),
        };
        let meta =
            IndexMeta { revision: "2026-10-27".into(), files_listed: 3, files_skipped: 1, list_truncated: false };
        let listed = [SourceFile { key: "k:README.md".into(), path: "README.md".into(), revision: None }];
        save_index(&mut conn, "acme:api", &meta, std::slice::from_ref(&file), Some(&listed)).unwrap();
        save_index(&mut conn, "acme:api", &meta, std::slice::from_ref(&file), None).unwrap();
        let listed_count: i64 =
            conn.query_row("SELECT COUNT(*) FROM code_files WHERE project_key = 'acme:api'", [], |r| r.get(0)).unwrap();
        assert_eq!(listed_count, 1, "a save without listing keeps the file list");
        let (m, files) = load_index(&conn, "acme:api").unwrap();
        assert_eq!((m.unwrap().files_skipped, files.len()), (1, 1));
        assert_eq!(files[0].content.as_deref(), Some(src));
        let targets = vec![Target::new(&pkg("PyYAML", "PIP"))];
        let hits = match_facts(&files[0].path, &files[0].facts, &targets, &["yaml.load".into()], &|l| format!("#{l}"));
        assert_eq!((hits.imports[0].len(), hits.calls[0].len()), (1, 1));
    }

    #[test]
    fn analyses_are_stored_per_project() {
        let pool = db::test_pool();
        let conn = pool.get().unwrap();
        let projects = vec![("acme:api".to_owned(), "API".to_owned())];
        assert!(start(&conn, "CVE-1", &projects, &["yaml.load".into()], "alice").unwrap());
        assert!(!start(&conn, "CVE-1", &projects, &[], "bob").unwrap(), "already running");
        finish(&conn, "CVE-1", "acme:api", &Ok(ProjectResult { files_read: 3, ..Default::default() })).unwrap();
        let all = analyses(&conn, "CVE-1").unwrap();
        assert_eq!((all[0].status.as_str(), all[0].result.as_ref().unwrap().files_read), ("done", 3));
        assert_eq!(all[0].symbols, ["yaml.load"]);
        assert!(start(&conn, "CVE-1", &projects, &[], "bob").unwrap());
        finish(&conn, "CVE-1", "acme:api", &Err("403".into())).unwrap();
        assert_eq!(analyses(&conn, "CVE-1").unwrap()[0].error.as_deref(), Some("403"));
    }
}
