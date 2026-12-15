//! Every version that fixes a CVE, per package and branch: Inspector gives a
//! single "fixed in" (often the highest), while OSV.dev lists one fix per
//! branch (Spring Boot 3.5.1 *and* 4.1.2). Versions named in the description
//! ("upgrade to 2.4.1 or 3.1.0") are read as a hint. Only the CVE id is sent;
//! OSV answers are cached a week. `PATHOS_ADVISORY_LOOKUP=false` turns the
//! lookups off.

use std::cmp::Ordering;
use std::collections::BTreeSet;
use std::sync::LazyLock;
use std::time::Duration;

use anyhow::{Context, Result};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::db::{self, sql::Connection, sql::OptionalExtension, sql::params};
use crate::queries::DetailPackage;

const OSV: &str = "https://api.osv.dev/v1/vulns";
/// OSV records followed from the CVE (GHSA-, DEBIAN-, UBUNTU-…), at most.
const MAX_RELATED: usize = 12;
const CACHE_DAYS: i64 = 7;
const LOOKUP_TIMEOUT: Duration = Duration::from_secs(15);

/// One affected range of a package that ends with a fix.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct PublishedFix {
    /// OSV ecosystem (`Maven`, `Debian:12`, `npm`…).
    pub ecosystem: String,
    pub package: String,
    /// First affected version of the branch; `0` = every earlier version.
    pub introduced: String,
    pub fixed: String,
    /// Record it comes from (`GHSA-…`, `DEBIAN-CVE-…`).
    pub source: String,
}

/// Fixes of one package of the CVE, as Pathos sees it.
#[derive(Debug, Serialize)]
pub struct PackageFixes {
    pub name: Option<String>,
    pub version: Option<String>,
    pub package_manager: Option<String>,
    /// What Inspector says.
    pub inspector: Option<String>,
    /// Every fixed version published for this package, lowest first.
    pub fixed: Vec<String>,
    /// The fix of the installed version's branch (or the next higher fix).
    pub recommended: Option<String>,
    /// The installed version is itself a published fix.
    pub installed_fixed: bool,
    /// Why nothing could be matched (an OS package of an unknown distribution).
    pub note: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct Fixes {
    pub packages: Vec<PackageFixes>,
    /// Every published fix, the ecosystems of the CVE's packages first.
    pub published: Vec<PublishedFix>,
    /// Versions the description names as fixes.
    pub description: Vec<String>,
    /// `false` when the lookups are off or OSV did not answer.
    pub looked_up: bool,
}

// ── versions ────────────────────────────────────────────────────────────

/// Numbers compare as numbers, words as words; a word after the common part
/// is a pre-release (`3.5.1-RC1` < `3.5.1`).
pub fn compare(a: &str, b: &str) -> Ordering {
    fn parts(v: &str) -> Vec<&str> {
        let v = v.trim().trim_start_matches(['v', 'V']);
        let mut out = Vec::new();
        let mut start = None;
        let mut digit = false;
        for (i, c) in v.char_indices() {
            let alnum = c.is_ascii_alphanumeric();
            match start {
                Some(s) if !alnum || c.is_ascii_digit() != digit => {
                    out.push(&v[s..i]);
                    start = alnum.then_some(i);
                }
                None if alnum => start = Some(i),
                _ => {}
            }
            digit = c.is_ascii_digit();
        }
        if let Some(s) = start {
            out.push(&v[s..]);
        }
        out
    }
    let (pa, pb) = (parts(a), parts(b));
    for i in 0..pa.len().max(pb.len()) {
        let ord = match (pa.get(i), pb.get(i)) {
            (Some(x), Some(y)) => match (x.parse::<u64>(), y.parse::<u64>()) {
                (Ok(x), Ok(y)) => x.cmp(&y),
                (Ok(_), Err(_)) => Ordering::Greater,
                (Err(_), Ok(_)) => Ordering::Less,
                (Err(_), Err(_)) => x.to_ascii_lowercase().cmp(&y.to_ascii_lowercase()),
            },
            // `1.0` = `1.0.0`; `1.0-rc1` < `1.0` < `1.0+deb12u1`.
            (Some(x), None) => tail(x),
            (None, Some(y)) => tail(y).reverse(),
            (None, None) => Ordering::Equal,
        };
        if ord != Ordering::Equal {
            return ord;
        }
    }
    Ordering::Equal
}

/// How a version compares with the same version without the extra part `x`.
fn tail(x: &str) -> Ordering {
    const PRE: &[&str] =
        &["alpha", "a", "beta", "b", "rc", "cr", "m", "milestone", "pre", "preview", "snapshot", "dev", "ea"];
    match x.parse::<u64>() {
        Ok(0) => Ordering::Equal,
        Ok(_) => Ordering::Greater,
        Err(_) if PRE.iter().any(|p| p.eq_ignore_ascii_case(x)) => Ordering::Less,
        Err(_) => Ordering::Greater,
    }
}

/// The fix for `installed`: the range that contains it, else the next fix.
fn recommended(installed: &str, fixes: &[&PublishedFix]) -> Option<String> {
    let within = fixes.iter().find(|f| {
        (f.introduced == "0" || compare(&f.introduced, installed) != Ordering::Greater)
            && compare(installed, &f.fixed) == Ordering::Less
    });
    let major =
        |v: &str| v.trim_start_matches(['v', 'V']).split(|c: char| !c.is_ascii_digit()).next().map(str::to_owned);
    let higher = |same_major: bool| {
        fixes
            .iter()
            .map(|f| &f.fixed)
            .filter(|v| compare(v, installed) == Ordering::Greater && (!same_major || major(v) == major(installed)))
            .min_by(|a, b| compare(a, b))
            .cloned()
    };
    within.map(|f| f.fixed.clone()).or_else(|| higher(true)).or_else(|| higher(false))
}

// ── OSV ─────────────────────────────────────────────────────────────────

/// Fixed ranges of one OSV record (ecosystem and semver ranges, not git).
fn osv_fixes(record: &Value) -> Vec<PublishedFix> {
    let source = record["id"].as_str().unwrap_or_default();
    let mut out = Vec::new();
    for affected in record["affected"].as_array().into_iter().flatten() {
        let ecosystem = affected["package"]["ecosystem"].as_str().unwrap_or_default();
        let package = affected["package"]["name"].as_str().unwrap_or_default();
        if ecosystem.is_empty() || package.is_empty() {
            continue;
        }
        for range in affected["ranges"].as_array().into_iter().flatten() {
            if range["type"].as_str() == Some("GIT") {
                continue;
            }
            let mut introduced = "0".to_owned();
            for event in range["events"].as_array().into_iter().flatten() {
                if let Some(v) = event["introduced"].as_str() {
                    introduced = v.to_owned();
                } else if let Some(v) = event["fixed"].as_str() {
                    out.push(PublishedFix {
                        ecosystem: ecosystem.to_owned(),
                        package: package.to_owned(),
                        introduced: introduced.clone(),
                        fixed: v.to_owned(),
                        source: source.to_owned(),
                    });
                }
            }
        }
    }
    out
}

/// Ids an OSV record points to.
fn related_ids(record: &Value) -> Vec<String> {
    ["aliases", "related", "upstream"]
        .iter()
        .flat_map(|k| record[k].as_array().into_iter().flatten().filter_map(Value::as_str))
        .filter(|id| !id.starts_with("CVE-"))
        .map(str::to_owned)
        .collect()
}

async fn get(http: &reqwest::Client, url: &str) -> Result<Option<Value>> {
    let resp = http
        .get(url)
        .header(reqwest::header::ACCEPT, "application/json")
        .send()
        .await
        .with_context(|| format!("{url} injoignable"))?;
    if resp.status() == reqwest::StatusCode::NOT_FOUND {
        return Ok(None);
    }
    Ok(Some(resp.error_for_status()?.json().await?))
}

async fn lookup(http: &reqwest::Client, cve: &str) -> Result<Vec<PublishedFix>> {
    let mut found = BTreeSet::new();
    let Some(record) = get(http, &format!("{OSV}/{cve}")).await? else { return Ok(Vec::new()) };
    let mut ids = related_ids(&record);
    found.extend(osv_fixes(&record).into_iter().map(Key));
    ids.sort();
    ids.dedup();
    ids.truncate(MAX_RELATED);
    for id in ids {
        if let Some(related) = get(http, &format!("{OSV}/{id}")).await? {
            found.extend(osv_fixes(&related).into_iter().map(Key));
        }
    }
    Ok(found.into_iter().map(|k| k.0).collect())
}

/// Orders fixes for de-duplication: same package and fix from two records once.
#[derive(PartialEq, Eq)]
struct Key(PublishedFix);

impl Ord for Key {
    fn cmp(&self, other: &Self) -> Ordering {
        let (a, b) = (&self.0, &other.0);
        (&a.ecosystem, &a.package, &a.fixed).cmp(&(&b.ecosystem, &b.package, &b.fixed))
    }
}

impl PartialOrd for Key {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

fn cached(conn: &Connection, cve: &str) -> Result<Option<Vec<PublishedFix>>> {
    let limit = (chrono::Utc::now() - chrono::Duration::days(CACHE_DAYS)).format("%Y-%m-%dT%H:%M:%SZ").to_string();
    let row: Option<String> = conn
        .query_row("SELECT value FROM fix_versions WHERE cve = ?1 AND fetched_at >= ?2", params![cve, limit], |r| {
            r.get(0)
        })
        .optional()?;
    Ok(row.and_then(|v| serde_json::from_str(&v).ok()))
}

fn store(conn: &Connection, cve: &str, fixes: &[PublishedFix]) -> Result<()> {
    conn.execute(
        "INSERT INTO fix_versions (cve, value, fetched_at) VALUES (?1, ?2, ?3)
         ON CONFLICT(cve) DO UPDATE SET value = excluded.value, fetched_at = excluded.fetched_at",
        params![cve, serde_json::to_string(fixes)?, db::now()],
    )?;
    Ok(())
}

/// Published fixes of `cve`, from the cache or OSV; `None` when unavailable.
async fn published(state: &crate::state::AppState, cve: &str) -> Option<Vec<PublishedFix>> {
    if !state.config.advisory_lookup || !(cve.starts_with("CVE-") || cve.starts_with("GHSA-")) {
        return None;
    }
    let key = cve.to_owned();
    if let Ok(Some(hit)) = db::run(&state.pool, move |conn| cached(conn, &key)).await {
        return Some(hit);
    }
    match tokio::time::timeout(LOOKUP_TIMEOUT, lookup(&state.http, cve)).await {
        Ok(Ok(found)) => {
            let (key, value) = (cve.to_owned(), found.clone());
            if let Err(err) = db::run(&state.pool, move |conn| store(conn, &key, &value)).await {
                tracing::warn!(error = %err, "cache des versions corrigées impossible");
            }
            Some(found)
        }
        Ok(Err(err)) => {
            tracing::info!(cve, error = %format!("{err:#}"), "versions corrigées : OSV indisponible");
            None
        }
        Err(_) => {
            tracing::info!(cve, "versions corrigées : OSV trop lent");
            None
        }
    }
}

// ── matching ────────────────────────────────────────────────────────────

/// OSV ecosystems of an Inspector package manager.
fn ecosystems(package_manager: &str) -> &'static [&'static str] {
    match package_manager.to_ascii_uppercase().as_str() {
        "JAR" | "POM" | "GRADLE" | "JAVA" => &["Maven"],
        "NPM" | "NODEPKG" | "YARN" => &["npm"],
        "PYTHONPKG" | "PIP" | "POETRY" | "PIPENV" => &["PyPI"],
        "GOBINARY" | "GOMOD" | "GO" => &["Go"],
        "CARGO" => &["crates.io"],
        "NUGET" | "DOTNET_CORE" => &["NuGet"],
        "GEMSPEC" | "BUNDLER" => &["RubyGems"],
        "COMPOSER" => &["Packagist"],
        "DPKG" => &["Debian", "Ubuntu"],
        "APK" => &["Alpine"],
        "RPM" => &["Red Hat", "Rocky Linux", "AlmaLinux", "SUSE", "openSUSE"],
        _ => &[],
    }
}

/// Distribution of an OS package, read from its version (`~deb12u1`,
/// `.el9_4`, `-r0`…); Inspector does not say which one the image runs.
fn distribution(version: &str) -> &'static [&'static str] {
    static ALPINE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"-r\d+$").expect("regex"));
    static RHEL: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\.el\d+").expect("regex"));
    let v = version.to_ascii_lowercase();
    if v.contains("ubuntu") {
        &["Ubuntu"]
    } else if v.contains("deb") {
        &["Debian"]
    } else if RHEL.is_match(&v) {
        &["Red Hat", "Rocky Linux", "AlmaLinux"]
    } else if ALPINE.is_match(&v) {
        &["Alpine"]
    } else {
        &[]
    }
}

/// OSV ecosystems a package's fixes come from (empty: unknown).
fn wanted(p: &DetailPackage) -> &'static [&'static str] {
    match p.package_manager.as_deref().unwrap_or_default() {
        os if os.eq_ignore_ascii_case("OS") => distribution(p.version.as_deref().unwrap_or_default()),
        other => ecosystems(other),
    }
}

fn in_ecosystems(fix: &PublishedFix, wanted: &[&str]) -> bool {
    let base = fix.ecosystem.split(':').next().unwrap_or_default();
    wanted.iter().any(|w| w.eq_ignore_ascii_case(base))
}

/// `org.springframework.boot:spring-boot` matches `spring-boot` and the reverse.
fn same_package(osv: &str, name: &str) -> bool {
    let artifact = |s: &str| s.rsplit([':', '/']).next().unwrap_or(s).to_ascii_lowercase();
    osv.eq_ignore_ascii_case(name)
        || ((osv.contains([':', '/']) || name.contains([':', '/'])) && artifact(osv) == artifact(name))
}

fn package_fixes(p: &DetailPackage, published: &[PublishedFix]) -> PackageFixes {
    let name = p.name.as_deref().unwrap_or_default();
    let wanted = wanted(p);
    let os = p.package_manager.as_deref().is_some_and(|m| m.eq_ignore_ascii_case("OS"));
    let note = (os && wanted.is_empty())
        .then(|| "distribution non reconnue dans la version installée : voir toutes les branches publiées".to_owned());
    let matching: Vec<&PublishedFix> = published
        .iter()
        .filter(|f| note.is_none() && same_package(&f.package, name) && (wanted.is_empty() || in_ecosystems(f, wanted)))
        .collect();
    let mut fixed: Vec<String> = matching.iter().map(|f| f.fixed.clone()).collect();
    fixed.sort_by(|a, b| compare(a, b));
    fixed.dedup();
    let installed = p.version.as_deref();
    PackageFixes {
        name: p.name.clone(),
        version: p.version.clone(),
        package_manager: p.package_manager.clone(),
        inspector: p.fixed_in_version.clone().filter(|v| v != "NotAvailable"),
        installed_fixed: installed.is_some_and(|v| fixed.iter().any(|f| compare(f, v) == Ordering::Equal)),
        recommended: installed.and_then(|v| recommended(v, &matching)),
        fixed,
        note,
    }
}

// ── description ─────────────────────────────────────────────────────────

static FIX_PHRASE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?ix)
        (?:fixed\ in|patched\ in|resolved\ in|addressed\ in|upgrade\ to|upgrading\ to|update\ to|updating\ to
          |prior\ to|before|earlier\ than|corrig[ée]e?s?\ (?:en|dans)|mettre\ à\ jour\ vers)
        \s+(?:the\ )?(?:versions?\s+|v)?
        (?P<list>\d+(?:\.[0-9A-Za-z]+)+(?:-[0-9A-Za-z.]+)?
          (?:\s*(?:,|and|or|&|/|et|ou)\s*(?:versions?\s+|v)?\d+(?:\.[0-9A-Za-z]+)+(?:-[0-9A-Za-z.]+)?)*)",
    )
    .expect("regex")
});
static VERSION: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\d+(?:\.[0-9A-Za-z]+)+(?:-[0-9A-Za-z.]+)?").expect("regex"));

/// Versions the description names as fixes ("fixed in 3.5.1 and 4.1.2").
pub fn description_versions(text: &str) -> Vec<String> {
    let mut out: Vec<String> = FIX_PHRASE
        .captures_iter(text)
        .flat_map(|c| {
            VERSION
                .find_iter(c.name("list").map_or("", |m| m.as_str()))
                .map(|m| m.as_str().trim_end_matches('.').to_owned())
                .collect::<Vec<_>>()
        })
        .collect();
    out.sort_by(|a, b| compare(a, b));
    out.dedup();
    out
}

// ── entry point ─────────────────────────────────────────────────────────

/// Fixes of `cve` for the card; `None` when the CVE is not in the current scan.
pub async fn fixes(state: &crate::state::AppState, cve: &str) -> Result<Option<Fixes>> {
    let key = cve.to_owned();
    let Some(detail) = db::run(&state.pool, move |conn| crate::queries::cve_detail(conn, &key)).await? else {
        return Ok(None);
    };
    let found = published(state, cve).await;
    let looked_up = found.is_some();
    let mut published = found.unwrap_or_default();
    let wanted: Vec<&str> = detail.packages.iter().flat_map(wanted).copied().collect();
    published.sort_by(|a, b| {
        (!in_ecosystems(a, &wanted), &a.ecosystem, &a.package)
            .cmp(&(!in_ecosystems(b, &wanted), &b.ecosystem, &b.package))
            .then_with(|| compare(&a.fixed, &b.fixed))
    });
    let mut seen = BTreeSet::new();
    let packages = detail
        .packages
        .iter()
        .filter(|p| seen.insert((p.name.clone(), p.version.clone())))
        .map(|p| package_fixes(p, &published))
        .collect();
    let text =
        [detail.title.as_deref(), detail.description.as_deref()].into_iter().flatten().collect::<Vec<_>>().join("\n");
    Ok(Some(Fixes { packages, published, description: description_versions(&text), looked_up }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_compare_by_number() {
        assert_eq!(compare("3.5.10", "3.5.9"), Ordering::Greater);
        assert_eq!(compare("4.1.2", "3.5.1"), Ordering::Greater);
        assert_eq!(compare("3.5.1-RC1", "3.5.1"), Ordering::Less);
        assert_eq!(compare("1.0", "1.0.0"), Ordering::Equal);
        assert_eq!(compare("v2.0.1", "2.0.1"), Ordering::Equal);
        assert_eq!(compare("1.2.3-1+deb12u1", "1.2.3-1"), Ordering::Greater);
    }

    fn spring() -> Value {
        serde_json::json!({
            "id": "GHSA-xxxx",
            "affected": [{
                "package": { "ecosystem": "Maven", "name": "org.springframework.boot:spring-boot" },
                "ranges": [
                    { "type": "ECOSYSTEM", "events": [{ "introduced": "3.5.0" }, { "fixed": "3.5.1" }] },
                    { "type": "ECOSYSTEM", "events": [{ "introduced": "4.0.0" }, { "fixed": "4.1.2" }] },
                    { "type": "GIT", "events": [{ "introduced": "0" }, { "fixed": "abc123" }] }
                ]
            }]
        })
    }

    #[test]
    fn every_branch_fix_is_kept() {
        let fixes = osv_fixes(&spring());
        assert_eq!(fixes.iter().map(|f| f.fixed.as_str()).collect::<Vec<_>>(), ["3.5.1", "4.1.2"]);
        assert_eq!(fixes[1].introduced, "4.0.0");
        assert_eq!(fixes[0].source, "GHSA-xxxx");
    }

    fn package(name: &str, version: &str, manager: &str) -> DetailPackage {
        DetailPackage {
            name: Some(name.into()),
            version: Some(version.into()),
            file_path: None,
            package_manager: Some(manager.into()),
            fixed_in_version: Some("4.1.2".into()),
            remediation: None,
            layer: crate::layers::Classification {
                value: crate::layers::Layer::Application,
                reason: String::new(),
                source: crate::layers::Source::Missing,
            },
            found_on: Vec::new(),
        }
    }

    #[test]
    fn the_installed_branch_gets_its_own_fix() {
        let published = osv_fixes(&spring());
        let on_3 = package_fixes(&package("org.springframework.boot:spring-boot", "3.5.0", "JAR"), &published);
        assert_eq!(on_3.fixed, ["3.5.1", "4.1.2"]);
        assert_eq!(on_3.recommended.as_deref(), Some("3.5.1"));
        assert_eq!(on_3.inspector.as_deref(), Some("4.1.2"));
        let on_4 = package_fixes(&package("spring-boot", "4.0.3", "JAR"), &published);
        assert_eq!(on_4.recommended.as_deref(), Some("4.1.2"));
        // Older than every range: the next fix up.
        let old = package_fixes(&package("spring-boot", "2.7.0", "JAR"), &published);
        assert_eq!(old.recommended.as_deref(), Some("3.5.1"));
        // Another ecosystem does not match.
        let npm = package_fixes(&package("spring-boot", "3.5.0", "NPM"), &published);
        assert!(npm.fixed.is_empty());
        // No branch holds it: the next fix of the same major version first.
        let mut odd = osv_fixes(&spring());
        odd[0].introduced = "3.6.0".into();
        let between = package_fixes(&package("spring-boot", "3.5.4", "JAR"), &odd);
        assert_eq!(between.recommended.as_deref(), Some("4.1.2"));
        let fixed = package_fixes(&package("spring-boot", "3.5.1", "JAR"), &published);
        assert!(fixed.installed_fixed);
    }

    #[test]
    fn os_fixes_follow_the_distribution() {
        let fix = |ecosystem: &str, fixed: &str| PublishedFix {
            ecosystem: ecosystem.into(),
            package: "openssl".into(),
            introduced: "0".into(),
            fixed: fixed.into(),
            source: "X".into(),
        };
        let published =
            vec![fix("Debian:12", "3.0.15-1~deb12u1"), fix("Red Hat:enterprise_linux:9", "1:3.0.7-28.el9_4")];
        let debian = package_fixes(&package("openssl", "3.0.13-1~deb12u1", "OS"), &published);
        assert_eq!(debian.fixed, ["3.0.15-1~deb12u1"]);
        assert_eq!(debian.recommended.as_deref(), Some("3.0.15-1~deb12u1"));
        let unknown = package_fixes(&package("openssl", "3.0.13", "OS"), &published);
        assert!(unknown.fixed.is_empty());
        assert!(unknown.note.is_some());
    }

    #[test]
    fn fix_versions_in_descriptions() {
        assert_eq!(
            description_versions("Users are recommended to upgrade to version 2.4.1 or 3.1.0, which fixes the issue."),
            ["2.4.1", "3.1.0"]
        );
        assert_eq!(
            description_versions(
                "Spring Boot versions 3.5.0 through 3.5.0 and 4.0.0 prior to 4.1.2 are affected. Fixed in 3.5.1 and 4.1.2."
            ),
            ["3.5.1", "4.1.2"]
        );
        assert_eq!(description_versions("affects versions 1.2.3 to 1.4.0"), Vec::<String>::new());
        assert_eq!(description_versions("corrigée en 5.2.0, 6.0.1 et 6.1.0."), ["5.2.0", "6.0.1", "6.1.0"]);
    }

    #[test]
    fn published_fixes_are_cached() {
        let pool = db::test_pool();
        let conn = pool.get().unwrap();
        assert_eq!(cached(&conn, "CVE-1").unwrap(), None);
        let fixes = osv_fixes(&spring());
        store(&conn, "CVE-1", &fixes).unwrap();
        assert_eq!(cached(&conn, "CVE-1").unwrap(), Some(fixes));
    }
}
