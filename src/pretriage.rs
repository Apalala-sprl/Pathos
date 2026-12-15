//! Pre-treatment of a CVE without a human or an LLM: what Pathos can tell
//! from the facts it already holds (platform named by the advisory, layer of
//! the package, Lambda or ECS, code and binary analyses), a proposed triage
//! decision for each occurrence and for the CVE, and how confident it is.
//!
//! Confidence is a fixed score per rule, lowered when what was read does not
//! cover everything that runs. Above the organisation's threshold the
//! proposal is applied as the CVE's decision, journalled under [`AUTO_USER`];
//! a human decision is never overwritten, and an automatic decision whose
//! proposal no longer holds goes back to the debt.

use anyhow::Result;
use serde::Serialize;

use crate::binary::{self, BinVerdict};
use crate::db::{self, sql::Connection, sql::OptionalExtension};
use crate::layers::Layer;
use crate::queries::{self, CveDetail};
use crate::usage::{self, Verdict};

/// Author of the decisions applied above the threshold.
pub const AUTO_USER: &str = "Pathos (pré-traitement)";
const THRESHOLD_KEY: &str = "auto_triage_threshold";
const NOT_EXPLOITABLE: &str = "not_exploitable";
const TO_MITIGATE: &str = "to_mitigate";

/// Confidence (%) from which a proposal becomes the decision; 0: never.
pub fn threshold(conn: &Connection) -> Result<u8> {
    Ok(db::meta_get(conn, THRESHOLD_KEY)?.and_then(|v| v.parse::<u8>().ok()).map_or(0, |v| v.min(100)))
}

pub fn set_threshold(conn: &Connection, value: u8) -> Result<()> {
    db::meta_set(conn, THRESHOLD_KEY, &value.min(100).to_string())?;
    Ok(())
}

#[derive(Clone, Debug, Serialize)]
pub struct Assessment {
    /// Proposed decision for the CVE; `None`: a human has to look.
    pub proposal: Option<&'static str>,
    pub confidence: u8,
    pub summary: String,
    pub lines: Vec<Line>,
    pub threshold: u8,
    /// The current decision of the CVE was applied by the pre-treatment.
    pub applied: bool,
}

/// One package of one image or machine.
#[derive(Clone, Debug, Serialize)]
pub struct Line {
    pub place: String,
    /// `ecs`, `lambda`, `image` (neither seen running) or `machine`.
    pub kind: &'static str,
    pub package: String,
    pub layer: Layer,
    /// What was looked for.
    pub searched: String,
    /// Whether it was found: `None` when nothing could be looked for.
    pub found: Option<bool>,
    pub proposal: Option<&'static str>,
    pub confidence: u8,
    pub reason: String,
}

struct Evidence {
    proposal: &'static str,
    confidence: u8,
    searched: String,
    found: bool,
    reason: String,
}

fn ev(proposal: &'static str, confidence: u8, searched: String, found: bool, reason: impl Into<String>) -> Evidence {
    Evidence { proposal, confidence, searched, found, reason: reason.into() }
}

// ── platform named by the advisory ──────────────────────────────────────

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Os {
    Linux,
    Windows,
    Macos,
}

impl Os {
    fn label(self) -> &'static str {
        match self {
            Self::Linux => "Linux",
            Self::Windows => "Windows",
            Self::Macos => "macOS",
        }
    }
}

const MAC_WORDS: [&str; 4] = ["macos", "mac os", "os x", "osx"];
const LINUX_WORDS: [&str; 4] = ["linux", "unix", "posix", "android"];
const ONLY_WORDS: [&str; 4] = ["only", "exclusively", "uniquement", "seulement"];
const ALL_PLATFORMS: [&str; 5] = ["all platforms", "any platform", "cross-platform", "other platforms", "non-windows"];

/// Platforms the description restricts the CVE to, and whether it says
/// "only"; `None` when it names Linux, every platform, or none.
fn platforms(text: &str) -> Option<(Vec<Os>, bool)> {
    let text = text.to_lowercase();
    if LINUX_WORDS.iter().any(|w| text.contains(w)) || ALL_PLATFORMS.iter().any(|w| text.contains(w)) {
        return None;
    }
    let mut named = Vec::new();
    if text.contains("windows") {
        named.push(Os::Windows);
    }
    if MAC_WORDS.iter().any(|w| text.contains(w)) {
        named.push(Os::Macos);
    }
    if named.is_empty() {
        return None;
    }
    let only = text.split(['.', ';']).any(|sentence| {
        (sentence.contains("windows") || MAC_WORDS.iter().any(|w| sentence.contains(w)))
            && ONLY_WORDS.iter().any(|w| sentence.contains(w))
    });
    Some((named, only))
}

fn platform_rule(text: &str, target: Option<Os>) -> Option<Evidence> {
    let target = target?;
    let (named, only) = platforms(text)?;
    if named.contains(&target) {
        return None;
    }
    let names = named.iter().map(|o| o.label()).collect::<Vec<_>>().join(", ");
    Some(ev(
        NOT_EXPLOITABLE,
        if only { 90 } else { 75 },
        format!("plateforme visée par la CVE : {names} ; système ici : {}", target.label()),
        false,
        format!(
            "la description ne vise que {names}{}, la cible tourne sous {}",
            if only { " (« only »)" } else { "" },
            target.label()
        ),
    ))
}

fn machine_os(platform: Option<&str>) -> Option<Os> {
    let p = platform?.to_lowercase();
    if p.contains("windows") {
        Some(Os::Windows)
    } else if p.contains("mac") {
        Some(Os::Macos)
    } else if ["linux", "ubuntu", "debian", "rhel", "red hat", "centos", "suse", "alma", "rocky", "amazon"]
        .iter()
        .any(|w| p.contains(w))
    {
        Some(Os::Linux)
    } else {
        None
    }
}

// ── rules on the package ────────────────────────────────────────────────

/// Kernel packages (`linux-libc-dev`, `kernel-headers`…): a container runs on
/// the host's kernel, never on the one packaged in its image.
fn kernel_rule(name: &str, text: &str) -> Option<Evidence> {
    let n = name.to_ascii_lowercase();
    let kernel = n == "linux" || n == "kernel" || n.starts_with("linux-") || n.starts_with("kernel-");
    (kernel && !n.starts_with("linux-pam")).then(|| {
        let says = text.to_lowercase().contains("kernel");
        ev(
            NOT_EXPLOITABLE,
            if says { 90 } else { 75 },
            format!("paquet du noyau ({name}) dans une image de conteneur"),
            false,
            "un conteneur tourne sur le noyau de l'hôte : celui de l'image n'est jamais exécuté",
        )
    })
}

const SERVERS: [&str; 10] =
    ["tomcat", "jetty", "undertow", "httpd", "apache2", "nginx", "lighttpd", "glassfish", "wildfly", "jboss"];

/// Web server of an image that only runs as a Lambda function: the Lambda
/// runtime calls the handler, the server is not started.
fn lambda_rule(name: &str, path: Option<&str>, layer: Layer) -> Option<Evidence> {
    let hay = format!("{} {}", name.to_ascii_lowercase(), path.unwrap_or_default().to_ascii_lowercase());
    let server = SERVERS.iter().find(|s| hay.contains(*s))?;
    let embedded = layer == Layer::Application
        || path.is_some_and(|p| p.contains("BOOT-INF") || p.contains("WEB-INF") || p.contains(".jar/"));
    Some(ev(
        NOT_EXPLOITABLE,
        if embedded { 55 } else { 70 },
        format!("serveur {server} dans une image lancée seulement comme fonction Lambda"),
        false,
        if embedded {
            "image lancée par Lambda seulement ; le serveur est embarqué dans l'application, qui peut \
             en utiliser des classes (adaptateur servlet) : à confirmer"
        } else {
            "image lancée par Lambda seulement : le runtime Lambda appelle le gestionnaire, le serveur \
             de l'image n'est pas démarré"
        },
    ))
}

fn same(a: &str, b: &str) -> bool {
    a.trim().eq_ignore_ascii_case(b.trim())
}

/// Binary analyses of the archives of `repo` that hold `name`.
fn binary_evidence(analyses: &[binary::Analysis], repo: &str, name: &str) -> Vec<Evidence> {
    let prefix = format!("{repo}@");
    let mut out = Vec::new();
    for a in analyses.iter().filter(|a| a.status == "done" && a.target_key.starts_with(&prefix)) {
        let Some(r) = &a.result else { continue };
        let lowered = if r.problems.is_empty() { 0 } else { 15 };
        for p in r.packages.iter().filter(|p| same(&p.name, name)) {
            let what = if p.searched_exact {
                format!("classes de {} dans /{}", p.inner.as_deref().unwrap_or(&p.name), r.archive)
            } else {
                format!("paquets {} dans /{}", p.searched.join(", "), r.archive)
            };
            let calls =
                if a.symbols.is_empty() { String::new() } else { format!(" · appels de {}", a.symbols.join(", ")) };
            let searched = format!("{what}{calls} (binaire, {} classes)", r.classes);
            let named = !a.symbols.is_empty();
            let e = match p.verdict {
                BinVerdict::Called => {
                    ev(TO_MITIGATE, 90, searched, true, "l'application appelle une fonction vulnérable")
                }
                BinVerdict::CalledByDependency => ev(
                    TO_MITIGATE,
                    80,
                    searched,
                    true,
                    "une autre librairie de l'archive appelle une fonction vulnérable",
                ),
                BinVerdict::Referenced if named => ev(
                    NOT_EXPLOITABLE,
                    60,
                    searched,
                    false,
                    "l'application utilise la librairie, mais aucune des fonctions vulnérables nommées",
                ),
                BinVerdict::Referenced => ev(
                    TO_MITIGATE,
                    55,
                    searched,
                    true,
                    "l'application utilise la librairie ; aucune fonction vulnérable n'est nommée pour trancher",
                ),
                BinVerdict::ReferencedByDependency if named => ev(
                    NOT_EXPLOITABLE,
                    55,
                    searched,
                    false,
                    "seules d'autres librairies l'utilisent, sans appeler les fonctions vulnérables nommées",
                ),
                BinVerdict::ReferencedByDependency => ev(
                    TO_MITIGATE,
                    50,
                    searched,
                    true,
                    "d'autres librairies de l'archive l'utilisent ; aucune fonction vulnérable n'est nommée",
                ),
                BinVerdict::NotFound => ev(
                    NOT_EXPLOITABLE,
                    if p.searched_exact { 85 } else { 70 },
                    searched,
                    false,
                    "embarquée, mais aucune classe de l'archive (code généré compris) ne l'utilise ; \
                     un chargement par réflexion reste possible",
                ),
                BinVerdict::Unsupported => continue,
            };
            out.push(Evidence { confidence: e.confidence.saturating_sub(lowered), ..e });
        }
    }
    out
}

/// Code analyses of the projects linked to `repo`.
fn source_evidence(
    analyses: &[usage::Analysis],
    links: &[(String, Vec<String>)],
    repo: &str,
    name: &str,
) -> Vec<Evidence> {
    let mut out = Vec::new();
    for a in analyses.iter().filter(|a| a.status == "done") {
        if !links.iter().any(|(key, repos)| *key == a.project_key && repos.iter().any(|r| r == repo)) {
            continue;
        }
        let Some(r) = &a.result else { continue };
        let partial = r.list_truncated || r.files_skipped > 0;
        for p in r.packages.iter().filter(|p| same(&p.name, name)) {
            let mut what = if p.searched_imports.is_empty() {
                format!("{} dans les manifestes", p.name)
            } else {
                format!("imports {}", p.searched_imports.join(", "))
            };
            if !a.symbols.is_empty() {
                what.push_str(&format!(" · appels de {}", a.symbols.join(", ")));
            }
            let searched = format!("{what} (code source de {}, {} fichiers)", a.project_name, r.files_listed);
            let named = !a.symbols.is_empty();
            let e = match p.verdict {
                Verdict::Called => {
                    ev(TO_MITIGATE, 85, searched, true, "le code source appelle une fonction vulnérable")
                }
                Verdict::CalledUnverified => ev(
                    TO_MITIGATE,
                    60,
                    searched,
                    true,
                    "une fonction du même nom est appelée, sans import reconnu de la librairie",
                ),
                Verdict::Imported if named => ev(
                    NOT_EXPLOITABLE,
                    50,
                    searched,
                    false,
                    "importée, mais les fonctions vulnérables nommées ne sont pas appelées dans le code lu",
                ),
                Verdict::Imported => ev(TO_MITIGATE, 55, searched, true, "le code source importe la librairie"),
                Verdict::DeclaredOnly => ev(
                    NOT_EXPLOITABLE,
                    50,
                    searched,
                    false,
                    "déclarée dans les dépendances, jamais importée dans le code lu",
                ),
                Verdict::NotFound => ev(
                    NOT_EXPLOITABLE,
                    45,
                    searched,
                    false,
                    "absente du code source lu ; le code ajouté à la compilation (framework, code généré) n'y est \
                     pas : l'analyse des binaires couvre ce qui tourne",
                ),
                Verdict::System | Verdict::Unsupported => continue,
            };
            let lowered = if partial { 10 } else { 0 };
            out.push(Evidence { confidence: e.confidence.saturating_sub(lowered), ..e });
        }
    }
    out
}

/// Any proof of use wins over proofs of non-use: the safer side.
fn strongest(evidence: Vec<Evidence>) -> Option<Evidence> {
    let (mitigate, rest): (Vec<_>, Vec<_>) = evidence.into_iter().partition(|e| e.proposal == TO_MITIGATE);
    let pick = if mitigate.is_empty() { rest } else { mitigate };
    pick.into_iter().max_by_key(|e| e.confidence)
}

// ── assessment ──────────────────────────────────────────────────────────

pub fn assess(
    d: &CveDetail,
    usage: &[usage::Analysis],
    binary: &[binary::Analysis],
    links: &[(String, Vec<String>)],
) -> Assessment {
    let text = format!("{} {}", d.title.as_deref().unwrap_or_default(), d.description.as_deref().unwrap_or_default());
    let mut lines = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for p in &d.packages {
        let name = p.name.clone().unwrap_or_default();
        for found in &p.found_on {
            if !seen.insert((found.repo.clone(), name.clone(), p.file_path.clone())) {
                continue;
            }
            let images: Vec<_> = d.images.iter().filter(|i| i.repo == found.repo).collect();
            let ecs = images.iter().any(|i| i.in_use > 0 || !i.containers.is_empty());
            let lambda = images.iter().any(|i| !i.lambdas.is_empty());
            let kind = if ecs {
                "ecs"
            } else if lambda {
                "lambda"
            } else {
                "image"
            };
            let layer = p.layer.value;
            let linux = crate::layers::is_os_manager(p.package_manager.as_deref())
                || p.file_path.as_deref().is_some_and(|f| f.starts_with('/'));
            let decisive = platform_rule(&text, linux.then_some(Os::Linux)).or_else(|| kernel_rule(&name, &text));
            let evidence = match decisive {
                Some(e) => Some(e),
                None => {
                    let mut all = binary_evidence(binary, &found.repo, &name);
                    all.extend(source_evidence(usage, links, &found.repo, &name));
                    if kind == "lambda" {
                        all.extend(lambda_rule(&name, p.file_path.as_deref(), layer));
                    }
                    strongest(all)
                }
            };
            let package = format!("{name} {}", p.version.as_deref().unwrap_or_default()).trim().to_owned();
            lines.push(match evidence {
                Some(e) => Line {
                    place: found.repo.clone(),
                    kind,
                    package,
                    layer,
                    searched: e.searched,
                    found: Some(e.found),
                    proposal: Some(e.proposal),
                    confidence: e.confidence,
                    reason: e.reason,
                },
                None => Line {
                    place: found.repo.clone(),
                    kind,
                    package,
                    layer,
                    searched: "rien encore".into(),
                    found: None,
                    proposal: None,
                    confidence: 0,
                    reason: match layer {
                        Layer::Application => {
                            "lancez l'analyse des binaires (ou du code) pour savoir si la librairie est utilisée".into()
                        }
                        Layer::Os | Layer::Container => {
                            "paquet du système ou du conteneur : aucune règle automatique, à juger (mise à jour de l'image de base)".into()
                        }
                        Layer::Unknown => format!("couche indéterminée : {}", p.layer.reason),
                    },
                },
            });
        }
    }
    for m in &d.machines {
        let target = machine_os(m.os_platform.as_deref());
        let package = m
            .software
            .iter()
            .filter_map(|s| s.name.as_deref())
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect::<Vec<_>>()
            .join(", ");
        let system = [m.os_platform.as_deref(), m.os_version.as_deref()].into_iter().flatten().collect::<Vec<_>>();
        lines.push(match platform_rule(&text, target) {
            Some(e) => Line {
                place: m.name.clone(),
                kind: "machine",
                package,
                layer: Layer::Os,
                searched: e.searched,
                found: Some(false),
                proposal: Some(e.proposal),
                confidence: e.confidence,
                reason: e.reason,
            },
            None => Line {
                place: m.name.clone(),
                kind: "machine",
                package,
                layer: Layer::Os,
                searched: format!("plateforme visée par la CVE ; système ici : {}", system.join(" ")),
                found: None,
                proposal: None,
                confidence: 0,
                reason: "logiciel installé sur la machine : aucune règle automatique".into(),
            },
        });
    }
    summarize(lines)
}

fn summarize(lines: Vec<Line>) -> Assessment {
    let total = lines.len();
    let mitigate: Vec<&Line> = lines.iter().filter(|l| l.proposal == Some(TO_MITIGATE)).collect();
    let ruled_out = lines.iter().filter(|l| l.proposal == Some(NOT_EXPLOITABLE)).count();
    let (proposal, confidence, summary) = if total == 0 {
        (None, 0, "Aucun paquet ni aucune machine à examiner.".to_owned())
    } else if let Some(top) = mitigate.iter().max_by_key(|l| l.confidence) {
        (Some(TO_MITIGATE), top.confidence, format!("Utilisée : {} ({}, {}).", top.reason, top.place, top.package))
    } else if ruled_out == total {
        let weakest = lines.iter().min_by_key(|l| l.confidence).expect("lines");
        (
            Some(NOT_EXPLOITABLE),
            weakest.confidence,
            if total == 1 {
                format!("Écartée : {}.", weakest.reason)
            } else {
                format!("{total} occurrences sur {total} écartées ; la moins sûre : {}.", weakest.reason)
            },
        )
    } else if ruled_out == 0 {
        (
            None,
            0,
            format!(
                "Aucune règle automatique ne s'applique : {total} occurrence{} à juger.",
                if total > 1 { "s" } else { "" }
            ),
        )
    } else {
        (
            None,
            0,
            format!(
                "{ruled_out} occurrence(s) sur {total} écartée(s) automatiquement ; {} restent à juger.",
                total - ruled_out
            ),
        )
    };
    Assessment { proposal, confidence, summary, lines, threshold: 0, applied: false }
}

// ── reading and applying ────────────────────────────────────────────────

fn links(conn: &Connection) -> Result<Vec<(String, Vec<String>)>> {
    let mut out: Vec<(String, Vec<String>)> = Vec::new();
    for link in crate::sonar::links(conn)? {
        match out.iter_mut().find(|(k, _)| *k == link.project_key) {
            Some((_, repos)) => repos.push(link.repository_name),
            None => out.push((link.project_key, vec![link.repository_name])),
        }
    }
    Ok(out)
}

/// The assessment of a CVE of the current scan, with the threshold and
/// whether its current decision came from the pre-treatment.
pub fn of_detail(conn: &Connection, d: &CveDetail) -> Result<Assessment> {
    let mut a = assess(d, &usage::analyses(conn, &d.cve)?, &binary::analyses(conn, &d.cve)?, &links(conn)?);
    a.threshold = threshold(conn)?;
    a.applied = decided_by(conn, &d.cve)?.is_some_and(|(_, by)| by == AUTO_USER);
    Ok(a)
}

fn decided_by(conn: &Connection, cve: &str) -> Result<Option<(Option<String>, String)>> {
    Ok(conn
        .query_row("SELECT status, COALESCE(changed_by, '') FROM triage WHERE cve = ?1", [cve], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .optional()?)
}

/// Apply the proposal of one CVE when it reaches the threshold; withdraw an
/// automatic decision that no longer does. Returns whether it changed.
pub fn apply(conn: &mut Connection, cve: &str) -> Result<bool> {
    let limit = threshold(conn)?;
    if limit == 0 {
        return Ok(false);
    }
    let Some(d) = queries::cve_detail(conn, cve)? else { return Ok(false) };
    let a = of_detail(conn, &d)?;
    let current = decided_by(conn, cve)?;
    if current.as_ref().is_some_and(|(_, by)| by != AUTO_USER) {
        return Ok(false);
    }
    match a.proposal.filter(|_| a.confidence >= limit) {
        Some(status) if current.as_ref().and_then(|(s, _)| s.as_deref()) != Some(status) => {
            let note =
                format!("Pré-traitement automatique, confiance {} % (seuil {limit} %) : {}", a.confidence, a.summary);
            queries::decide(conn, cve, status, &note, AUTO_USER)?;
            Ok(true)
        }
        Some(_) => Ok(false),
        None if current.is_some() => queries::undecide(conn, cve, AUTO_USER),
        None => Ok(false),
    }
}

/// [`apply`] to every CVE of the current scan; returns how many changed.
pub fn apply_all(conn: &mut Connection) -> Result<usize> {
    if threshold(conn)? == 0 {
        return Ok(0);
    }
    let Some(current) = queries::current_scans(conn)?.0 else { return Ok(0) };
    let mut stmt = conn.prepare(
        "SELECT DISTINCT f.cve FROM findings f LEFT JOIN triage t ON t.cve = f.cve
          WHERE f.scan_id = ?1 AND f.status = 'ACTIVE' AND f.cve IS NOT NULL
            AND (t.cve IS NULL OR t.changed_by = ?2) ORDER BY f.cve",
    )?;
    let cves: Vec<String> =
        stmt.query_map(db::sql::params![current, AUTO_USER], |r| r.get(0))?.collect::<Result<_, _>>()?;
    drop(stmt);
    let mut changed = 0;
    for cve in cves {
        if apply(conn, &cve)? {
            changed += 1;
        }
    }
    Ok(changed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn platform_named_by_the_advisory() {
        let win = "A flaw in the Windows installer allows privilege escalation.";
        let e = platform_rule(win, Some(Os::Linux)).expect("Windows only, Linux target");
        assert_eq!((e.proposal, e.confidence, e.found), (NOT_EXPLOITABLE, 75, false));
        let only = "This issue only affects Tomcat running on Windows.";
        assert_eq!(platform_rule(only, Some(Os::Linux)).unwrap().confidence, 90);
        assert!(platform_rule(only, Some(Os::Windows)).is_none(), "the platform is the target");
        assert!(platform_rule(win, None).is_none(), "target unknown");
        assert!(platform_rule("Affects Windows and Linux builds.", Some(Os::Linux)).is_none());
        assert!(platform_rule("On non-Windows systems the path is not checked.", Some(Os::Linux)).is_none());
        assert!(platform_rule("Heap overflow in libxml2.", Some(Os::Linux)).is_none(), "no platform named");
        assert_eq!(machine_os(Some("WindowsServer2019")), Some(Os::Windows));
        assert_eq!(machine_os(Some("Ubuntu")), Some(Os::Linux));
    }

    #[test]
    fn kernel_and_lambda_rules() {
        assert_eq!(kernel_rule("linux-libc-dev", "In the Linux kernel, …").unwrap().confidence, 90);
        assert_eq!(kernel_rule("kernel-headers", "use after free").unwrap().confidence, 75);
        assert!(kernel_rule("linux-pam", "kernel").is_none());
        assert!(kernel_rule("openssl", "kernel").is_none());

        let server =
            lambda_rule("tomcat-catalina", Some("/usr/local/tomcat/lib/catalina.jar"), Layer::Container).unwrap();
        assert_eq!(server.confidence, 70);
        let embedded = lambda_rule(
            "tomcat-embed-core",
            Some("/app/app.jar/BOOT-INF/lib/tomcat-embed-core.jar"),
            Layer::Application,
        )
        .unwrap();
        assert_eq!(embedded.confidence, 55);
        assert!(lambda_rule("jackson-databind", Some("/app/app.jar"), Layer::Application).is_none());
    }

    fn line(proposal: Option<&'static str>, confidence: u8) -> Line {
        Line {
            place: "repo".into(),
            kind: "ecs",
            package: "p 1".into(),
            layer: Layer::Application,
            searched: String::new(),
            found: None,
            proposal,
            confidence,
            reason: "r".into(),
        }
    }

    #[test]
    fn use_wins_and_every_occurrence_must_be_ruled_out() {
        let a = summarize(vec![line(Some(NOT_EXPLOITABLE), 90), line(Some(TO_MITIGATE), 60)]);
        assert_eq!((a.proposal, a.confidence), (Some(TO_MITIGATE), 60));
        let a = summarize(vec![line(Some(NOT_EXPLOITABLE), 90), line(Some(NOT_EXPLOITABLE), 70)]);
        assert_eq!((a.proposal, a.confidence), (Some(NOT_EXPLOITABLE), 70), "the weakest occurrence");
        let a = summarize(vec![line(Some(NOT_EXPLOITABLE), 90), line(None, 0)]);
        assert_eq!((a.proposal, a.confidence), (None, 0), "one occurrence left to judge");
        assert!(a.summary.starts_with("1 occurrence(s) sur 2"));

        let e = strongest(vec![
            ev(NOT_EXPLOITABLE, 85, String::new(), false, ""),
            ev(TO_MITIGATE, 55, String::new(), true, ""),
        ])
        .unwrap();
        assert_eq!((e.proposal, e.confidence), (TO_MITIGATE, 55));
    }

    #[test]
    fn applied_above_the_threshold_never_over_a_human() {
        use crate::queries::tests::{finding, seed_scan};
        let pool = db::test_pool();
        let mut conn = pool.get().unwrap();
        let mut win = finding("CVE-W", "HIGH", "r1", "h1", 1, Some("/usr/local/tomcat/lib/catalina.jar"));
        win.description = Some("Path traversal that only affects Tomcat on Windows.".into());
        let mut other = finding("CVE-O", "HIGH", "r1", "h1", 1, Some("/usr/local/tomcat/lib/catalina.jar"));
        other.description = Some("Request smuggling in the HTTP/2 parser.".into());
        let mut human = finding("CVE-H", "HIGH", "r1", "h1", 1, Some("/usr/local/tomcat/lib/catalina.jar"));
        human.description = win.description.clone();
        seed_scan(&mut conn, vec![win, other, human]);

        let d = queries::cve_detail(&conn, "CVE-W").unwrap().unwrap();
        let a = of_detail(&conn, &d).unwrap();
        assert_eq!((a.proposal, a.confidence, a.lines.len()), (Some(NOT_EXPLOITABLE), 90, 1));
        assert_eq!(a.lines[0].found, Some(false));
        assert_eq!(apply_all(&mut conn).unwrap(), 0, "threshold 0: nothing applied");

        queries::decide(&mut conn, "CVE-H", "to_mitigate", "vu", "alice").unwrap();
        set_threshold(&conn, 85).unwrap();
        assert_eq!(apply_all(&mut conn).unwrap(), 1);
        let by = |conn: &Connection, cve: &str| decided_by(conn, cve).unwrap();
        assert_eq!(by(&conn, "CVE-W"), Some((Some(NOT_EXPLOITABLE.into()), AUTO_USER.into())));
        assert_eq!(by(&conn, "CVE-O"), None, "nothing to rule it out");
        assert_eq!(by(&conn, "CVE-H"), Some((Some("to_mitigate".into()), "alice".into())), "human kept");
        let d = queries::cve_detail(&conn, "CVE-W").unwrap().unwrap();
        assert!(of_detail(&conn, &d).unwrap().applied);
        assert!(d.history[0].note.as_deref().unwrap().contains("90 %"));

        set_threshold(&conn, 95).unwrap();
        assert_eq!(apply_all(&mut conn).unwrap(), 1, "below the new threshold: back to the debt");
        assert_eq!(by(&conn, "CVE-W"), None);
    }
}
