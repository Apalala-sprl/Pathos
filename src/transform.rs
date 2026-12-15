//! Inspector findings → storable rows: CVE extraction, package de-duplication
//! and the artefact (jar/war/ear) a vulnerable file belongs to.
//!
//! The AWS layer maps SDK types into [`RawFinding`] so everything here is
//! plain data and unit-testable without AWS.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::LazyLock;

use regex::Regex;

static CVE_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^CVE-\d{4}-\d+").unwrap());
static ARTEFACT_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\.(jar|war|ear)$").unwrap());

#[derive(Clone, Debug, Default, PartialEq)]
pub struct RawPackage {
    pub name: Option<String>,
    pub version: Option<String>,
    pub package_manager: Option<String>,
    pub file_path: Option<String>,
    pub fixed_in_version: Option<String>,
    pub source_layer_hash: Option<String>,
    pub remediation: Option<String>,
}

#[derive(Clone, Debug, Default)]
pub struct RawFinding {
    pub finding_arn: Option<String>,
    pub vulnerability_id: Option<String>,
    pub title: Option<String>,
    pub severity: Option<String>,
    pub status: Option<String>,
    pub description: Option<String>,
    pub exploit_available: Option<String>,
    pub fix_available: Option<String>,
    pub inspector_score: Option<f64>,
    pub epss_score: Option<f64>,
    pub repository_name: Option<String>,
    pub image_hash: Option<String>,
    pub image_tags: Option<Vec<String>>,
    pub in_use_count: Option<i64>,
    pub last_in_use_at: Option<String>,
    pub resource_arn: Option<String>,
    pub remediation: Option<String>,
    pub packages: Vec<RawPackage>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct FindingRow {
    pub cve: Option<String>,
    pub severity: Option<String>,
    pub status: Option<String>,
    pub title: Option<String>,
    pub description: Option<String>,
    pub exploit_available: Option<String>,
    pub fix_available: Option<String>,
    pub inspector_score: Option<f64>,
    pub epss_score: Option<f64>,
    pub repository_name: Option<String>,
    pub image_hash: Option<String>,
    pub image_tags: Option<String>,
    pub in_use_count: Option<i64>,
    pub last_in_use_at: Option<String>,
    pub resource_arn: Option<String>,
    pub finding_arn: Option<String>,
    /// JSON list of the Lambda functions running the image.
    pub lambda_functions: Option<String>,
}

/// CVE id: `packageVulnerabilityDetails.vulnerabilityId`, else the `CVE-…`
/// prefix of the title, else the title itself (findings without a CVE).
pub fn cve_of(finding: &RawFinding) -> Option<String> {
    if let Some(id) = finding.vulnerability_id.as_deref().filter(|s| !s.is_empty()) {
        return Some(id.to_owned());
    }
    let title = finding.title.as_deref()?;
    Some(CVE_RE.find(title).map(|m| m.as_str().to_owned()).unwrap_or_else(|| title.to_owned()))
}

pub fn finding_row(f: &RawFinding) -> FindingRow {
    FindingRow {
        cve: cve_of(f),
        severity: f.severity.clone(),
        status: f.status.clone(),
        title: f.title.clone(),
        description: f.description.clone(),
        exploit_available: f.exploit_available.clone(),
        fix_available: f.fix_available.clone(),
        inspector_score: f.inspector_score,
        epss_score: f.epss_score,
        repository_name: f.repository_name.clone(),
        image_hash: f.image_hash.clone(),
        image_tags: f.image_tags.as_ref().map(|tags| serde_json::to_string(tags).unwrap_or_default()),
        in_use_count: f.in_use_count,
        last_in_use_at: f.last_in_use_at.clone(),
        resource_arn: f.resource_arn.clone(),
        finding_arn: f.finding_arn.clone(),
        lambda_functions: None,
    }
}

/// Record, on each row, the Lambda functions whose image digest it concerns.
pub fn attach_lambdas(
    rows: &mut [(FindingRow, Vec<RawPackage>)],
    lambdas: &BTreeMap<String, std::collections::BTreeSet<String>>,
) {
    for (row, _) in rows {
        if let Some(functions) = row.image_hash.as_ref().and_then(|h| lambdas.get(h)) {
            row.lambda_functions = serde_json::to_string(functions).ok();
        } else if let Some(name) =
            row.repository_name.as_deref().and_then(|r| r.strip_prefix(crate::aws::LAMBDA_PREFIX))
        {
            // Zip-deployed function: the row is the function itself.
            row.lambda_functions = serde_json::to_string(&[name]).ok();
        }
    }
}

/// Merge two finding lists, dropping repeats of the same finding ARN.
pub fn merge_findings(mut base: Vec<RawFinding>, extra: Vec<RawFinding>) -> Vec<RawFinding> {
    let seen: HashSet<String> = base.iter().filter_map(|f| f.finding_arn.clone()).collect();
    base.extend(extra.into_iter().filter(|f| f.finding_arn.as_ref().is_none_or(|arn| !seen.contains(arn))));
    base
}

/// Drop duplicate package entries that differ only by a nested file path.
///
/// Inspector reports a jar twice: at the jar path and deep inside it
/// (`…/x.jar/META-INF/maven/…/pom.properties`). Within a (name, version)
/// group a path nested under a kept path is dropped, keeping the parent.
/// Distinct files carrying the same package are separate locations and stay.
/// A package without path only survives when no entry of its group has one.
pub fn dedupe_packages(rows: Vec<RawPackage>) -> Vec<RawPackage> {
    let mut order: Vec<(Option<String>, Option<String>)> = Vec::new();
    let mut groups: HashMap<(Option<String>, Option<String>), Vec<RawPackage>> = HashMap::new();
    for row in rows {
        let key = (row.name.clone(), row.version.clone());
        if !groups.contains_key(&key) {
            order.push(key.clone());
        }
        groups.entry(key).or_default().push(row);
    }

    let mut kept = Vec::new();
    for key in order {
        let group = groups.remove(&key).unwrap_or_default();
        let mut with_path: Vec<(usize, &str)> =
            group.iter().enumerate().filter_map(|(i, r)| r.file_path.as_deref().map(|p| (i, p))).collect();
        if with_path.is_empty() {
            if let Some(first) = group.into_iter().next() {
                kept.push(first);
            }
            continue;
        }
        // Shortest first, so a parent path always claims before its children.
        with_path.sort_by_key(|(i, p)| (p.len(), *i));
        let mut primary: Vec<&str> = Vec::new();
        let mut winners: Vec<usize> = Vec::new();
        for (index, path) in with_path {
            let nested =
                primary.iter().any(|p| path == *p || path.strip_prefix(p).is_some_and(|rest| rest.starts_with('/')));
            if nested {
                continue;
            }
            primary.push(path);
            winners.push(index);
        }
        winners.sort_unstable();
        let winners: HashSet<usize> = winners.into_iter().collect();
        kept.extend(group.into_iter().enumerate().filter(|(i, _)| winners.contains(i)).map(|(_, r)| r));
    }
    kept
}

/// Name of the archive/artefact a vulnerable file belongs to: the leftmost
/// `.jar`/`.war`/`.ear` segment (a class inside `portal.war/WEB-INF/lib/x.jar`
/// belongs to `portal.war`), else the basename, else the package name.
pub fn artefact_of(file_path: Option<&str>, package: Option<&str>) -> Option<String> {
    let Some(path) = file_path else {
        return package.map(str::to_owned);
    };
    path.split('/')
        .find(|segment| ARTEFACT_RE.is_match(segment))
        .map(str::to_owned)
        .or_else(|| path.rsplit('/').next().map(str::to_owned))
}

/// Group findings on (resource ARN, CVE), merging their package lists, then
/// de-duplicate each package list. Order of first appearance is preserved.
pub fn collect_rows(findings: Vec<RawFinding>) -> Vec<(FindingRow, Vec<RawPackage>)> {
    let mut index: BTreeMap<(Option<String>, Option<String>), usize> = BTreeMap::new();
    let mut grouped: Vec<(FindingRow, Vec<RawPackage>)> = Vec::new();
    for finding in findings {
        let row = finding_row(&finding);
        let remediation = finding.remediation.clone();
        let packages = finding.packages.into_iter().map(|mut p| {
            if p.remediation.is_none() {
                p.remediation = remediation.clone();
            }
            p
        });
        let key = (row.resource_arn.clone(), row.cve.clone());
        match index.get(&key) {
            Some(&at) => grouped[at].1.extend(packages),
            None => {
                index.insert(key, grouped.len());
                grouped.push((row, packages.collect()));
            }
        }
    }
    grouped.into_iter().map(|(row, packages)| (row, dedupe_packages(packages))).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pkg(name: &str, version: &str, path: Option<&str>) -> RawPackage {
        RawPackage {
            name: Some(name.into()),
            version: Some(version.into()),
            file_path: path.map(Into::into),
            ..Default::default()
        }
    }

    #[test]
    fn cve_from_details_then_title() {
        let mut f = RawFinding {
            vulnerability_id: Some("CVE-2024-1".into()),
            title: Some("CVE-2099-9 - x".into()),
            ..Default::default()
        };
        assert_eq!(cve_of(&f).as_deref(), Some("CVE-2024-1"));
        f.vulnerability_id = None;
        assert_eq!(cve_of(&f).as_deref(), Some("CVE-2099-9"));
        f.title = Some("GHSA-xxxx".into());
        assert_eq!(cve_of(&f).as_deref(), Some("GHSA-xxxx"));
    }

    #[test]
    fn dedupe_keeps_parent_jar_and_distinct_files() {
        let rows = vec![
            pkg("jackson", "2.1", Some("/app/app.jar/BOOT-INF/lib/jackson.jar/META-INF/pom.properties")),
            pkg("jackson", "2.1", Some("/app/app.jar/BOOT-INF/lib/jackson.jar")),
            pkg("jackson", "2.1", Some("/opt/other.jar")),
            pkg("libexpat1", "2.5", None),
            pkg("libexpat1", "2.5", None),
            pkg("curl", "8", None),
            pkg("curl", "8", Some("/usr/bin/curl")),
        ];
        let kept = dedupe_packages(rows);
        let paths: Vec<_> = kept.iter().map(|p| (p.name.clone().unwrap(), p.file_path.clone())).collect();
        assert_eq!(
            paths,
            vec![
                ("jackson".into(), Some("/app/app.jar/BOOT-INF/lib/jackson.jar".into())),
                ("jackson".into(), Some("/opt/other.jar".into())),
                ("libexpat1".into(), None),
                ("curl".into(), Some("/usr/bin/curl".into())),
            ]
        );
    }

    #[test]
    fn prefix_without_separator_is_not_nested() {
        let kept = dedupe_packages(vec![pkg("a", "1", Some("/x/lib")), pkg("a", "1", Some("/x/library"))]);
        assert_eq!(kept.len(), 2);
    }

    #[test]
    fn artefact_rules() {
        assert_eq!(
            artefact_of(Some("/usr/local/tomcat/webapps/portal.war/WEB-INF/lib/jackson.jar"), None).as_deref(),
            Some("portal.war")
        );
        assert_eq!(artefact_of(Some("/usr/bin/curl"), Some("curl")).as_deref(), Some("curl"));
        assert_eq!(artefact_of(None, Some("libssl3")).as_deref(), Some("libssl3"));
        assert_eq!(artefact_of(None, None), None);
    }

    #[test]
    fn lambdas_attach_by_digest_and_merge_dedupes() {
        let mut a = RawFinding { finding_arn: Some("arn:1".into()), ..Default::default() };
        a.image_hash = Some("sha256:aa".into());
        a.vulnerability_id = Some("CVE-2026-0001".into());
        let b = RawFinding { finding_arn: Some("arn:2".into()), ..a.clone() };
        let merged = merge_findings(vec![a.clone()], vec![a, b]);
        assert_eq!(merged.len(), 2);
        let mut rows = collect_rows(merged);
        let lambdas = BTreeMap::from([("sha256:aa".to_owned(), ["fn-a".to_owned(), "fn-b:prod".to_owned()].into())]);
        attach_lambdas(&mut rows, &lambdas);
        assert_eq!(rows[0].0.lambda_functions.as_deref(), Some(r#"["fn-a","fn-b:prod"]"#));

        // A zip-deployed function is its own "image": its name is attached.
        let zip = RawFinding {
            finding_arn: Some("arn:3".into()),
            vulnerability_id: Some("CVE-2026-0002".into()),
            repository_name: Some("lambda/billing-export".into()),
            image_hash: Some("lambda:7:abc=".into()),
            ..Default::default()
        };
        let mut rows = collect_rows(vec![zip]);
        attach_lambdas(&mut rows, &BTreeMap::new());
        assert_eq!(rows[0].0.lambda_functions.as_deref(), Some(r#"["billing-export"]"#));
    }

    #[test]
    fn collect_merges_same_resource_and_cve() {
        let f = |path: &str| RawFinding {
            vulnerability_id: Some("CVE-1".into()),
            resource_arn: Some("arn:img".into()),
            remediation: Some("upgrade".into()),
            packages: vec![pkg("p", "1", Some(path))],
            ..Default::default()
        };
        let rows = collect_rows(vec![f("/a.jar"), f("/a.jar/inner"), f("/b.jar")]);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].1.len(), 2);
        assert_eq!(rows[0].1[0].remediation.as_deref(), Some("upgrade"));
    }
}
