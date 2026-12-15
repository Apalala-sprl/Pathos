//! CVSS and EPSS of a CVE from public sources, next to the AWS Inspector ones:
//! ENISA's EU Vulnerability Database (CVSS + EPSS), the CVE record on cve.org
//! (CVSS of the CNA, else of an ADP such as CISA) and FIRST (EPSS).
//! Only the CVE id is sent. New CVEs are looked up after each scan; the values
//! are kept until refreshed (CVE card or Vulnerabilities page).
//! `PATHOS_ADVISORY_LOOKUP=false` turns the lookups off.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::Mutex as StdMutex;
use std::time::Duration;

use anyhow::{Context, Result};
use serde::Serialize;
use serde_json::Value;

use crate::db::{self, sql::Connection, sql::params};
use crate::state::AppState;

const EUVD: &str = "https://euvdservices.enisa.europa.eu/api/enisaid";
const CVE_ORG: &str = "https://cveawg.mitre.org/api/cve";
const FIRST: &str = "https://api.first.org/data/v1/epss";
/// Hosts contacted, for the network checks.
pub const HOSTS: &[&str] =
    &["https://euvdservices.enisa.europa.eu", "https://cveawg.mitre.org", "https://api.first.org"];
const LOOKUP_TIMEOUT: Duration = Duration::from_secs(20);
/// CVEs looked up at the same time during a refresh.
const PARALLEL: usize = 4;
/// CVE ids per FIRST request.
const FIRST_BATCH: usize = 50;

/// Where a score comes from.
pub const AWS: &str = "aws";
pub const ENISA: &str = "enisa";
pub const CVE_ORG_SOURCE: &str = "cveorg";
pub const FIRST_SOURCE: &str = "first";
/// CVSS read from Microsoft Defender during its sync (defender.rs).
pub const DEFENDER: &str = "defender";

pub fn source_label(source: &str) -> &'static str {
    match source {
        AWS => "AWS",
        ENISA => "ENISA",
        CVE_ORG_SOURCE => "cve.org",
        FIRST_SOURCE => "FIRST",
        DEFENDER => "Defender",
        "trivy" => "Trivy",
        _ => "?",
    }
}

/// Scores of one source for one CVE.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct SourceScore {
    pub source: String,
    pub label: &'static str,
    pub cvss: Option<f64>,
    pub cvss_version: Option<String>,
    pub cvss_vector: Option<String>,
    /// Probability, 0..1.
    pub epss: Option<f64>,
    pub fetched_at: Option<String>,
}

impl SourceScore {
    fn new(source: &str) -> Self {
        Self { source: source.to_owned(), label: source_label(source), ..Default::default() }
    }

    /// The AWS Inspector line of a CVE card (its values come from the scan).
    pub fn aws() -> Self {
        Self::new(AWS)
    }
}

/// The score shown for a CVE and where it comes from.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct Resolved {
    pub cvss: Option<f64>,
    pub cvss_source: Option<String>,
    pub epss: Option<f64>,
    pub epss_source: Option<String>,
}

/// CVSS: AWS, else Defender, else ENISA, else cve.org, or the highest of all with `highest`.
/// EPSS: FIRST (published daily), else ENISA, else AWS.
pub fn resolve(aws_cvss: Option<f64>, aws_epss: Option<f64>, external: &[SourceScore], highest: bool) -> Resolved {
    let mut cvss: Vec<(&str, f64)> = Vec::new();
    if let Some(v) = aws_cvss {
        cvss.push((AWS, v));
    }
    for source in [DEFENDER, ENISA, CVE_ORG_SOURCE] {
        if let Some(v) = external.iter().find(|s| s.source == source).and_then(|s| s.cvss) {
            cvss.push((source, v));
        }
    }
    let chosen = if highest {
        // First of the highest, so AWS wins a tie.
        cvss.iter().fold(None, |best: Option<(&str, f64)>, &(s, v)| match best {
            Some((_, b)) if b >= v => best,
            _ => Some((s, v)),
        })
    } else {
        cvss.first().copied()
    };
    let mut epss: Vec<(&str, f64)> = Vec::new();
    for source in [FIRST_SOURCE, ENISA] {
        if let Some(v) = external.iter().find(|s| s.source == source).and_then(|s| s.epss) {
            epss.push((source, v));
        }
    }
    if let Some(v) = aws_epss {
        epss.push((AWS, v));
    }
    Resolved {
        cvss: chosen.map(|c| c.1),
        cvss_source: chosen.map(|c| c.0.to_owned()),
        epss: epss.first().map(|e| e.1),
        epss_source: epss.first().map(|e| e.0.to_owned()),
    }
}

/// CVSS v3 qualitative rating of a score, as a Pathos severity.
pub fn severity_of(score: f64) -> &'static str {
    match score {
        s if s >= 9.0 => "CRITICAL",
        s if s >= 7.0 => "HIGH",
        s if s >= 4.0 => "MEDIUM",
        s if s > 0.0 => "LOW",
        _ => "UNTRIAGED",
    }
}

const HIGHEST_KEY: &str = "cvss_highest";

/// Admin option: show the highest CVSS of the sources (and raise the severity to match).
pub fn highest(conn: &Connection) -> Result<bool> {
    Ok(db::meta_get(conn, HIGHEST_KEY)?.is_some_and(|v| v == "1"))
}

pub fn set_highest(conn: &Connection, on: bool) -> Result<()> {
    db::meta_set(conn, HIGHEST_KEY, if on { "1" } else { "0" })?;
    Ok(())
}

/// External scores of every CVE that has some.
pub fn all(conn: &Connection) -> Result<HashMap<String, Vec<SourceScore>>> {
    let mut stmt = conn.prepare(
        "SELECT cve, source, cvss, cvss_version, cvss_vector, epss, fetched_at FROM cve_scores ORDER BY cve, source",
    )?;
    let rows = stmt.query_map([], |r| {
        let source: String = r.get(1)?;
        Ok((
            r.get::<_, String>(0)?,
            SourceScore {
                label: source_label(&source),
                source,
                cvss: r.get(2)?,
                cvss_version: r.get(3)?,
                cvss_vector: r.get(4)?,
                epss: r.get(5)?,
                fetched_at: r.get(6)?,
            },
        ))
    })?;
    let mut out: HashMap<String, Vec<SourceScore>> = HashMap::new();
    for row in rows {
        let (cve, score) = row?;
        out.entry(cve).or_default().push(score);
    }
    Ok(out)
}

pub fn of(conn: &Connection, cve: &str) -> Result<Vec<SourceScore>> {
    Ok(all(conn)?.remove(cve).unwrap_or_default())
}

fn store(conn: &Connection, cve: &str, scores: &[SourceScore]) -> Result<()> {
    for s in scores {
        conn.execute(
            "INSERT INTO cve_scores (cve, source, cvss, cvss_version, cvss_vector, epss, fetched_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(cve, source) DO UPDATE SET cvss = excluded.cvss, cvss_version = excluded.cvss_version,
               cvss_vector = excluded.cvss_vector, epss = excluded.epss, fetched_at = excluded.fetched_at",
            params![cve, s.source, s.cvss, s.cvss_version, s.cvss_vector, s.epss, s.fetched_at],
        )?;
    }
    Ok(())
}

/// CVE ids of the current scan; with `missing_only`, those never looked up.
fn targets(conn: &Connection, missing_only: bool) -> Result<Vec<String>> {
    let Some(current) = crate::queries::current_scans(conn)?.0 else { return Ok(Vec::new()) };
    let mut stmt = conn.prepare(
        "SELECT DISTINCT f.cve FROM findings f
          WHERE f.scan_id = ?1 AND f.status = 'ACTIVE' AND f.cve LIKE 'CVE-%'
            AND (?2 = 0 OR NOT EXISTS (SELECT 1 FROM cve_scores s WHERE s.cve = f.cve AND s.source <> 'defender'))
          ORDER BY f.cve",
    )?;
    Ok(stmt.query_map(params![current, missing_only], |r| r.get(0))?.collect::<Result<_, _>>()?)
}

// ── parsing ─────────────────────────────────────────────────────────────

/// EUVD record: `baseScore`, `baseScoreVersion`, `baseScoreVector`, `epss` (in %).
fn parse_euvd(record: &Value) -> SourceScore {
    let mut s = SourceScore::new(ENISA);
    s.cvss = record["baseScore"].as_f64().filter(|v| *v > 0.0);
    if s.cvss.is_some() {
        s.cvss_version = record["baseScoreVersion"].as_str().map(str::to_owned);
        s.cvss_vector = record["baseScoreVector"].as_str().filter(|v| !v.is_empty()).map(str::to_owned);
    }
    s.epss = record["epss"].as_f64().map(|p| p / 100.0);
    s
}

/// CVE record (JSON 5): CVSS of the CNA, else of an ADP; v3.1 first, as AWS.
fn parse_cve_record(record: &Value) -> SourceScore {
    let mut s = SourceScore::new(CVE_ORG_SOURCE);
    let containers = &record["containers"];
    let metrics = std::iter::once(&containers["cna"])
        .chain(containers["adp"].as_array().into_iter().flatten())
        .map(|c| c["metrics"].as_array().cloned().unwrap_or_default());
    'found: for list in metrics {
        for key in ["cvssV3_1", "cvssV3_0", "cvssV4_0", "cvssV2_0"] {
            if let Some(m) = list.iter().map(|m| &m[key]).find(|m| m["baseScore"].as_f64().is_some()) {
                s.cvss = m["baseScore"].as_f64();
                s.cvss_version = m["version"].as_str().map(str::to_owned);
                s.cvss_vector = m["vectorString"].as_str().map(str::to_owned);
                break 'found;
            }
        }
    }
    s
}

/// FIRST answer: `data[] = { cve, epss: "0.66" }`.
fn parse_first(body: &Value) -> HashMap<String, f64> {
    body["data"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|d| {
            let epss = d["epss"].as_str().and_then(|e| e.parse().ok()).or_else(|| d["epss"].as_f64())?;
            Some((d["cve"].as_str()?.to_owned(), epss))
        })
        .collect()
}

// ── lookups ─────────────────────────────────────────────────────────────

async fn get(http: &reqwest::Client, url: &str, query: &[(&str, &str)]) -> Result<Option<Value>> {
    let resp = tokio::time::timeout(
        LOOKUP_TIMEOUT,
        http.get(url).header(reqwest::header::ACCEPT, "application/json").query(query).send(),
    )
    .await
    .with_context(|| format!("{url} trop lent"))?
    .with_context(|| format!("{url} injoignable"))?;
    if resp.status() == reqwest::StatusCode::NOT_FOUND {
        return Ok(None);
    }
    Ok(Some(resp.error_for_status()?.json().await?))
}

async fn first_epss(http: &reqwest::Client, cves: &[String]) -> Result<HashMap<String, f64>> {
    let mut out = HashMap::new();
    for chunk in cves.chunks(FIRST_BATCH) {
        let list = chunk.join(",");
        let limit = chunk.len().to_string();
        if let Some(body) = get(http, FIRST, &[("cve", &list), ("limit", &limit)]).await? {
            out.extend(parse_first(&body));
        }
    }
    Ok(out)
}

/// ENISA and cve.org for one CVE; a source that fails is left out (its old values stay).
async fn lookup_one(http: &reqwest::Client, cve: &str) -> Vec<SourceScore> {
    let now = db::now();
    let mut out = Vec::new();
    match get(http, EUVD, &[("id", cve)]).await {
        Ok(record) => out.push(record.as_ref().map_or_else(|| SourceScore::new(ENISA), parse_euvd)),
        Err(err) => tracing::info!(cve, error = %format!("{err:#}"), "scores ENISA indisponibles"),
    }
    match get(http, &format!("{CVE_ORG}/{cve}"), &[]).await {
        Ok(record) => out.push(record.as_ref().map_or_else(|| SourceScore::new(CVE_ORG_SOURCE), parse_cve_record)),
        Err(err) => tracing::info!(cve, error = %format!("{err:#}"), "scores cve.org indisponibles"),
    }
    for s in &mut out {
        s.fetched_at = Some(now.clone());
    }
    out
}

/// Look `cves` up and store what the sources answered.
async fn lookup(state: &AppState, cves: Vec<String>, track: bool) -> Result<usize> {
    let epss = match first_epss(&state.http, &cves).await {
        Ok(found) => Some(found),
        Err(err) => {
            tracing::info!(error = %format!("{err:#}"), "EPSS FIRST indisponible");
            None
        }
    };
    let epss = Arc::new(epss);
    let semaphore = Arc::new(tokio::sync::Semaphore::new(PARALLEL));
    let mut tasks = tokio::task::JoinSet::new();
    for cve in cves {
        let (state, epss, semaphore) = (state.clone(), epss.clone(), semaphore.clone());
        tasks.spawn(async move {
            let _permit = semaphore.acquire_owned().await?;
            let mut scores = lookup_one(&state.http, &cve).await;
            if let Some(found) = epss.as_ref() {
                let mut first = SourceScore::new(FIRST_SOURCE);
                first.epss = found.get(&cve).copied();
                first.fetched_at = Some(db::now());
                scores.push(first);
            }
            let stored = !scores.is_empty();
            db::run(&state.pool, move |conn| store(conn, &cve, &scores)).await?;
            if track {
                progress(|p| p.done += 1);
            }
            anyhow::Ok(stored)
        });
    }
    let mut stored = 0;
    while let Some(done) = tasks.join_next().await {
        match done {
            Ok(Ok(true)) => stored += 1,
            Ok(Ok(false)) => {}
            Ok(Err(err)) => tracing::warn!(error = %format!("{err:#}"), "scores non enregistrés"),
            Err(err) => tracing::warn!(error = %err, "recherche de scores interrompue"),
        }
    }
    Ok(stored)
}

/// Refresh one CVE now (CVE card).
pub async fn refresh_one(state: &AppState, cve: &str) -> Result<Vec<SourceScore>> {
    if !state.config.advisory_lookup {
        anyhow::bail!("recherches externes désactivées (PATHOS_ADVISORY_LOOKUP=false)");
    }
    lookup(state, vec![cve.to_owned()], false).await?;
    let key = cve.to_owned();
    db::run(&state.pool, move |conn| of(conn, &key)).await
}

/// Progress of the background refresh, for the Vulnerabilities page.
#[derive(Clone, Debug, Default, Serialize)]
pub struct Progress {
    pub running: bool,
    pub total: usize,
    pub done: usize,
    pub started_at: Option<String>,
    pub finished_at: Option<String>,
    pub started_by: Option<String>,
}

static PROGRESS: StdMutex<Option<Progress>> = StdMutex::new(None);

fn progress(update: impl FnOnce(&mut Progress)) {
    if let Ok(mut guard) = PROGRESS.lock() {
        update(guard.get_or_insert_with(Progress::default));
    }
}

pub fn status() -> Progress {
    PROGRESS.lock().ok().and_then(|g| g.clone()).unwrap_or_default()
}

/// Look up the CVEs of the current scan in the background (all of them, or
/// those never looked up); `false` when a refresh already runs or lookups are off.
pub async fn start_refresh(state: &AppState, missing_only: bool, by: &str) -> Result<bool> {
    if !state.config.advisory_lookup {
        return Ok(false);
    }
    {
        let mut guard = PROGRESS.lock().map_err(|_| anyhow::anyhow!("verrou des scores"))?;
        if guard.as_ref().is_some_and(|p| p.running) {
            return Ok(false);
        }
        *guard = Some(Progress {
            running: true,
            started_at: Some(db::now()),
            started_by: Some(by.to_owned()),
            ..Default::default()
        });
    }
    let cves = match db::run(&state.pool, move |conn| targets(conn, missing_only)).await {
        Ok(cves) => cves,
        Err(err) => {
            progress(|p| p.running = false);
            return Err(err);
        }
    };
    progress(|p| p.total = cves.len());
    let state = state.clone();
    crate::tenant::spawn(async move {
        let total = cves.len();
        match lookup(&state, cves, true).await {
            Ok(n) => tracing::info!(cves = total, enregistrees = n, "scores ENISA / cve.org / FIRST relus"),
            Err(err) => tracing::warn!(error = %format!("{err:#}"), "relecture des scores en échec"),
        }
        progress(|p| {
            p.running = false;
            p.finished_at = Some(db::now());
        });
    });
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ext(source: &str, cvss: Option<f64>, epss: Option<f64>) -> SourceScore {
        SourceScore { cvss, epss, ..SourceScore::new(source) }
    }

    #[test]
    fn resolve_order_and_highest() {
        let ext = [
            ext(ENISA, Some(9.8), Some(0.5)),
            ext(CVE_ORG_SOURCE, Some(7.5), None),
            ext(FIRST_SOURCE, None, Some(0.6)),
        ];
        let r = resolve(Some(7.5), Some(0.1), &ext, false);
        assert_eq!((r.cvss, r.cvss_source.as_deref()), (Some(7.5), Some(AWS)));
        assert_eq!((r.epss, r.epss_source.as_deref()), (Some(0.6), Some(FIRST_SOURCE)));
        let r = resolve(Some(7.5), None, &ext, true);
        assert_eq!((r.cvss, r.cvss_source.as_deref()), (Some(9.8), Some(ENISA)));
        let r = resolve(None, Some(0.1), &ext[1..2], false);
        assert_eq!(
            (r.cvss, r.cvss_source.as_deref(), r.epss_source.as_deref()),
            (Some(7.5), Some(CVE_ORG_SOURCE), Some(AWS))
        );
        let r = resolve(Some(9.8), None, &ext[..1], true);
        assert_eq!(r.cvss_source.as_deref(), Some(AWS), "AWS wins a tie");
        assert_eq!(severity_of(9.8), "CRITICAL");
        assert_eq!(severity_of(6.5), "MEDIUM");
    }

    #[test]
    fn parses_the_sources() {
        let euvd = serde_json::json!({ "baseScore": 7.5, "baseScoreVersion": "3.1",
            "baseScoreVector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", "epss": 66.58 });
        let s = parse_euvd(&euvd);
        assert_eq!((s.cvss, s.cvss_version.as_deref()), (Some(7.5), Some("3.1")));
        assert!((s.epss.unwrap() - 0.6658).abs() < 1e-9);

        let record = serde_json::json!({ "containers": {
            "cna": { "metrics": [{ "format": "other", "other": { "content": { "text": "Moderate" } } }] },
            "adp": [{ "metrics": [{ "cvssV3_1": { "version": "3.1", "baseScore": 7.5, "vectorString": "CVSS:3.1/AV:N" } }] }]
        }});
        let s = parse_cve_record(&record);
        assert_eq!((s.cvss, s.cvss_version.as_deref()), (Some(7.5), Some("3.1")));

        let first = serde_json::json!({ "data": [{ "cve": "CVE-2024-6119", "epss": "0.665820000" }] });
        assert!((parse_first(&first)["CVE-2024-6119"] - 0.66582).abs() < 1e-9);
    }

    #[test]
    fn stores_and_finds_missing() {
        let pool = db::test_pool();
        let mut conn = pool.get().unwrap();
        crate::queries::tests::seed_scan(
            &mut conn,
            vec![
                crate::queries::tests::finding("CVE-1", "HIGH", "r1", "h1", 1, None),
                crate::queries::tests::finding("CVE-2", "HIGH", "r1", "h1", 1, None),
            ],
        );
        assert_eq!(targets(&conn, true).unwrap(), ["CVE-1", "CVE-2"]);
        let mut s = ext(ENISA, Some(9.1), Some(0.2));
        s.fetched_at = Some(db::now());
        store(&conn, "CVE-1", &[s.clone()]).unwrap();
        store(&conn, "CVE-1", &[s]).unwrap();
        assert_eq!(targets(&conn, true).unwrap(), ["CVE-2"]);
        assert_eq!(of(&conn, "CVE-1").unwrap()[0].cvss, Some(9.1));
        set_highest(&conn, true).unwrap();
        assert!(highest(&conn).unwrap());
    }
}
