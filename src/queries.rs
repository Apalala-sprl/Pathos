//! Read-side aggregations. Every view reads the latest `success` scan and
//! only `ACTIVE` findings; SUPPRESSED rows are stored for history only.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use anyhow::Result;
use serde::Serialize;

use crate::db::sql::{Connection, OptionalExtension, params};
use crate::transform::artefact_of;

pub const SEVERITIES: [&str; 5] = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNTRIAGED"];

/// Ordinal severity (CRITICAL = 4 … UNTRIAGED/unknown = 0).
pub fn sev_rank(name: &str) -> u8 {
    match name {
        "CRITICAL" => 4,
        "HIGH" => 3,
        "MEDIUM" => 2,
        "LOW" => 1,
        _ => 0,
    }
}

fn sev_name(rank: i64) -> String {
    match rank {
        4 => "CRITICAL",
        3 => "HIGH",
        2 => "MEDIUM",
        1 => "LOW",
        _ => "UNTRIAGED",
    }
    .to_owned()
}

/// Occurrence of a finding, for the per-occurrence decisions: its image
/// repository, or `machine:<Defender id>` for a machine.
const OCCURRENCE: &str = "COALESCE(f.repository_name, 'machine:' || f.machine_id)";

/// Sources of a finding list (`string_agg` of `COALESCE(sources, 'inspector')`), Inspector first.
fn source_list(text: Option<String>) -> Vec<String> {
    let set: BTreeSet<String> =
        text.unwrap_or_default().split(',').map(str::trim).filter(|s| !s.is_empty()).map(str::to_owned).collect();
    let mut out: Vec<String> = set.into_iter().collect();
    out.sort_by_key(|s| s != "inspector");
    out
}

const SEV_CASE: &str = "CASE f.severity WHEN 'CRITICAL' THEN 4 WHEN 'HIGH' THEN 3 \
                        WHEN 'MEDIUM' THEN 2 WHEN 'LOW' THEN 1 ELSE 0 END";

pub fn tags(value: Option<String>) -> Vec<String> {
    match value {
        None => Vec::new(),
        Some(text) => serde_json::from_str::<Vec<String>>(&text).unwrap_or_else(|_| vec![text]),
    }
}

/// The latest success scan and the one it is compared with: the previous
/// success scan of the same region and scope (switching either must not make
/// every CVE look new). Scans from before 1.1 have no region and match any.
/// An ECS container seen running an image during a scan.
#[derive(Clone, Debug, Serialize)]
pub struct Container {
    pub cluster: String,
    pub group: Option<String>,
    pub task: String,
    pub container: String,
    pub launch_type: Option<String>,
    pub started_at: Option<String>,
}

impl Container {
    /// `cluster › service:api › web` for lists.
    pub fn label(&self) -> String {
        let mut parts = vec![self.cluster.clone()];
        parts.extend(self.group.clone());
        parts.push(self.container.clone());
        parts.join(" › ")
    }
}

/// ECS containers of a scan, by image digest.
pub fn containers(conn: &Connection, scan_id: i64) -> Result<std::collections::HashMap<String, Vec<Container>>> {
    let mut stmt = conn.prepare(
        "SELECT image_hash, cluster, task_group, task, container, launch_type, started_at
           FROM running_containers WHERE scan_id = ?1 ORDER BY cluster, task_group, task, container",
    )?;
    let mut out: std::collections::HashMap<String, Vec<Container>> = std::collections::HashMap::new();
    let rows = stmt.query_map([scan_id], |r| {
        Ok((
            r.get::<_, String>(0)?,
            Container {
                cluster: r.get(1)?,
                group: r.get(2)?,
                task: r.get(3)?,
                container: r.get(4)?,
                launch_type: r.get(5)?,
                started_at: r.get(6)?,
            },
        ))
    })?;
    for row in rows {
        let (hash, c) = row?;
        out.entry(hash).or_default().push(c);
    }
    Ok(out)
}

pub fn current_scans(conn: &Connection) -> Result<(Option<i64>, Option<i64>)> {
    type Head = (i64, Option<String>, Option<String>, Option<String>);
    let current: Option<Head> = conn
        .query_row(
            "SELECT id, started_at, region, scope FROM scans WHERE status = 'success'
              ORDER BY started_at DESC, id DESC LIMIT 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()?;
    let Some((id, started, region, scope)) = current else { return Ok((None, None)) };
    let previous = conn
        .query_row(
            "SELECT id FROM scans WHERE status = 'success' AND id <> ?1
                AND (started_at < ?2 OR (started_at = ?2 AND id < ?1))
                AND (region IS NULL OR ?3 IS NULL OR region = ?3)
                AND COALESCE(scope, 'in_use') = COALESCE(?4, 'in_use')
              ORDER BY started_at DESC, id DESC LIMIT 1",
            params![id, started, region, scope],
            |r| r.get(0),
        )
        .optional()?;
    Ok((Some(id), previous))
}

/// Lambda functions stored as a JSON list on a finding.
pub fn lambdas(value: Option<String>) -> Vec<String> {
    value.and_then(|v| serde_json::from_str(&v).ok()).unwrap_or_default()
}

#[derive(Clone, Debug, Serialize)]
pub struct CveRow {
    pub cve: String,
    pub severity: String,
    pub images: i64,
    pub containers: i64,
    /// Defender machines touched.
    pub machines: i64,
    /// Who saw it: `inspector`, `defender_vm`, `defender_cloud`.
    pub sources: Vec<String>,
    pub packages: Vec<String>,
    /// AWS Inspector score, as imported.
    pub inspector_score: Option<f64>,
    /// CVSS shown (see `scores::resolve`) and its source (`aws`, `enisa`, `cveorg`).
    pub cvss: Option<f64>,
    pub cvss_source: Option<String>,
    /// EPSS shown, 0..1, and its source (`first`, `enisa`, `aws`).
    pub epss: Option<f64>,
    pub epss_source: Option<String>,
    pub exploit: bool,
    pub fix: bool,
    pub last_in_use: Option<String>,
    pub triage_status: Option<String>,
    pub note: Option<String>,
    pub is_new: bool,
    pub title: Option<String>,
    pub description: Option<String>,
    pub repos: Vec<String>,
    /// Defender devices it is found on (`findings.machine_id`), for the occurrences
    /// `machine:<id>` of the application filter (027 FR-019); not serialised.
    #[serde(skip)]
    pub machine_ids: Vec<String>,
    /// Layers of its packages (`os`, `container`, `application`, `unknown`).
    pub layers: Vec<String>,
    /// Images and containers under each effective decision, `none` (to triage) first.
    pub states: Vec<StateCount>,
    /// Risk score, 0–100 (spec 023): the maximum over its open occurrences, else over all
    /// (`risk_closed`). Set by `with_risk` only: `None` for the callers that do not show it.
    pub risk: Option<f64>,
    /// Occurrence that carries the maximum (repository or `machine:<id>`).
    pub risk_asset: Option<String>,
    /// Element it is evaluated on: `<level> <key>` (`container ssh:3/web-1`, `image portal/front`).
    pub risk_site: Option<String>,
    /// Flags « par défaut » of that element (`Graph::resolve`).
    pub importance_defaulted: bool,
    pub exposure_defaulted: bool,
    /// Every occurrence is treated: the score is their maximum, shown greyed.
    pub risk_closed: bool,
    /// Effective decision of each occurrence (own, else the CVE's, else `none`); not serialised.
    #[serde(skip)]
    pub decisions: Vec<(String, String)>,
    /// Score of each occurrence (`with_risk`), kept to rescore within a scope; not serialised.
    #[serde(skip)]
    pub risks: Vec<crate::risk::Scored>,
}

impl CveRow {
    /// Occurrences of the list it is found on: repositories and `machine:<Defender id>`.
    pub fn occurrences(&self) -> impl Iterator<Item = String> + '_ {
        self.repos.iter().cloned().chain(self.machine_ids.iter().map(|id| format!("machine:{id}")))
    }

    /// Some of its images still wait for a decision (their own or the CVE's).
    /// Some images are still to triage, or to mitigate (a decision, not a resolution).
    pub fn in_debt(&self) -> bool {
        self.has_state("none") || self.has_state("to_mitigate")
    }

    /// Some of its images are under this decision (`none` = to triage).
    pub fn has_state(&self, status: &str) -> bool {
        if self.states.is_empty() {
            return self.triage_status.as_deref().unwrap_or("none") == status;
        }
        self.states.iter().any(|s| s.status == status)
    }

    /// The score rests on a field at the organisation's default (importance or exposure).
    pub fn risk_defaulted(&self) -> bool {
        self.importance_defaulted || self.exposure_defaulted
    }

    /// Effective decision of an occurrence: its own, else the CVE's, else `none`.
    pub fn decision(&self, occurrence: &str) -> &str {
        self.decisions
            .iter()
            .find(|(o, _)| o == occurrence)
            .map(|(_, s)| s.as_str())
            .unwrap_or_else(|| self.triage_status.as_deref().unwrap_or("none"))
    }

    /// The occurrence score that carries the row's score, if any.
    pub fn top_risk(&self) -> Option<&crate::risk::Scored> {
        let asset = self.risk_asset.as_deref()?;
        self.risks.iter().find(|s| s.site.occurrence == asset)
    }

    /// Row score from its occurrence scores (FR-012), among those `keep` accepts (the entity,
    /// label or application scope of the list): the maximum over the open occurrences
    /// (decision `none` or `to_mitigate`), else over all with `risk_closed`. Equal scores: the
    /// element with fewer fields at the default, then the smaller occurrence.
    pub fn rescore(&mut self, keep: impl Fn(&str) -> bool) {
        let top = crate::risk::pick(self.risks.iter().filter(|s| keep(&s.site.occurrence))).map(|(t, closed)| {
            (
                closed,
                t.score,
                t.site.occurrence.clone(),
                format!("{} {}", t.site.level.as_str(), t.site.key),
                t.site.importance_defaulted,
                t.site.exposure_defaulted,
            )
        });
        let Some((closed, score, asset, site, importance, exposure)) = top else {
            self.risk = None;
            self.risk_asset = None;
            self.risk_site = None;
            self.importance_defaulted = false;
            self.exposure_defaulted = false;
            self.risk_closed = false;
            return;
        };
        self.risk = Some(score);
        self.risk_asset = Some(asset);
        self.risk_site = Some(site);
        self.importance_defaulted = importance;
        self.exposure_defaulted = exposure;
        self.risk_closed = closed;
    }
}

/// Risk scores of the rows (spec 023, FR-012, FR-013): reads `risk_settings` and loads the
/// graph (`GRAPH_QUERIES` + 1 queries, whatever the number of rows), then scores in Rust.
/// Called by the list, the API, the export and the card only: `cve_rows` alone adds nothing.
/// The scorer is returned so that the caller reuses its graph (application filter).
pub fn with_risk(conn: &Connection, rows: &mut [CveRow]) -> Result<crate::risk::Scorer> {
    let mut scorer = crate::risk::Scorer::load(conn)?;
    scorer.score_rows(rows);
    Ok(scorer)
}

/// Images and containers of a CVE under one effective decision.
#[derive(Clone, Debug, Serialize)]
pub struct StateCount {
    /// A triage status, or `none` for the images still to triage.
    pub status: String,
    pub images: i64,
    pub containers: i64,
    pub machines: i64,
}

fn state_rank(status: &str) -> usize {
    TRIAGE_STATUSES.iter().position(|s| *s == status).map_or(0, |i| i + 1)
}

/// Effective decisions of a CVE: images and containers counted per decision, and the
/// decision of each occurrence.
type States = (Vec<StateCount>, Vec<(String, String)>);

/// Effective decision of every (CVE, occurrence) of a scan (the occurrence's
/// own in `occurrence_triage`, else the CVE's in `triage`, else `none`): counted per CVE,
/// and kept per occurrence for the risk score (023 FR-013), in the same single query.
fn occurrence_states(conn: &Connection, scan_id: i64) -> Result<HashMap<String, States>> {
    let sql = format!(
        "SELECT f.cve, {OCCURRENCE}, COALESCE(o.status, t.status, 'none'),
                COUNT(DISTINCT f.repository_name || '/' || f.image_hash), COALESCE(SUM(f.in_use_count), 0),
                COUNT(DISTINCT f.machine_id)
           FROM findings f
           LEFT JOIN occurrence_triage o ON o.cve = f.cve AND o.repository_name = {OCCURRENCE}
           LEFT JOIN triage t ON t.cve = f.cve
          WHERE f.scan_id = ?1 AND f.status = 'ACTIVE' AND f.cve IS NOT NULL
          GROUP BY f.cve, 2, 3"
    );
    let mut stmt = conn.prepare(&sql)?;
    let mut out: HashMap<String, States> = HashMap::new();
    let rows = stmt.query_map([scan_id], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, Option<String>>(1)?,
            StateCount { status: r.get(2)?, images: r.get(3)?, containers: r.get(4)?, machines: r.get(5)? },
        ))
    })?;
    // An image belongs to one repository and a machine is one occurrence: the counts per
    // occurrence add up to the counts per CVE.
    for row in rows {
        let (cve, occurrence, state) = row?;
        let (states, decisions) = out.entry(cve).or_default();
        if let Some(occurrence) = occurrence {
            decisions.push((occurrence, state.status.clone()));
        }
        match states.iter_mut().find(|s| s.status == state.status) {
            Some(s) => {
                s.images += state.images;
                s.containers += state.containers;
                s.machines += state.machines;
            }
            None => states.push(state),
        }
    }
    for (states, decisions) in out.values_mut() {
        states.sort_by_key(|s| state_rank(&s.status));
        decisions.sort();
    }
    Ok(out)
}

/// (CVE, repository, image, severity rank, classification) of one package.
pub type PackageLayer = (String, Option<String>, Option<String>, i64, crate::layers::Classification);

/// Layer of every package of the current scan.
pub fn package_layers(conn: &Connection, scan_id: i64) -> Result<Vec<PackageLayer>> {
    let ctx = crate::layers::Context::load(conn)?;
    let sql = format!(
        "SELECT f.cve, f.repository_name, f.image_hash, {SEV_CASE}, p.package_manager, p.file_path, p.source_layer_hash
           FROM findings f JOIN finding_packages p ON p.finding_id = f.id
          WHERE f.scan_id = ?1 AND f.status = 'ACTIVE' AND f.cve IS NOT NULL"
    );
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt
        .query_map([scan_id], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, Option<String>>(1)?,
                r.get::<_, Option<String>>(2)?,
                r.get::<_, i64>(3)?,
                r.get::<_, Option<String>>(4)?,
                r.get::<_, Option<String>>(5)?,
                r.get::<_, Option<String>>(6)?,
            ))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows
        .into_iter()
        .map(|(cve, repo, hash, rank, manager, path, layer)| {
            let c = crate::layers::classify(
                &ctx,
                repo.as_deref(),
                hash.as_deref(),
                manager.as_deref(),
                path.as_deref(),
                layer.as_deref(),
            );
            (cve, repo, hash, rank, c)
        })
        .collect())
}

/// One row per CVE of the current scan. `is_new` = absent from the previous
/// success scan (any status) — with no previous scan, everything is new.
pub fn cve_rows(conn: &Connection) -> Result<Vec<CveRow>> {
    let (Some(current), previous) = current_scans(conn)? else { return Ok(Vec::new()) };
    let previous: HashSet<String> = match previous {
        None => HashSet::new(),
        Some(prev) => {
            let mut stmt = conn.prepare("SELECT DISTINCT cve FROM findings WHERE scan_id = ?1 AND cve IS NOT NULL")?;
            stmt.query_map([prev], |r| r.get(0))?.collect::<Result<_, _>>()?
        }
    };
    let sql = format!(
        "SELECT f.cve,
                MAX({SEV_CASE}),
                COUNT(DISTINCT f.repository_name || '/' || f.image_hash),
                (SELECT COALESCE(SUM(f2.in_use_count), 0) FROM findings f2
                  WHERE f2.scan_id = ?1 AND f2.cve = f.cve AND f2.status = 'ACTIVE'),
                (SELECT string_agg(DISTINCT p.name || ' ' || COALESCE(p.version, ''), ',' ORDER BY p.name || ' ' || COALESCE(p.version, ''))
                   FROM findings f3 JOIN finding_packages p ON p.finding_id = f3.id
                  WHERE f3.scan_id = ?1 AND f3.cve = f.cve AND f3.status = 'ACTIVE'),
                MAX(f.inspector_score), MAX(f.epss_score),
                MAX(CASE WHEN f.exploit_available = 'YES' THEN 1 ELSE 0 END),
                MAX(CASE WHEN f.fix_available = 'YES' THEN 1 ELSE 0 END),
                MAX(f.last_in_use_at),
                t.status, t.note,
                MIN(f.title), MIN(f.description),
                string_agg(DISTINCT f.repository_name, ',' ORDER BY f.repository_name),
                COUNT(DISTINCT f.machine_id), string_agg(DISTINCT COALESCE(f.sources, 'inspector'), ',' ORDER BY COALESCE(f.sources, 'inspector')),
                string_agg(DISTINCT f.machine_id, ',' ORDER BY f.machine_id)
           FROM findings f
           LEFT JOIN triage t ON t.cve = f.cve
          WHERE f.scan_id = ?1 AND f.status = 'ACTIVE' AND f.cve IS NOT NULL
          GROUP BY f.cve, t.org_id, t.cve
          ORDER BY 2 DESC, f.cve"
    );
    let mut layers: HashMap<String, std::collections::BTreeSet<crate::layers::Layer>> = HashMap::new();
    for (cve, _, _, _, c) in package_layers(conn, current)? {
        layers.entry(cve).or_default().insert(c.value);
    }
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt
        .query_map([current], |r| {
            let cve: String = r.get(0)?;
            let packages: Option<String> = r.get(4)?;
            let repos: Option<String> = r.get(14)?;
            let machine_ids: Option<String> = r.get(17)?;
            Ok(CveRow {
                is_new: !previous.contains(&cve),
                cve,
                severity: sev_name(r.get(1)?),
                images: r.get(2)?,
                containers: r.get(3)?,
                machines: r.get(15)?,
                sources: source_list(r.get(16)?),
                packages: packages
                    .map(|p| {
                        let mut v: Vec<String> = p.split(',').map(|s| s.trim().to_owned()).collect();
                        v.sort();
                        v
                    })
                    .unwrap_or_default(),
                inspector_score: r.get(5)?,
                cvss: None,
                cvss_source: None,
                epss: r.get(6)?,
                epss_source: None,
                exploit: r.get::<_, i64>(7)? == 1,
                fix: r.get::<_, i64>(8)? == 1,
                last_in_use: r.get(9)?,
                triage_status: r.get(10)?,
                note: r.get(11)?,
                title: r.get(12)?,
                description: r.get(13)?,
                repos: repos.map(|s| s.split(',').map(str::to_owned).collect()).unwrap_or_default(),
                machine_ids: machine_ids.map(|s| s.split(',').map(str::to_owned).collect()).unwrap_or_default(),
                layers: Vec::new(),
                states: Vec::new(),
                risk: None,
                risk_asset: None,
                risk_site: None,
                importance_defaulted: false,
                exposure_defaulted: false,
                risk_closed: false,
                decisions: Vec::new(),
                risks: Vec::new(),
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;
    let mut states = occurrence_states(conn, current)?;
    let external = crate::scores::all(conn)?;
    let highest = crate::scores::highest(conn)?;
    let rows = rows
        .into_iter()
        .map(|mut row| {
            row.layers = match layers.get(&row.cve) {
                Some(set) => set.iter().map(|l| l.as_str().to_owned()).collect(),
                None => vec![crate::layers::Layer::Unknown.as_str().to_owned()],
            };
            (row.states, row.decisions) = states.remove(&row.cve).unwrap_or_default();
            let scores = external.get(&row.cve).map(Vec::as_slice).unwrap_or_default();
            let r = crate::scores::resolve(row.inspector_score, row.epss, scores, highest);
            (row.cvss, row.cvss_source, row.epss, row.epss_source) = (r.cvss, r.cvss_source, r.epss, r.epss_source);
            if highest {
                row.severity = raised(&row.severity, row.cvss);
            }
            row
        })
        .collect();
    Ok(rows)
}

#[derive(Clone, Debug, Serialize)]
pub struct DetailPackage {
    pub name: Option<String>,
    pub version: Option<String>,
    pub file_path: Option<String>,
    pub package_manager: Option<String>,
    pub fixed_in_version: Option<String>,
    pub remediation: Option<String>,
    pub layer: crate::layers::Classification,
    /// Images where this package sits at this path.
    pub found_on: Vec<FoundOn>,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize)]
pub struct FoundOn {
    pub repo: String,
    pub hash: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct DetailImage {
    pub repo: String,
    pub hash: String,
    pub tags: Vec<String>,
    pub in_use: i64,
    pub lambdas: Vec<String>,
    /// ECS containers running this image at scan time.
    pub containers: Vec<Container>,
    pub finding_arn: Option<String>,
    pub sources: Vec<String>,
    /// When a Defender source last read it (Defender findings only).
    pub read_at: Option<String>,
}

/// A Defender machine touched by a CVE, with its vulnerable software.
#[derive(Clone, Debug, Serialize)]
pub struct DetailMachine {
    pub id: String,
    pub name: String,
    pub os_platform: Option<String>,
    pub os_version: Option<String>,
    pub kind: Option<String>,
    pub group: Option<String>,
    pub last_seen: Option<String>,
    pub read_at: Option<String>,
    pub software: Vec<MachineSoftware>,
}

#[derive(Clone, Debug, Serialize)]
pub struct MachineSoftware {
    pub name: Option<String>,
    pub version: Option<String>,
    pub fixed: Option<String>,
    pub path: Option<String>,
}

/// One decision of the triage journal, for the treatment report.
#[derive(Clone, Debug)]
pub struct JournalEntry {
    pub cve: String,
    pub old_status: Option<String>,
    /// `None`: the decision was removed.
    pub new_status: Option<String>,
    pub note: Option<String>,
    pub changed_at: chrono::DateTime<chrono::Utc>,
    pub changed_by: Option<String>,
    /// Set when the decision was about this repository only.
    pub repository: Option<String>,
}

/// Decisions taken in `[from, to)`, in the order they were taken.
pub fn triage_journal(
    conn: &Connection,
    from: chrono::DateTime<chrono::Utc>,
    to: chrono::DateTime<chrono::Utc>,
) -> Result<Vec<JournalEntry>> {
    let mut stmt = conn.prepare(
        "SELECT cve, old_status, new_status, note, changed_at, changed_by, repository_name FROM triage_history
          ORDER BY id",
    )?;
    let rows = stmt.query_map([], |r| {
        Ok((
            r.get::<_, Option<String>>(0)?,
            r.get::<_, Option<String>>(1)?,
            r.get::<_, Option<String>>(2)?,
            r.get::<_, Option<String>>(3)?,
            r.get::<_, Option<String>>(4)?,
            r.get::<_, Option<String>>(5)?,
            r.get::<_, Option<String>>(6)?,
        ))
    })?;
    let mut out = Vec::new();
    for row in rows {
        let (cve, old_status, new_status, note, at, changed_by, repository) = row?;
        // Timestamps imported from 1.x may be written differently: compared once parsed.
        let (Some(cve), Some(changed_at)) = (cve, at.as_deref().and_then(crate::db::parse_ts)) else { continue };
        if changed_at >= from && changed_at < to {
            out.push(JournalEntry { cve, old_status, new_status, note, changed_at, changed_by, repository });
        }
    }
    out.sort_by_key(|e| e.changed_at);
    Ok(out)
}

#[derive(Clone, Debug, Serialize)]
pub struct HistoryEntry {
    pub old_status: Option<String>,
    pub new_status: Option<String>,
    pub note: Option<String>,
    pub changed_at: Option<String>,
    pub changed_by: Option<String>,
    /// Set when the decision was about this repository only.
    pub repository: Option<String>,
}

/// The images of one repository (or one Defender machine) touched by a CVE,
/// with their own decision.
#[derive(Clone, Debug, Serialize)]
pub struct Occurrence {
    /// Decision key: the repository, or `machine:<id>`.
    pub repository: String,
    /// `image` or `machine`.
    pub kind: &'static str,
    /// Repository, or machine name.
    pub label: String,
    pub images: i64,
    pub containers: i64,
    /// Own decision; `None` = the CVE's decision applies.
    pub status: Option<String>,
    pub note: Option<String>,
    pub changed_at: Option<String>,
    pub changed_by: Option<String>,
    /// Element of evaluation, effective values, origin and score (spec 023 FR-017); set by
    /// `risk::detail` for the card and the API only.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub risk: Option<crate::risk::OccurrenceRisk>,
}

#[derive(Clone, Debug, Serialize)]
pub struct CveDetail {
    pub cve: String,
    pub severity: String,
    pub title: Option<String>,
    pub description: Option<String>,
    pub exploit: bool,
    pub fix: bool,
    pub inspector_score: Option<f64>,
    pub epss_score: Option<f64>,
    /// CVSS and EPSS shown, with their source; `scores` lists every source.
    pub cvss: Option<f64>,
    pub cvss_source: Option<String>,
    pub epss: Option<f64>,
    pub epss_source: Option<String>,
    pub scores: Vec<crate::scores::SourceScore>,
    /// The highest CVSS of the sources is shown (admin option).
    pub cvss_highest: bool,
    pub images: Vec<DetailImage>,
    pub containers: i64,
    pub machines: Vec<DetailMachine>,
    pub sources: Vec<String>,
    pub occurrences: Vec<Occurrence>,
    pub packages: Vec<DetailPackage>,
    pub triage_status: Option<String>,
    pub note: Option<String>,
    pub history: Vec<HistoryEntry>,
    pub euvd_url: String,
    pub nvd_url: String,
    pub is_cve: bool,
    /// Risk score of the CVE (maximum of its open occurrences, else of all with
    /// `risk_closed`) and the occurrence that carries it (spec 023); set by `risk::detail`.
    pub risk: Option<f64>,
    pub risk_asset: Option<String>,
    pub risk_closed: bool,
}

/// `severity`, raised to the rating of `cvss` when that is higher.
fn raised(severity: &str, cvss: Option<f64>) -> String {
    match cvss.map(crate::scores::severity_of) {
        Some(other) if sev_rank(other) > sev_rank(severity) => other.to_owned(),
        _ => severity.to_owned(),
    }
}

pub fn euvd_url(cve: &str) -> String {
    format!(
        "https://euvd.enisa.europa.eu/vulnerability/{}",
        percent_encoding::utf8_percent_encode(cve, percent_encoding::NON_ALPHANUMERIC)
    )
}

/// Full card for one CVE of the current scan.
pub fn cve_detail(conn: &Connection, cve: &str) -> Result<Option<CveDetail>> {
    let Some(current) = current_scans(conn)?.0 else { return Ok(None) };
    let sql = format!(
        "SELECT MAX({SEV_CASE}), MAX(f.title), MAX(f.description),
                MAX(CASE WHEN f.exploit_available = 'YES' THEN 1 ELSE 0 END),
                MAX(CASE WHEN f.fix_available = 'YES' THEN 1 ELSE 0 END),
                MAX(f.inspector_score), MAX(f.epss_score), COALESCE(SUM(f.in_use_count), 0), COUNT(*),
                string_agg(DISTINCT COALESCE(f.sources, 'inspector'), ',' ORDER BY COALESCE(f.sources, 'inspector'))
           FROM findings f WHERE f.scan_id = ?1 AND f.status = 'ACTIVE' AND f.cve = ?2"
    );
    let head = conn.query_row(&sql, params![current, cve], |r| {
        Ok((
            r.get::<_, Option<i64>>(0)?,
            r.get::<_, Option<String>>(1)?,
            r.get::<_, Option<String>>(2)?,
            r.get::<_, Option<i64>>(3)?,
            r.get::<_, Option<i64>>(4)?,
            r.get::<_, Option<f64>>(5)?,
            r.get::<_, Option<f64>>(6)?,
            r.get::<_, i64>(7)?,
            r.get::<_, i64>(8)?,
            r.get::<_, Option<String>>(9)?,
        ))
    })?;
    if head.8 == 0 {
        return Ok(None);
    }

    let mut stmt = conn.prepare(
        "SELECT repository_name, image_hash, MAX(image_tags), MAX(COALESCE(in_use_count, 0)), MIN(finding_arn),
                MAX(lambda_functions), string_agg(DISTINCT COALESCE(sources, 'inspector'), ',' ORDER BY COALESCE(sources, 'inspector')), MIN(read_at)
           FROM findings WHERE scan_id = ?1 AND status = 'ACTIVE' AND cve = ?2
                          AND repository_name IS NOT NULL AND image_hash IS NOT NULL
          GROUP BY repository_name, image_hash ORDER BY repository_name, image_hash",
    )?;
    let images = stmt
        .query_map(params![current, cve], |r| {
            Ok(DetailImage {
                repo: r.get(0)?,
                hash: r.get(1)?,
                tags: tags(r.get(2)?),
                in_use: r.get(3)?,
                lambdas: lambdas(r.get(5)?),
                containers: Vec::new(),
                finding_arn: r.get(4)?,
                sources: source_list(r.get(6)?),
                read_at: r.get(7)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;
    let mut by_hash = containers(conn, current)?;
    let mut images = images;
    for image in &mut images {
        image.containers = by_hash.remove(&image.hash).unwrap_or_default();
    }

    let sql = format!(
        "SELECT {OCCURRENCE} AS occ, COUNT(DISTINCT f.image_hash), COALESCE(SUM(f.in_use_count), 0),
                o.status, o.note, o.changed_at, o.changed_by, MAX(m.name), MAX(f.machine_id)
           FROM findings f
           LEFT JOIN occurrence_triage o ON o.cve = f.cve AND o.repository_name = {OCCURRENCE}
           LEFT JOIN defender_machines m ON m.id = f.machine_id
          WHERE f.scan_id = ?1 AND f.status = 'ACTIVE' AND f.cve = ?2 AND {OCCURRENCE} IS NOT NULL
          GROUP BY occ, o.org_id, o.cve, o.repository_name ORDER BY MAX(f.machine_id) IS NOT NULL, occ"
    );
    let mut stmt = conn.prepare(&sql)?;
    let occurrences = stmt
        .query_map(params![current, cve], |r| {
            let key: String = r.get(0)?;
            let machine: Option<String> = r.get(8)?;
            let name: Option<String> = r.get(7)?;
            Ok(Occurrence {
                kind: if machine.is_some() { "machine" } else { "image" },
                label: name.or(machine).unwrap_or_else(|| key.clone()),
                repository: key,
                images: r.get(1)?,
                containers: r.get(2)?,
                status: r.get(3)?,
                note: r.get(4)?,
                changed_at: r.get(5)?,
                changed_by: r.get(6)?,
                risk: None,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;

    let mut stmt = conn.prepare(
        "SELECT f.machine_id, COALESCE(m.name, f.machine_id), m.os_platform, m.os_version, m.kind, m.rbac_group,
                m.last_seen, f.read_at, p.name, p.version, p.fixed_in_version, p.file_path
           FROM findings f
           LEFT JOIN defender_machines m ON m.id = f.machine_id
           LEFT JOIN finding_packages p ON p.finding_id = f.id
          WHERE f.scan_id = ?1 AND f.status = 'ACTIVE' AND f.cve = ?2 AND f.machine_id IS NOT NULL
          ORDER BY 2, f.machine_id, p.name",
    )?;
    let mut machines: Vec<DetailMachine> = Vec::new();
    let rows = stmt.query_map(params![current, cve], |r| {
        Ok((
            DetailMachine {
                id: r.get(0)?,
                name: r.get(1)?,
                os_platform: r.get(2)?,
                os_version: r.get(3)?,
                kind: r.get(4)?,
                group: r.get(5)?,
                last_seen: r.get(6)?,
                read_at: r.get(7)?,
                software: Vec::new(),
            },
            MachineSoftware { name: r.get(8)?, version: r.get(9)?, fixed: r.get(10)?, path: r.get(11)? },
        ))
    })?;
    for row in rows {
        let (machine, software) = row?;
        if machines.last().is_none_or(|m| m.id != machine.id) {
            machines.push(machine);
        }
        if software.name.is_some()
            && let Some(m) = machines.last_mut()
        {
            m.software.push(software);
        }
    }

    let mut stmt = conn.prepare(
        "SELECT p.name, p.version, p.file_path, p.package_manager, p.fixed_in_version, p.remediation,
                f.repository_name, f.image_hash, p.source_layer_hash
           FROM findings f JOIN finding_packages p ON p.finding_id = f.id
          WHERE f.scan_id = ?1 AND f.status = 'ACTIVE' AND f.cve = ?2
          ORDER BY p.name IS NULL, p.name, p.version, p.file_path IS NULL, p.file_path, f.repository_name",
    )?;
    let ctx = crate::layers::Context::load(conn)?;
    let rows = stmt
        .query_map(params![current, cve], |r| {
            let (repo, hash, layer): (Option<String>, Option<String>, Option<String>) =
                (r.get(6)?, r.get(7)?, r.get(8)?);
            let manager: Option<String> = r.get(3)?;
            let path: Option<String> = r.get(2)?;
            let layer = crate::layers::classify(
                &ctx,
                repo.as_deref(),
                hash.as_deref(),
                manager.as_deref(),
                path.as_deref(),
                layer.as_deref(),
            );
            let found = repo.zip(hash).map(|(repo, hash)| FoundOn { repo, hash });
            Ok((
                DetailPackage {
                    name: r.get(0)?,
                    version: r.get(1)?,
                    file_path: path,
                    package_manager: manager,
                    fixed_in_version: r.get(4)?,
                    remediation: r.get(5)?,
                    layer,
                    found_on: Vec::new(),
                },
                found,
            ))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    // One line per package and path, with every image it was found on.
    let mut packages: Vec<DetailPackage> = Vec::new();
    let mut index = HashMap::new();
    for (package, found) in rows {
        let key = (package.name.clone(), package.version.clone(), package.file_path.clone());
        let i = *index.entry(key).or_insert_with(|| {
            packages.push(package);
            packages.len() - 1
        });
        if let Some(found) = found
            && !packages[i].found_on.contains(&found)
        {
            packages[i].found_on.push(found);
        }
    }

    let triage = conn
        .query_row("SELECT status, note FROM triage WHERE cve = ?1", [cve], |r| {
            Ok((r.get::<_, Option<String>>(0)?, r.get::<_, Option<String>>(1)?))
        })
        .optional()?;
    let mut stmt = conn.prepare(
        "SELECT old_status, new_status, note, changed_at, changed_by, repository_name FROM triage_history
          WHERE cve = ?1 ORDER BY id DESC LIMIT 50",
    )?;
    let history = stmt
        .query_map([cve], |r| {
            Ok(HistoryEntry {
                old_status: r.get(0)?,
                new_status: r.get(1)?,
                note: r.get(2)?,
                changed_at: r.get(3)?,
                changed_by: r.get(4)?,
                repository: r.get(5)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;

    let is_cve = cve.starts_with("CVE-");
    let external = crate::scores::of(conn, cve)?;
    let highest = crate::scores::highest(conn)?;
    let resolved = crate::scores::resolve(head.5, head.6, &external, highest);
    let mut scores =
        vec![crate::scores::SourceScore { cvss: head.5, epss: head.6, ..crate::scores::SourceScore::aws() }];
    scores.extend(external);
    let severity = sev_name(head.0.unwrap_or(0));
    Ok(Some(CveDetail {
        cve: cve.to_owned(),
        severity: if highest { raised(&severity, resolved.cvss) } else { severity },
        cvss: resolved.cvss,
        cvss_source: resolved.cvss_source,
        epss: resolved.epss,
        epss_source: resolved.epss_source,
        scores,
        cvss_highest: highest,
        title: head.1,
        description: head.2,
        exploit: head.3 == Some(1),
        fix: head.4 == Some(1),
        inspector_score: head.5,
        epss_score: head.6,
        images,
        containers: head.7,
        machines,
        sources: source_list(head.9),
        occurrences,
        packages,
        triage_status: triage.as_ref().and_then(|t| t.0.clone()),
        note: triage.and_then(|t| t.1),
        history,
        euvd_url: euvd_url(cve),
        nvd_url: format!(
            "https://nvd.nist.gov/vuln/detail/{}",
            percent_encoding::utf8_percent_encode(cve, percent_encoding::NON_ALPHANUMERIC)
        ),
        is_cve,
        risk: None,
        risk_asset: None,
        risk_closed: false,
    }))
}

#[derive(Clone, Debug, Serialize)]
pub struct ImageRow {
    pub repo: String,
    pub hash: String,
    pub tags: Vec<String>,
    pub in_use: i64,
    pub lambdas: Vec<String>,
    /// ECS containers running this image at scan time.
    pub containers: Vec<Container>,
    pub last_in_use: Option<String>,
    pub cve_count: i64,
    pub sev_max: String,
    pub artefact_count: i64,
    /// Distinct CVEs per severity, in [`SEVERITIES`] order.
    pub sev_counts: [i64; 5],
    /// Distinct CVEs per layer and severity (worst severity of the CVE).
    pub layer_counts: std::collections::BTreeMap<String, [i64; 5]>,
}

pub fn image_rows(conn: &Connection) -> Result<Vec<ImageRow>> {
    let Some(current) = current_scans(conn)?.0 else { return Ok(Vec::new()) };
    let sql = format!(
        "SELECT f.repository_name, f.image_hash, MAX(f.image_tags), MAX(COALESCE(f.in_use_count, 0)),
                MAX(f.last_in_use_at), COUNT(DISTINCT f.cve), MAX({SEV_CASE}), MAX(f.lambda_functions)
           FROM findings f
          WHERE f.scan_id = ?1 AND f.status = 'ACTIVE'
            AND f.repository_name IS NOT NULL AND f.image_hash IS NOT NULL
          GROUP BY f.repository_name, f.image_hash
          ORDER BY f.repository_name, f.image_hash"
    );
    let mut stmt = conn.prepare(&sql)?;
    let mut rows = stmt
        .query_map([current], |r| {
            Ok(ImageRow {
                repo: r.get(0)?,
                hash: r.get(1)?,
                tags: tags(r.get(2)?),
                in_use: r.get(3)?,
                lambdas: lambdas(r.get(7)?),
                containers: Vec::new(),
                last_in_use: r.get(4)?,
                cve_count: r.get(5)?,
                sev_max: sev_name(r.get(6)?),
                artefact_count: 0,
                sev_counts: [0; 5],
                layer_counts: Default::default(),
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;

    // Worst severity per (image, CVE), then counted per bucket.
    let sql = format!(
        "SELECT f.repository_name, f.image_hash, f.cve, MAX({SEV_CASE}) FROM findings f
          WHERE f.scan_id = ?1 AND f.status = 'ACTIVE' AND f.repository_name IS NOT NULL
            AND f.image_hash IS NOT NULL
          GROUP BY f.repository_name, f.image_hash, f.cve"
    );
    let mut by_hash = containers(conn, current)?;
    for row in &mut rows {
        row.containers = by_hash.remove(&row.hash).unwrap_or_default();
    }
    let mut counts: HashMap<(String, String), [i64; 5]> = HashMap::new();
    let mut stmt = conn.prepare(&sql)?;
    for item in
        stmt.query_map([current], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, i64>(3)?)))?
    {
        let (repo, hash, rank) = item?;
        let bucket = 4 - rank.clamp(0, 4) as usize;
        counts.entry((repo, hash)).or_insert([0; 5])[bucket] += 1;
    }

    // artefact_count needs artefact_of (leftmost jar/war/ear), computed here.
    let mut artefacts: HashMap<(String, String), HashSet<String>> = HashMap::new();
    let mut stmt = conn.prepare(
        "SELECT f.repository_name, f.image_hash, p.file_path, p.name
           FROM findings f LEFT JOIN finding_packages p ON p.finding_id = f.id
          WHERE f.scan_id = ?1 AND f.status = 'ACTIVE'
            AND f.repository_name IS NOT NULL AND f.image_hash IS NOT NULL",
    )?;
    for item in stmt.query_map([current], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, Option<String>>(2)?,
            r.get::<_, Option<String>>(3)?,
        ))
    })? {
        let (repo, hash, path, name) = item?;
        if let Some(a) = artefact_of(path.as_deref(), name.as_deref()) {
            artefacts.entry((repo, hash)).or_default().insert(a);
        }
    }
    // Per layer: the worst severity of each CVE within that layer.
    let mut worst: HashMap<(String, String, crate::layers::Layer, String), i64> = HashMap::new();
    for (cve, repo, hash, rank, c) in package_layers(conn, current)? {
        if let (Some(repo), Some(hash)) = (repo, hash) {
            let e = worst.entry((repo, hash, c.value, cve)).or_insert(rank);
            *e = (*e).max(rank);
        }
    }
    let mut layer_counts: HashMap<(String, String), std::collections::BTreeMap<String, [i64; 5]>> = HashMap::new();
    for ((repo, hash, layer, _), rank) in worst {
        let bucket = 4 - rank.clamp(0, 4) as usize;
        layer_counts.entry((repo, hash)).or_default().entry(layer.as_str().to_owned()).or_insert([0; 5])[bucket] += 1;
    }
    for row in &mut rows {
        let key = (row.repo.clone(), row.hash.clone());
        row.artefact_count = artefacts.get(&key).map_or(0, |s| s.len() as i64);
        row.sev_counts = counts.get(&key).copied().unwrap_or([0; 5]);
        row.layer_counts = layer_counts.remove(&key).unwrap_or_default();
    }
    Ok(rows)
}

#[derive(Clone, Debug, Serialize)]
pub struct ArtefactCve {
    pub cve: String,
    pub severity: String,
    pub paths: Vec<Option<String>>,
    pub triage_status: Option<String>,
    pub note: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct ArtefactGroup {
    pub artefact: Option<String>,
    pub packages: Vec<(Option<String>, Option<String>)>,
    pub cves: Vec<ArtefactCve>,
    pub worst: String,
}

/// CVEs of one image grouped by carrying artefact, worst group first.
pub fn image_detail(conn: &Connection, repo: &str, hash: &str) -> Result<Vec<ArtefactGroup>> {
    let Some(current) = current_scans(conn)?.0 else { return Ok(Vec::new()) };
    let mut stmt = conn.prepare(
        "SELECT f.cve, f.severity, p.file_path, p.name, p.version, t.status, t.note
           FROM findings f
           LEFT JOIN finding_packages p ON p.finding_id = f.id
           LEFT JOIN triage t ON t.cve = f.cve
          WHERE f.scan_id = ?1 AND f.status = 'ACTIVE' AND f.repository_name = ?2 AND f.image_hash = ?3
            AND f.cve IS NOT NULL
          ORDER BY p.file_path, f.cve, p.name",
    )?;
    type Key = Option<String>;
    let mut grouped: BTreeMap<(bool, Key), BTreeMap<String, ArtefactCve>> = BTreeMap::new();
    type Versions = BTreeSet<(Option<String>, Option<String>)>;
    let mut packages: HashMap<Key, Versions> = HashMap::new();
    for item in stmt.query_map(params![current, repo, hash], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, Option<String>>(1)?,
            r.get::<_, Option<String>>(2)?,
            r.get::<_, Option<String>>(3)?,
            r.get::<_, Option<String>>(4)?,
            r.get::<_, Option<String>>(5)?,
            r.get::<_, Option<String>>(6)?,
        ))
    })? {
        let (cve, severity, path, name, version, triage, note) = item?;
        let artefact = artefact_of(path.as_deref(), name.as_deref());
        if name.is_some() || version.is_some() {
            packages.entry(artefact.clone()).or_default().insert((name, version));
        }
        let entry =
            grouped.entry((artefact.is_none(), artefact)).or_default().entry(cve.clone()).or_insert_with(|| {
                ArtefactCve {
                    cve,
                    severity: severity.clone().unwrap_or_else(|| "UNTRIAGED".into()),
                    paths: Vec::new(),
                    triage_status: triage,
                    note,
                }
            });
        if !entry.paths.contains(&path) {
            entry.paths.push(path);
        }
    }
    let mut groups: Vec<ArtefactGroup> = grouped
        .into_iter()
        .map(|((_, artefact), cves)| {
            let mut cves: Vec<ArtefactCve> = cves.into_values().collect();
            cves.sort_by(|a, b| sev_rank(&b.severity).cmp(&sev_rank(&a.severity)).then(a.cve.cmp(&b.cve)));
            for c in &mut cves {
                c.paths.sort_by(|a, b| (a.is_none(), a).cmp(&(b.is_none(), b)));
            }
            let worst = cves.first().map(|c| c.severity.clone()).unwrap_or_else(|| "UNTRIAGED".into());
            ArtefactGroup {
                packages: packages.remove(&artefact).map(|s| s.into_iter().collect()).unwrap_or_default(),
                artefact,
                cves,
                worst,
            }
        })
        .collect();
    groups.sort_by(|a, b| {
        sev_rank(&b.worst)
            .cmp(&sev_rank(&a.worst))
            .then(b.cves.len().cmp(&a.cves.len()))
            .then((a.artefact.is_none(), &a.artefact).cmp(&(b.artefact.is_none(), &b.artefact)))
    });
    Ok(groups)
}

#[derive(Clone, Debug, Serialize)]
pub struct PathRow {
    pub repo: Option<String>,
    pub tags: Vec<String>,
    pub file_path: Option<String>,
    pub package: Option<String>,
    pub version: Option<String>,
    pub package_manager: Option<String>,
    pub cve: String,
    pub severity: String,
    pub fixed_in: Option<String>,
    pub triage_status: Option<String>,
}

pub fn path_rows(conn: &Connection) -> Result<Vec<PathRow>> {
    let Some(current) = current_scans(conn)?.0 else { return Ok(Vec::new()) };
    let mut stmt = conn.prepare(
        "SELECT f.repository_name, f.image_tags, p.file_path, p.name, p.version, p.package_manager,
                f.cve, f.severity, p.fixed_in_version, t.status
           FROM findings f
           JOIN finding_packages p ON p.finding_id = f.id
           LEFT JOIN triage t ON t.cve = f.cve
          WHERE f.scan_id = ?1 AND f.status = 'ACTIVE' AND f.cve IS NOT NULL
          ORDER BY (p.file_path IS NULL), p.file_path, f.cve, p.name",
    )?;
    let rows = stmt
        .query_map([current], |r| {
            Ok(PathRow {
                repo: r.get(0)?,
                tags: tags(r.get(1)?),
                file_path: r.get(2)?,
                package: r.get(3)?,
                version: r.get(4)?,
                package_manager: r.get(5)?,
                cve: r.get(6)?,
                severity: r.get::<_, Option<String>>(7)?.unwrap_or_else(|| "UNTRIAGED".into()),
                fixed_in: r.get(8)?,
                triage_status: r.get(9)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

#[derive(Clone, Debug, Serialize)]
pub struct ScanRow {
    pub id: i64,
    pub started_at: Option<String>,
    pub finished_at: Option<String>,
    pub status: String,
    pub error: Option<String>,
    pub findings_count: Option<i64>,
    pub cve_count: Option<i64>,
    pub credentials: Option<String>,
    pub region: Option<String>,
    pub scope: Option<String>,
    pub warning: Option<String>,
}

pub fn scan_history(conn: &Connection, limit: i64) -> Result<Vec<ScanRow>> {
    let mut stmt = conn.prepare(
        "SELECT id, started_at, finished_at, status, error, findings_count, cve_count, credentials,
                region, scope, warning
           FROM scans ORDER BY started_at DESC, id DESC LIMIT ?1",
    )?;
    let rows = stmt
        .query_map([limit], |r| {
            Ok(ScanRow {
                id: r.get(0)?,
                started_at: r.get(1)?,
                finished_at: r.get(2)?,
                status: r.get::<_, Option<String>>(3)?.unwrap_or_default(),
                error: r.get(4)?,
                findings_count: r.get(5)?,
                cve_count: r.get(6)?,
                credentials: r.get(7)?,
                region: r.get(8)?,
                scope: r.get(9)?,
                warning: r.get(10)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

#[derive(Clone, Debug, Serialize)]
pub struct DiffCve {
    pub cve: String,
    pub severity: String,
    pub triage_status: Option<String>,
    /// Gone only because its machines left the Defender review scope.
    pub out_of_scope: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct UsageChange {
    pub repo: String,
    pub hash: String,
    pub old: Option<i64>,
    pub new: Option<i64>,
    pub delta: i64,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct Diff {
    pub available: bool,
    pub new: Vec<DiffCve>,
    pub gone: Vec<DiffCve>,
    pub usage: Vec<UsageChange>,
}

fn diff_side(conn: &Connection, scan: i64, other: i64) -> Result<Vec<DiffCve>> {
    let sql = format!(
        "SELECT f.cve, MAX({SEV_CASE}), t.status
           FROM findings f LEFT JOIN triage t ON t.cve = f.cve
          WHERE f.scan_id = ?1 AND f.status = 'ACTIVE' AND f.cve IS NOT NULL
            AND NOT EXISTS (SELECT 1 FROM findings o WHERE o.scan_id = ?2 AND o.status = 'ACTIVE' AND o.cve = f.cve)
          GROUP BY f.cve, t.org_id, t.cve ORDER BY 2 DESC, f.cve"
    );
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt
        .query_map(params![scan, other], |r| {
            Ok(DiffCve { cve: r.get(0)?, severity: sev_name(r.get(1)?), triage_status: r.get(2)?, out_of_scope: false })
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

fn usage(conn: &Connection, scan: i64) -> Result<BTreeMap<(String, String), i64>> {
    let mut stmt = conn.prepare(
        "SELECT repository_name, image_hash, COALESCE(MAX(in_use_count), 0) FROM findings
          WHERE scan_id = ?1 AND status = 'ACTIVE' AND repository_name IS NOT NULL AND image_hash IS NOT NULL
          GROUP BY repository_name, image_hash",
    )?;
    let map = stmt.query_map([scan], |r| Ok(((r.get(0)?, r.get(1)?), r.get(2)?)))?.collect::<Result<_, _>>()?;
    Ok(map)
}

/// CVE arrivals/departures and per-image usage changes between the two
/// latest success scans.
pub fn diff(conn: &Connection) -> Result<Diff> {
    let (Some(latest), Some(previous)) = current_scans(conn)? else { return Ok(Diff::default()) };
    let old = usage(conn, previous)?;
    let new = usage(conn, latest)?;
    let keys: BTreeSet<_> = old.keys().chain(new.keys()).cloned().collect();
    let usage = keys
        .into_iter()
        .filter_map(|key| {
            let o = old.get(&key).copied();
            let n = new.get(&key).copied();
            let delta = n.unwrap_or(0) - o.unwrap_or(0);
            if o.is_some() && n.is_some() && delta == 0 {
                return None;
            }
            Some(UsageChange { repo: key.0, hash: key.1, old: o, new: n, delta })
        })
        .collect();
    let mut gone = diff_side(conn, previous, latest)?;
    // Gone CVEs whose every occurrence was a machine now out of the review scope.
    let mut stmt = conn.prepare(
        "SELECT f.cve, MIN(CASE WHEN f.machine_id IS NOT NULL AND m.in_scope = 0 THEN 1 ELSE 0 END)
           FROM findings f LEFT JOIN defender_machines m ON m.id = f.machine_id
          WHERE f.scan_id = ?1 AND f.status = 'ACTIVE' AND f.cve IS NOT NULL
          GROUP BY f.cve",
    )?;
    let out: HashSet<String> = stmt
        .query_map([previous], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))?
        .filter_map(|r| r.ok().filter(|(_, o)| *o == 1).map(|(c, _)| c))
        .collect();
    for g in &mut gone {
        g.out_of_scope = out.contains(&g.cve);
    }
    Ok(Diff { available: true, new: diff_side(conn, latest, previous)?, gone, usage })
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct Summary {
    pub cves: usize,
    pub by_severity: [usize; 5],
    pub debt: usize,
    pub debt_by_severity: [usize; 5],
    pub new: usize,
    pub exploitable: usize,
    pub images: usize,
    pub containers: i64,
    pub triaged: usize,
}

pub fn summary(rows: &[CveRow], images: &[ImageRow]) -> Summary {
    let mut s = Summary { cves: rows.len(), images: images.len(), ..Default::default() };
    for row in rows {
        let bucket = 4 - sev_rank(&row.severity) as usize;
        s.by_severity[bucket] += 1;
        if row.in_debt() {
            s.debt += 1;
            s.debt_by_severity[bucket] += 1;
        } else {
            s.triaged += 1;
        }
        if row.is_new {
            s.new += 1;
        }
        if row.exploit {
            s.exploitable += 1;
        }
    }
    s.containers = images.iter().map(|i| i.in_use).sum();
    s
}

#[derive(Clone, Debug, Serialize)]
pub struct TriageRecord {
    pub cve: String,
    /// Empty for a CVE-wide decision, else the repository it is limited to.
    pub repository: String,
    pub status: String,
    pub note: String,
    pub decided_at: String,
    pub changed_at: String,
    pub changed_by: String,
}

pub fn triage_rows(conn: &Connection) -> Result<Vec<TriageRecord>> {
    let mut stmt = conn.prepare(
        "SELECT cve, '', status, COALESCE(note, ''), COALESCE(decided_at, ''), COALESCE(changed_at, ''),
                COALESCE(changed_by, '') FROM triage
         UNION ALL
         SELECT cve, repository_name, status, COALESCE(note, ''), changed_at, changed_at, changed_by
           FROM occurrence_triage
         ORDER BY 1, 2",
    )?;
    let rows = stmt
        .query_map([], |r| {
            Ok(TriageRecord {
                cve: r.get(0)?,
                repository: r.get(1)?,
                status: r.get(2)?,
                note: r.get(3)?,
                decided_at: r.get(4)?,
                changed_at: r.get(5)?,
                changed_by: r.get(6)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

pub const TRIAGE_STATUSES: [&str; 5] = ["to_mitigate", "mitigated", "false_positive", "not_exploitable", "accepted"];

/// Upsert a decision and journal it, under one write transaction.
pub fn decide(conn: &mut Connection, cve: &str, status: &str, note: &str, user: &str) -> Result<TriageRecord> {
    let now = crate::db::now();
    let tx = conn.transaction_with_behavior(crate::db::sql::TransactionBehavior::Immediate)?;
    let decided_at = set_decision(&tx, cve, status, note, user, &now)?;
    tx.commit()?;
    Ok(TriageRecord {
        cve: cve.to_owned(),
        repository: String::new(),
        status: status.to_owned(),
        note: note.to_owned(),
        decided_at,
        changed_at: now,
        changed_by: user.to_owned(),
    })
}

/// Upsert the CVE-wide decision and journal it; returns when it was first decided.
fn set_decision(tx: &Connection, cve: &str, status: &str, note: &str, user: &str, now: &str) -> Result<String> {
    let prior: Option<(Option<String>, Option<String>)> = tx
        .query_row("SELECT status, decided_at FROM triage WHERE cve = ?1", [cve], |r| Ok((r.get(0)?, r.get(1)?)))
        .optional()?;
    let decided_at = match &prior {
        None => {
            tx.execute(
                "INSERT INTO triage (cve, status, note, decided_at, changed_at, changed_by) VALUES (?1, ?2, ?3, ?4, ?4, ?5)",
                params![cve, status, note, now, user],
            )?;
            now.to_owned()
        }
        Some((_, decided)) => {
            tx.execute(
                "UPDATE triage SET status = ?2, note = ?3, changed_at = ?4, changed_by = ?5 WHERE cve = ?1",
                params![cve, status, note, now, user],
            )?;
            decided.clone().unwrap_or_else(|| now.to_owned())
        }
    };
    tx.execute(
        "INSERT INTO triage_history (cve, old_status, new_status, note, changed_at, changed_by)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![cve, prior.and_then(|p| p.0), status, note, now, user],
    )?;
    Ok(decided_at)
}

/// Remove a decision (the CVE returns to debt); the removal is journaled.
pub fn undecide(conn: &mut Connection, cve: &str, user: &str) -> Result<bool> {
    let tx = conn.transaction_with_behavior(crate::db::sql::TransactionBehavior::Immediate)?;
    let old: Option<Option<String>> =
        tx.query_row("SELECT status FROM triage WHERE cve = ?1", [cve], |r| r.get(0)).optional()?;
    let Some(old) = old else { return Ok(false) };
    tx.execute("DELETE FROM triage WHERE cve = ?1", [cve])?;
    tx.execute(
        "INSERT INTO triage_history (cve, old_status, new_status, note, changed_at, changed_by)
         VALUES (?1, ?2, NULL, 'décision retirée', ?3, ?4)",
        params![cve, old, crate::db::now(), user],
    )?;
    tx.commit()?;
    Ok(true)
}

/// What `decide_occurrences` changed.
#[derive(Debug, Default, PartialEq, Serialize)]
pub struct OccurrenceOutcome {
    /// Repositories whose decision changed.
    pub changed: usize,
    /// Status the CVE took because every repository now has it.
    pub cve_status: Option<String>,
}

/// Set (`Some`) or remove (`None`: the CVE's decision applies again) the
/// decision of some repositories for one CVE, journaled per repository.
/// Repositories without the CVE in the current scan, and unchanged decisions,
/// are skipped. When every repository of the CVE ends with the same status,
/// the CVE takes that status too.
pub fn decide_occurrences(
    conn: &mut Connection,
    cve: &str,
    repositories: &[String],
    status: Option<&str>,
    note: &str,
    user: &str,
) -> Result<OccurrenceOutcome> {
    let Some(current) = current_scans(conn)?.0 else { return Ok(OccurrenceOutcome::default()) };
    let now = crate::db::now();
    let tx = conn.transaction_with_behavior(crate::db::sql::TransactionBehavior::Immediate)?;
    let known: HashSet<String> = {
        let mut stmt = tx.prepare(&format!(
            "SELECT DISTINCT {OCCURRENCE} FROM findings f
              WHERE f.scan_id = ?1 AND f.status = 'ACTIVE' AND f.cve = ?2 AND {OCCURRENCE} IS NOT NULL"
        ))?;
        stmt.query_map(params![current, cve], |r| r.get(0))?.collect::<Result<_, _>>()?
    };
    let wanted: BTreeSet<&String> = repositories.iter().filter(|r| known.contains(*r)).collect();
    let mut changed = 0;
    for repo in wanted {
        let prior: Option<(String, Option<String>)> = tx
            .query_row(
                "SELECT status, note FROM occurrence_triage WHERE cve = ?1 AND repository_name = ?2",
                params![cve, repo],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        match status {
            Some(status) => {
                if prior.as_ref().is_some_and(|(s, n)| s == status && n.as_deref().unwrap_or("") == note) {
                    continue;
                }
                tx.execute(
                    "INSERT INTO occurrence_triage (cve, repository_name, status, note, changed_at, changed_by)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                     ON CONFLICT(org_id, cve, repository_name) DO UPDATE SET
                       status = excluded.status, note = excluded.note,
                       changed_at = excluded.changed_at, changed_by = excluded.changed_by",
                    params![cve, repo, status, note, now, user],
                )?;
                tx.execute(
                    "INSERT INTO triage_history (cve, old_status, new_status, note, changed_at, changed_by, repository_name)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                    params![cve, prior.map(|p| p.0), status, note, now, user, repo],
                )?;
            }
            None => {
                let Some((old, _)) = prior else { continue };
                tx.execute(
                    "DELETE FROM occurrence_triage WHERE cve = ?1 AND repository_name = ?2",
                    params![cve, repo],
                )?;
                tx.execute(
                    "INSERT INTO triage_history (cve, old_status, new_status, note, changed_at, changed_by, repository_name)
                     VALUES (?1, ?2, NULL, 'décision de la CVE rétablie', ?3, ?4, ?5)",
                    params![cve, old, now, user, repo],
                )?;
            }
        }
        changed += 1;
    }
    let cve_status = if changed > 0 { unanimous(&tx, cve, &known, user, &now)? } else { None };
    tx.commit()?;
    Ok(OccurrenceOutcome { changed, cve_status })
}

/// Give the CVE the status all its repositories share, if it has another one.
fn unanimous(
    tx: &Connection,
    cve: &str,
    repositories: &HashSet<String>,
    user: &str,
    now: &str,
) -> Result<Option<String>> {
    let mut statuses = BTreeSet::new();
    for repo in repositories {
        let status: Option<String> = tx
            .query_row(
                "SELECT status FROM occurrence_triage WHERE cve = ?1 AND repository_name = ?2",
                params![cve, repo],
                |r| r.get(0),
            )
            .optional()?;
        let Some(status) = status else { return Ok(None) };
        statuses.insert(status);
    }
    let Some(status) = statuses.pop_first().filter(|_| statuses.is_empty()) else { return Ok(None) };
    let current: Option<String> =
        tx.query_row("SELECT status FROM triage WHERE cve = ?1", [cve], |r| r.get(0)).optional()?;
    if current.as_deref() == Some(status.as_str()) {
        return Ok(None);
    }
    set_decision(tx, cve, &status, "statut commun à toutes les occurrences", user, now)?;
    Ok(Some(status))
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::aws::Origin;
    use crate::db;
    use crate::scan::{Completed, store_success};
    use crate::transform::{RawFinding, RawPackage, collect_rows};

    pub fn finding(cve: &str, sev: &str, repo: &str, hash: &str, in_use: i64, path: Option<&str>) -> RawFinding {
        RawFinding {
            vulnerability_id: Some(cve.into()),
            severity: Some(sev.into()),
            status: Some("ACTIVE".into()),
            title: Some(format!("{cve} - pkg")),
            description: Some("desc".into()),
            exploit_available: Some("NO".into()),
            fix_available: Some("YES".into()),
            repository_name: Some(repo.into()),
            image_hash: Some(hash.into()),
            image_tags: Some(vec!["v1".into()]),
            in_use_count: Some(in_use),
            resource_arn: Some(format!("arn:{repo}:{hash}")),
            packages: vec![RawPackage {
                name: Some("pkg".into()),
                version: Some("1.0".into()),
                file_path: path.map(Into::into),
                package_manager: Some("JAVA".into()),
                ..Default::default()
            }],
            ..Default::default()
        }
    }

    pub fn seed_scan(conn: &mut Connection, findings: Vec<RawFinding>) -> i64 {
        seed_scan_in(conn, findings, "eu-west-3", "in_use")
    }

    pub fn seed_scan_in(conn: &mut Connection, findings: Vec<RawFinding>, region: &str, scope: &str) -> i64 {
        conn.execute(
            "INSERT INTO scans (status, started_at, region, scope) VALUES ('running', ?1, ?2, ?3)",
            params![db::now(), region, scope],
        )
        .unwrap();
        let id = conn.last_insert_rowid().unwrap();
        let done =
            Completed { origin: Origin::Ambient, rows: collect_rows(findings), warning: None, containers: Vec::new() };
        store_success(conn, id, done).unwrap();
        id
    }

    #[test]
    fn previous_scan_matches_region_and_scope() {
        let pool = db::test_pool();
        let mut conn = pool.get().unwrap();
        let f = || vec![finding("CVE-1", "HIGH", "r1", "h1", 1, None)];
        let a = seed_scan_in(&mut conn, f(), "eu-west-3", "in_use");
        let _other_region = seed_scan_in(&mut conn, f(), "eu-west-1", "in_use");
        let _other_scope = seed_scan_in(&mut conn, f(), "eu-west-3", "all");
        let d = seed_scan_in(&mut conn, f(), "eu-west-3", "in_use");
        assert_eq!(current_scans(&conn).unwrap(), (Some(d), Some(a)));
        assert!(cve_rows(&conn).unwrap().iter().all(|r| !r.is_new));
    }

    #[test]
    fn aggregates_and_new_badge() {
        let pool = db::test_pool();
        let mut conn = pool.get().unwrap();
        seed_scan(&mut conn, vec![finding("CVE-1", "HIGH", "r1", "h1", 2, Some("/app/a.jar"))]);
        let mut suppressed = finding("CVE-9", "CRITICAL", "r1", "h1", 2, None);
        suppressed.status = Some("SUPPRESSED".into());
        seed_scan(
            &mut conn,
            vec![
                finding("CVE-1", "HIGH", "r1", "h1", 2, Some("/app/a.jar")),
                finding("CVE-1", "CRITICAL", "r2", "h2", 3, Some("/x/portal.war/WEB-INF/lib/b.jar")),
                finding("CVE-2", "LOW", "r1", "h1", 2, None),
                suppressed,
            ],
        );
        let rows = cve_rows(&conn).unwrap();
        assert_eq!(rows.len(), 2, "suppressed findings never show");
        let c1 = &rows[0];
        assert_eq!((c1.cve.as_str(), c1.severity.as_str(), c1.images, c1.containers), ("CVE-1", "CRITICAL", 2, 5));
        assert!(!c1.is_new);
        assert!(rows[1].is_new);

        let images = image_rows(&conn).unwrap();
        assert_eq!(images.len(), 2);
        assert_eq!(images[0].sev_counts, [0, 1, 0, 1, 0]);
        let groups = image_detail(&conn, "r2", "h2").unwrap();
        assert_eq!(groups[0].artefact.as_deref(), Some("portal.war"));

        let d = diff(&conn).unwrap();
        assert!(d.available);
        assert_eq!(d.new.iter().map(|c| c.cve.as_str()).collect::<Vec<_>>(), ["CVE-2"]);
        assert_eq!(d.usage.len(), 1, "r2/h2 appeared");

        let detail = cve_detail(&conn, "CVE-1").unwrap().unwrap();
        assert_eq!(detail.images.len(), 2);
        assert!(cve_detail(&conn, "CVE-9").unwrap().is_none());
    }

    #[test]
    fn triage_lifecycle_and_debt() {
        let pool = db::test_pool();
        let mut conn = pool.get().unwrap();
        seed_scan(&mut conn, vec![finding("CVE-1", "HIGH", "r1", "h1", 1, None)]);
        let s = summary(&cve_rows(&conn).unwrap(), &image_rows(&conn).unwrap());
        assert_eq!((s.debt, s.new), (1, 1));

        let first = decide(&mut conn, "CVE-1", "mitigated", "WAF", "alice").unwrap();
        let second = decide(&mut conn, "CVE-1", "accepted", "risque accepté", "bob").unwrap();
        assert_eq!(first.decided_at, second.decided_at, "decided_at is kept on update");
        let s = summary(&cve_rows(&conn).unwrap(), &image_rows(&conn).unwrap());
        assert_eq!(s.debt, 0);
        let detail = cve_detail(&conn, "CVE-1").unwrap().unwrap();
        assert_eq!(detail.history.len(), 2);
        assert_eq!(detail.history[0].old_status.as_deref(), Some("mitigated"));

        assert!(undecide(&mut conn, "CVE-1", "bob").unwrap());
        assert!(!undecide(&mut conn, "CVE-1", "bob").unwrap());
        assert_eq!(triage_rows(&conn).unwrap().len(), 0);

        // The journal keeps the three steps, oldest first, only inside the window.
        let now = chrono::Utc::now();
        let day = chrono::Duration::days(1);
        let journal = triage_journal(&conn, now - day, now + day).unwrap();
        assert_eq!(
            journal.iter().map(|e| (e.new_status.as_deref(), e.changed_by.as_deref())).collect::<Vec<_>>(),
            [(Some("mitigated"), Some("alice")), (Some("accepted"), Some("bob")), (None, Some("bob"))]
        );
        assert_eq!(journal[1].note.as_deref(), Some("risque accepté"));
        assert!(triage_journal(&conn, now + day, now + day * 2).unwrap().is_empty());
    }

    #[test]
    fn occurrence_decisions_split_the_counts() {
        let pool = db::test_pool();
        let mut conn = pool.get().unwrap();
        seed_scan(
            &mut conn,
            vec![
                finding("CVE-1", "HIGH", "r1", "h1", 2, None),
                finding("CVE-1", "HIGH", "r2", "h2", 3, None),
                finding("CVE-1", "HIGH", "r3", "h3", 4, None),
            ],
        );
        let states = |conn: &Connection| -> Vec<(String, i64)> {
            cve_rows(conn).unwrap()[0].states.iter().map(|s| (s.status.clone(), s.containers)).collect()
        };
        assert_eq!(states(&conn), [("none".into(), 9)]);

        let repos = vec!["r1".to_owned(), "r2".to_owned(), "inconnu".to_owned()];
        assert_eq!(
            decide_occurrences(&mut conn, "CVE-1", &repos, Some("not_exploitable"), "code", "alice").unwrap().changed,
            2
        );
        assert_eq!(
            decide_occurrences(&mut conn, "CVE-1", &repos, Some("not_exploitable"), "code", "alice").unwrap().changed,
            0
        );
        assert_eq!(states(&conn), [("none".into(), 4), ("not_exploitable".into(), 5)]);
        let s = summary(&cve_rows(&conn).unwrap(), &image_rows(&conn).unwrap());
        assert_eq!(s.debt, 1, "r3 is still to triage");

        // The CVE-wide decision covers the repositories without their own.
        decide(&mut conn, "CVE-1", "accepted", "", "bob").unwrap();
        assert_eq!(states(&conn), [("not_exploitable".into(), 5), ("accepted".into(), 4)]);
        assert!(!cve_rows(&conn).unwrap()[0].in_debt());
        // To mitigate is decided, yet still a debt.
        decide(&mut conn, "CVE-1", "to_mitigate", "", "bob").unwrap();
        assert!(cve_rows(&conn).unwrap()[0].in_debt());
        decide(&mut conn, "CVE-1", "accepted", "", "bob").unwrap();

        assert_eq!(decide_occurrences(&mut conn, "CVE-1", &repos[..1], None, "", "bob").unwrap().changed, 1);
        assert_eq!(states(&conn), [("not_exploitable".into(), 3), ("accepted".into(), 6)]);
        let detail = cve_detail(&conn, "CVE-1").unwrap().unwrap();
        assert_eq!(detail.occurrences.len(), 3);
        assert_eq!(detail.packages.len(), 1, "one line per package path");
        assert_eq!(detail.packages[0].found_on.iter().map(|f| f.repo.as_str()).collect::<Vec<_>>(), ["r1", "r2", "r3"]);
        assert_eq!(detail.occurrences[1].status.as_deref(), Some("not_exploitable"));
        assert_eq!(detail.history[0].repository.as_deref(), Some("r1"));
        assert_eq!(triage_rows(&conn).unwrap().len(), 2, "CVE decision + r2");
    }

    #[test]
    fn a_status_shared_by_every_repository_becomes_the_cves() {
        let pool = db::test_pool();
        let mut conn = pool.get().unwrap();
        seed_scan(
            &mut conn,
            vec![finding("CVE-1", "HIGH", "r1", "h1", 2, None), finding("CVE-1", "HIGH", "r2", "h2", 3, None)],
        );
        let r1 = vec!["r1".to_owned()];
        let r2 = vec!["r2".to_owned()];
        let out = decide_occurrences(&mut conn, "CVE-1", &r1, Some("not_exploitable"), "", "alice").unwrap();
        assert_eq!(out.cve_status, None, "r2 is still to triage");
        assert!(cve_rows(&conn).unwrap()[0].triage_status.is_none());

        let out = decide_occurrences(&mut conn, "CVE-1", &r2, Some("not_exploitable"), "", "alice").unwrap();
        assert_eq!(out.cve_status.as_deref(), Some("not_exploitable"));
        let row = &cve_rows(&conn).unwrap()[0];
        assert_eq!(row.triage_status.as_deref(), Some("not_exploitable"));
        assert!(!row.in_debt());
        let detail = cve_detail(&conn, "CVE-1").unwrap().unwrap();
        assert_eq!(detail.history[0].repository, None, "the CVE change is journaled");
        assert_eq!(detail.history[0].changed_by.as_deref(), Some("alice"));

        // Already the CVE's status: nothing more to journal.
        let out = decide_occurrences(&mut conn, "CVE-1", &r2, Some("not_exploitable"), "autre note", "bob").unwrap();
        assert_eq!(out, OccurrenceOutcome { changed: 1, cve_status: None });

        // Statuses that differ leave the CVE's decision as it is.
        let out = decide_occurrences(&mut conn, "CVE-1", &r1, Some("accepted"), "", "bob").unwrap();
        assert_eq!(out.cve_status, None);
        assert_eq!(cve_rows(&conn).unwrap()[0].triage_status.as_deref(), Some("not_exploitable"));
    }

    #[test]
    fn layers_on_rows_and_images() {
        let pool = db::test_pool();
        let mut conn = pool.get().unwrap();
        let mut os = finding("CVE-3", "MEDIUM", "r1", "h1", 1, None);
        os.packages[0].package_manager = Some("DPKG".into());
        seed_scan(
            &mut conn,
            vec![
                finding("CVE-1", "CRITICAL", "r1", "h1", 1, Some("/app/app.jar/BOOT-INF/lib/x.jar")),
                finding("CVE-2", "HIGH", "r1", "h1", 1, Some("/usr/local/tomcat/lib/catalina.jar")),
                os,
            ],
        );
        let rows = cve_rows(&conn).unwrap();
        let layer = |cve: &str| rows.iter().find(|r| r.cve == cve).unwrap().layers.clone();
        assert_eq!(layer("CVE-1"), ["application"]);
        assert_eq!(layer("CVE-2"), ["container"]);
        assert_eq!(layer("CVE-3"), ["os"]);
        let image = &image_rows(&conn).unwrap()[0];
        assert_eq!(image.layer_counts["application"], [1, 0, 0, 0, 0]);
        assert_eq!(image.layer_counts["container"], [0, 1, 0, 0, 0]);
        let detail = cve_detail(&conn, "CVE-2").unwrap().unwrap();
        assert!(detail.packages[0].layer.reason.contains("Tomcat"));
        // A rule applies at once, without a new scan.
        let rule = crate::layers::NewRule {
            repository: Some("r1".into()),
            path_prefix: Some("/usr/local/tomcat".into()),
            package_manager: None,
            layer: crate::layers::Layer::Application,
            note: String::new(),
        };
        crate::layers::add_rule(&conn, &rule, "admin").unwrap();
        let rows = cve_rows(&conn).unwrap();
        assert_eq!(rows.iter().find(|r| r.cve == "CVE-2").unwrap().layers, ["application"]);
    }

    fn machine(id: &str, name: &str, kind_os: &str) -> crate::defender::Machine {
        crate::defender::Machine {
            id: id.into(),
            name: name.into(),
            os_platform: Some(kind_os.into()),
            os_version: None,
            kind: crate::defender::kind_of(Some(kind_os)).into(),
            rbac_group: None,
            tags: Vec::new(),
            last_seen: None,
        }
    }

    fn vm(device: &str, cve: &str) -> crate::defender::VmRow {
        crate::defender::VmRow {
            device_id: Some(device.into()),
            cve_id: Some(cve.into()),
            software_name: Some("openssl".into()),
            software_version: Some("3.0.2".into()),
            vulnerability_severity_level: Some("High".into()),
            ..Default::default()
        }
    }

    #[test]
    fn machines_are_occurrences_and_leave_the_scope() {
        use crate::defender::{Fetched, Scope, apply};
        let pool = db::test_pool();
        let mut conn = pool.get().unwrap();
        let first = seed_scan(&mut conn, vec![finding("CVE-1", "HIGH", "r1", "h1", 2, None)]);
        let fleet = vec![machine("m1", "srv-01", "WindowsServer2022"), machine("m2", "pc-01", "Windows11")];
        let rows = vec![vm("m1", "CVE-1"), vm("m1", "CVE-2"), vm("m2", "CVE-2"), vm("m2", "CVE-4")];
        apply(&mut conn, first, &Fetched::Machines { fleet: fleet.clone(), rows: rows.clone() }, &Scope::default())
            .unwrap();

        let all = cve_rows(&conn).unwrap();
        let one = all.iter().find(|r| r.cve == "CVE-1").unwrap();
        assert_eq!((one.images, one.machines), (1, 1));
        assert_eq!(one.sources, ["inspector", "defender_vm"]);
        let two = all.iter().find(|r| r.cve == "CVE-2").unwrap();
        assert_eq!((two.images, two.machines), (0, 2));
        assert_eq!(two.states[0].machines, 2);

        // A machine is an occurrence: its own decision, then the shared one.
        let detail = cve_detail(&conn, "CVE-2").unwrap().unwrap();
        assert_eq!(detail.machines.len(), 2);
        assert_eq!(detail.machines[1].software[0].version.as_deref(), Some("3.0.2"));
        let keys: Vec<String> = detail.occurrences.iter().map(|o| o.repository.clone()).collect();
        assert_eq!(keys, ["machine:m1", "machine:m2"]);
        assert_eq!(detail.occurrences[0].label, "srv-01");
        let outcome = decide_occurrences(&mut conn, "CVE-2", &keys, Some("not_exploitable"), "isolé", "alice").unwrap();
        assert_eq!(outcome.changed, 2);
        assert_eq!(outcome.cve_status.as_deref(), Some("not_exploitable"));

        // Workstations leave the scope: CVE-2 stays on m1, nothing is "fixed" by it.
        conn.execute(
            "INSERT INTO scans (status, started_at, finished_at, region, scope) VALUES ('success', ?1, ?1, 'eu-west-3', 'in_use')",
            [db::now()],
        )
        .unwrap();
        let second = conn.last_insert_rowid().unwrap();
        let servers = Scope { kinds: vec!["server".into()], ..Default::default() };
        let rows = vec![vm("m1", "CVE-1"), vm("m2", "CVE-3")];
        apply(&mut conn, second, &Fetched::Machines { fleet, rows }, &servers).unwrap();
        // CVE-3 only on the excluded workstation: never imported.
        assert!(cve_rows(&conn).unwrap().iter().all(|r| r.cve != "CVE-3"));
        let d = diff(&conn).unwrap();
        let gone: Vec<(&str, bool)> = d.gone.iter().map(|g| (g.cve.as_str(), g.out_of_scope)).collect();
        // CVE-2 was also on m1, which no longer has it: fixed there; CVE-4 only left with m2.
        assert_eq!(gone, [("CVE-2", false), ("CVE-4", true)]);
        let filtered: Vec<_> = crate::views::filtered_cves(
            cve_rows(&conn).unwrap(),
            &crate::views::Params::parse("/", Some("asset=machine")),
        );
        assert_eq!(filtered.len(), 1);
    }

    fn application(conn: &Connection, name: &str, importance: Option<i64>, exposure: Option<&str>) -> i64 {
        let input = crate::applications::Input {
            name: name.into(),
            importance,
            exposure: exposure.map(str::to_owned),
            ..Default::default()
        };
        crate::applications::create(conn, &input, "alice").unwrap().id
    }

    fn scored(conn: &Connection, cve: &str) -> CveRow {
        let mut rows = cve_rows(conn).unwrap();
        with_risk(conn, &mut rows).unwrap();
        rows.into_iter().find(|r| r.cve == cve).unwrap()
    }

    /// 023 T022: the maximum over the open occurrences, the treated ones left out, then
    /// `risk_closed`; a Defender machine; the two « par défaut » flags apart.
    #[test]
    fn the_risk_is_the_maximum_of_the_open_occurrences() {
        use crate::defender::{Fetched, Scope, apply};
        let pool = db::test_pool();
        let mut conn = pool.get().unwrap();
        let with_score =
            |repo: &str| RawFinding { inspector_score: Some(8.0), ..finding("CVE-1", "HIGH", repo, "h", 1, None) };
        let scan = seed_scan(&mut conn, vec![with_score("a/front"), with_score("b/api"), with_score("c/batch")]);
        let a = application(&conn, "A", Some(9), Some("internet"));
        let b = application(&conn, "B", Some(4), Some("intranet"));
        crate::applications::link(&conn, a, "image", "a/front", "manuel", "alice").unwrap();
        crate::applications::link(&conn, b, "image", "b/api", "manuel", "alice").unwrap();

        // Three repositories: the maximum, and the occurrence that carries it.
        let row = scored(&conn, "CVE-1");
        assert_eq!(row.risks.len(), 3);
        assert_eq!((row.risk, row.risk_asset.as_deref()), (Some(72.0), Some("a/front")));
        assert_eq!(row.risk_site.as_deref(), Some("image a/front"));
        assert!(!row.risk_defaulted() && !row.risk_closed);
        // Its occurrence treated: the maximum of the others (c/batch at the default, 5 / Internet).
        let treated = vec!["a/front".to_owned()];
        decide_occurrences(&mut conn, "CVE-1", &treated, Some("mitigated"), "WAF", "alice").unwrap();
        let row = scored(&conn, "CVE-1");
        assert_eq!((row.risk, row.risk_asset.as_deref()), (Some(40.0), Some("c/batch")));
        assert!(row.importance_defaulted && row.exposure_defaulted && !row.risk_closed);
        assert_eq!(row.decision("a/front"), "mitigated");
        assert_eq!(row.decision("b/api"), "none");
        // To mitigate stays open.
        decide_occurrences(&mut conn, "CVE-1", &treated, Some("to_mitigate"), "", "alice").unwrap();
        assert_eq!(scored(&conn, "CVE-1").risk_asset.as_deref(), Some("a/front"));
        // Every occurrence treated: the maximum of all, flagged.
        decide_occurrences(&mut conn, "CVE-1", &treated, None, "", "alice").unwrap();
        decide(&mut conn, "CVE-1", "accepted", "", "alice").unwrap();
        let row = scored(&conn, "CVE-1");
        assert_eq!((row.risk, row.risk_asset.as_deref(), row.risk_closed), (Some(72.0), Some("a/front"), true));
        // A scope narrows the maximum (entity, label, application of the list).
        let mut narrowed = row.clone();
        narrowed.rescore(|o| o == "b/api");
        assert_eq!((narrowed.risk_asset.as_deref(), narrowed.risk), (Some("b/api"), Some(19.2)));
        narrowed.rescore(|_| false);
        assert_eq!((narrowed.risk, narrowed.risk_asset), (None, None));

        // A Defender machine: its own occurrence, evaluated on the machine.
        let fleet = vec![machine("m1", "srv-01", "WindowsServer2022")];
        apply(&mut conn, scan, &Fetched::Machines { fleet, rows: vec![vm("m1", "CVE-2")] }, &Scope::default()).unwrap();
        let infra = application(&conn, "Infra", Some(8), Some("intranet"));
        crate::applications::link(&conn, infra, "machine", "defender:m1", "manuel", "alice").unwrap();
        let row = scored(&conn, "CVE-2");
        assert_eq!(row.risk_asset.as_deref(), Some("machine:m1"));
        assert_eq!(row.risk_site.as_deref(), Some("machine defender:m1"));
        assert!(!row.risk_defaulted());
        // Only the importance from an application: the exposure flag alone.
        let half = application(&conn, "Moitié", Some(8), None);
        crate::applications::unlink(&conn, infra, "machine", "defender:m1").unwrap();
        crate::applications::link(&conn, half, "machine", "defender:m1", "manuel", "alice").unwrap();
        let row = scored(&conn, "CVE-2");
        assert!(!row.importance_defaulted && row.exposure_defaulted && row.risk_defaulted());
    }

    /// 023 T022, SC-004: `with_risk` costs `GRAPH_QUERIES` + 1 queries, the same with 1 or
    /// 50 CVEs and with 1 or 200 applications; `cve_rows` alone computes no score and its
    /// own count does not grow with them either.
    #[test]
    fn the_risk_costs_a_fixed_number_of_queries() {
        let pool = db::test_pool();
        let mut conn = pool.get().unwrap();
        let count = |conn: &Connection| -> (u64, u64, usize) {
            let before = conn.queries();
            let mut rows = cve_rows(conn).unwrap();
            let rows_cost = conn.queries() - before;
            assert!(rows.iter().all(|r| r.risk.is_none()), "cve_rows alone computes no score");
            let before = conn.queries();
            with_risk(conn, &mut rows).unwrap();
            assert!(rows.iter().all(|r| r.risk.is_some()));
            (rows_cost, conn.queries() - before, rows.len())
        };
        // Two scans from the start: the comparison with the previous scan costs its query in both cases.
        seed_scan(&mut conn, vec![finding("CVE-1", "HIGH", "r0", "h0", 1, None)]);
        seed_scan(&mut conn, vec![finding("CVE-1", "HIGH", "r0", "h0", 1, None)]);
        application(&conn, "App 0", Some(5), Some("internet"));
        let (one_rows, one_risk, n) = count(&conn);
        assert_eq!((one_risk, n), (crate::context::GRAPH_QUERIES + 1, 1));
        let many: Vec<RawFinding> = (0..50)
            .map(|i| finding(&format!("CVE-{i}"), "HIGH", &format!("r{i}"), &format!("h{i}"), 1, None))
            .collect();
        seed_scan(&mut conn, many);
        for i in 1..200 {
            let id = application(&conn, &format!("App {i}"), Some(i % 10 + 1), Some("intranet"));
            crate::applications::link(&conn, id, "image", &format!("r{}", i % 50), "manuel", "alice").unwrap();
        }
        let (many_rows, many_risk, n) = count(&conn);
        assert_eq!((many_risk, n), (crate::context::GRAPH_QUERIES + 1, 50));
        assert_eq!(many_rows, one_rows, "cve_rows: same number of queries");
    }
}
