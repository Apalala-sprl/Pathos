//! Labels on assets and KPIs per organisation (spec 020). A KPI is a
//! predefined measure, optionally narrowed to a severity or a label, with a
//! target and a direction; the dashboard shows them in order and
//! `GET /api/v1/kpis` returns the same values as JSON.

use std::collections::BTreeSet;

use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};

use crate::db::{sql::Connection, sql::params};
use crate::queries::{self, CveRow};

// ── Labels ───────────────────────────────────────────────────────────────

#[derive(Clone, Debug, Serialize)]
pub struct Label {
    pub asset_kind: String,
    pub asset_key: String,
    pub key: String,
    pub value: String,
    /// `saisie` or `Defender`.
    pub source: String,
}

fn check_part(what: &str, s: &str) -> Result<()> {
    if s.is_empty() || s.chars().count() > 64 || (what == "clé" && s.contains('=')) {
        bail!("{what} d'étiquette : 1 à 64 caractères{}", if what == "clé" { ", sans =" } else { "" });
    }
    Ok(())
}

pub fn set_label(conn: &Connection, kind: &str, asset: &str, key: &str, value: &str, by: &str) -> Result<()> {
    let (asset, key, value) = (asset.trim(), key.trim(), value.trim());
    if !matches!(kind, "repository" | "application" | "machine") || asset.is_empty() || asset.len() > 256 {
        bail!("actif invalide");
    }
    check_part("clé", key)?;
    check_part("valeur", value)?;
    conn.execute(
        "INSERT INTO labels (asset_kind, asset_key, key, value, added_by, added_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6)
         ON CONFLICT (org_id, asset_kind, asset_key, key) DO UPDATE SET value = excluded.value,
           added_by = excluded.added_by, added_at = excluded.added_at",
        params![kind, asset, key, value, by, crate::db::now()],
    )?;
    Ok(())
}

pub fn remove_label(conn: &Connection, kind: &str, asset: &str, key: &str) -> Result<()> {
    conn.execute("DELETE FROM labels WHERE asset_kind = ?1 AND asset_key = ?2 AND key = ?3", [kind, asset, key])?;
    Ok(())
}

/// Labels set in Pathos, then the tags of the Defender machines (`k=v`, or
/// `tag=<value>` for a plain tag).
pub fn labels(conn: &Connection) -> Result<Vec<Label>> {
    let mut stmt =
        conn.prepare("SELECT asset_kind, asset_key, key, value FROM labels ORDER BY asset_kind, asset_key, key")?;
    let mut out: Vec<Label> = stmt
        .query_map([], |r| {
            Ok(Label {
                asset_kind: r.get(0)?,
                asset_key: r.get(1)?,
                key: r.get(2)?,
                value: r.get(3)?,
                source: "saisie".into(),
            })
        })?
        .collect::<Result<_, _>>()?;
    let mut stmt =
        conn.prepare("SELECT COALESCE(name, id), tags FROM defender_machines WHERE tags IS NOT NULL ORDER BY 1")?;
    for row in stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))? {
        let (machine, tags) = row?;
        for tag in serde_json::from_str::<Vec<String>>(&tags).unwrap_or_default() {
            let (key, value) =
                tag.split_once('=').map_or(("tag".to_owned(), tag.clone()), |(k, v)| (k.to_owned(), v.to_owned()));
            out.push(Label {
                asset_kind: "machine".into(),
                asset_key: machine.clone(),
                key,
                value,
                source: "Defender".into(),
            });
        }
    }
    Ok(out)
}

/// Repositories carrying `key=value`.
pub fn repositories_with(all: &[Label], label: &str) -> BTreeSet<String> {
    let Some((key, value)) = label.split_once('=') else { return BTreeSet::new() };
    all.iter()
        .filter(|l| l.asset_kind == "repository" && l.key == key && l.value == value)
        .map(|l| l.asset_key.clone())
        .collect()
}

/// Distinct `key=value` of the organisation, for the filters.
pub fn label_choices(all: &[Label]) -> Vec<String> {
    all.iter()
        .filter(|l| l.asset_kind == "repository")
        .map(|l| format!("{}={}", l.key, l.value))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

// ── KPIs ─────────────────────────────────────────────────────────────────

/// Predefined measures: (id, label, unit).
pub const METRICS: &[(&str, &str, &str)] = &[
    ("open_cves", "CVE ouvertes (dernier scan)", ""),
    ("untriaged", "CVE non triées", ""),
    ("debt", "Dette (à trier ou à mitiger)", ""),
    ("triaged_share", "Part des CVE triées", "%"),
    ("exploitable_debt", "Dette avec exploit connu", ""),
    ("fixable_debt", "Dette avec correctif disponible", ""),
    ("new_cves", "Nouvelles CVE depuis le scan précédent", ""),
    ("sbom_vulnerable", "Composants SBOM vulnérables", ""),
];

const SEVERITIES: &[&str] = &["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL"];

#[derive(Clone, Debug, Serialize)]
pub struct Kpi {
    pub id: i64,
    pub name: String,
    pub metric: String,
    pub severity: Option<String>,
    pub label: Option<String>,
    pub target: Option<f64>,
    pub lower_is_better: bool,
    pub value: f64,
    pub unit: &'static str,
    /// `ok`, `ko` or `none` (no target).
    pub status: &'static str,
}

#[derive(Deserialize)]
pub struct NewKpi {
    pub name: String,
    pub metric: String,
    #[serde(default)]
    pub severity: String,
    #[serde(default)]
    pub label: String,
    #[serde(default)]
    pub target: Option<f64>,
    #[serde(default = "yes")]
    pub lower_is_better: bool,
}

fn yes() -> bool {
    true
}

pub fn add_kpi(conn: &Connection, k: &NewKpi) -> Result<()> {
    let name = k.name.trim();
    if name.is_empty() || name.chars().count() > 80 {
        bail!("nom : 1 à 80 caractères");
    }
    if !METRICS.iter().any(|m| m.0 == k.metric) {
        bail!("mesure inconnue : {}", k.metric);
    }
    let severity = k.severity.trim().to_ascii_uppercase();
    if !severity.is_empty() && !SEVERITIES.contains(&severity.as_str()) {
        bail!("sévérité inconnue");
    }
    let label = k.label.trim();
    if !label.is_empty() && !label.contains('=') {
        bail!("étiquette : clé=valeur");
    }
    conn.execute(
        "INSERT INTO kpis (position, name, metric, severity, label, target, lower_is_better)
         VALUES ((SELECT COALESCE(max(position), 0) + 1 FROM kpis), ?1, ?2, ?3, ?4, ?5, ?6)",
        params![
            name,
            k.metric,
            (!severity.is_empty()).then_some(severity),
            (!label.is_empty()).then_some(label),
            k.target,
            k.lower_is_better as i64
        ],
    )?;
    Ok(())
}

pub fn remove_kpi(conn: &Connection, id: i64) -> Result<()> {
    conn.execute("DELETE FROM kpis WHERE id = ?1", [id])?;
    Ok(())
}

/// Move a KPI one place up (`up`) or down.
pub fn move_kpi(conn: &Connection, id: i64, up: bool) -> Result<()> {
    let ids: Vec<i64> = conn
        .prepare("SELECT id FROM kpis ORDER BY position, id")?
        .query_map([], |r| r.get(0))?
        .collect::<Result<_, _>>()?;
    let Some(i) = ids.iter().position(|x| *x == id) else { bail!("indicateur inconnu") };
    let j = if up { i.checked_sub(1) } else { (i + 1 < ids.len()).then_some(i + 1) };
    let mut order = ids.clone();
    if let Some(j) = j {
        order.swap(i, j);
    }
    let tx = conn.transaction()?;
    for (pos, kid) in order.iter().enumerate() {
        tx.execute("UPDATE kpis SET position = ?2 WHERE id = ?1", params![kid, pos as i64])?;
    }
    tx.commit()?;
    Ok(())
}

/// Indicators offered to an organisation that has none.
pub fn defaults(conn: &Connection) -> Result<()> {
    let n: i64 = conn.query_row("SELECT COUNT(*) FROM kpis", [], |r| r.get(0))?;
    if n > 0 {
        return Ok(());
    }
    for (name, metric, severity, target, lower) in [
        ("Critiques non triées", "untriaged", "CRITICAL", Some(0.0), true),
        ("Dette", "debt", "", None, true),
        ("Part des CVE triées", "triaged_share", "", Some(90.0), false),
        ("Dette avec exploit connu", "exploitable_debt", "", Some(0.0), true),
    ] {
        add_kpi(
            conn,
            &NewKpi {
                name: name.into(),
                metric: metric.into(),
                severity: severity.into(),
                label: String::new(),
                target,
                lower_is_better: lower,
            },
        )?;
    }
    Ok(())
}

fn measure(metric: &str, rows: &[&CveRow], sbom_vulnerable: i64) -> f64 {
    let count = |f: &dyn Fn(&CveRow) -> bool| rows.iter().filter(|r| f(r)).count() as f64;
    match metric {
        "open_cves" => rows.len() as f64,
        "untriaged" => count(&|r| r.has_state("none")),
        "debt" => count(&|r| r.in_debt()),
        "triaged_share" => {
            if rows.is_empty() {
                100.0
            } else {
                (count(&|r| !r.has_state("none")) * 1000.0 / rows.len() as f64).round() / 10.0
            }
        }
        "exploitable_debt" => count(&|r| r.in_debt() && r.exploit),
        "fixable_debt" => count(&|r| r.in_debt() && r.fix),
        "new_cves" => count(&|r| r.is_new),
        "sbom_vulnerable" => sbom_vulnerable as f64,
        _ => 0.0,
    }
}

/// The organisation's KPIs with their current value.
pub fn compute(conn: &Connection) -> Result<Vec<Kpi>> {
    let mut stmt = conn
        .prepare("SELECT id, name, metric, severity, label, target, lower_is_better FROM kpis ORDER BY position, id")?;
    type Def = (i64, String, String, Option<String>, Option<String>, Option<f64>, i64);
    let defs: Vec<Def> = stmt
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?)))?
        .collect::<Result<_, _>>()?;
    if defs.is_empty() {
        return Ok(Vec::new());
    }
    let rows = queries::cve_rows(conn)?;
    let all_labels = labels(conn)?;
    let sbom_vulnerable: i64 = conn.query_row(
        "SELECT COUNT(*) FROM sbom_components c JOIN sboms s ON s.id = c.sbom_id WHERE s.current = 1 AND c.vulnerable = 1",
        [],
        |r| r.get(0),
    )?;
    Ok(defs
        .into_iter()
        .map(|(id, name, metric, severity, label, target, lower)| {
            let repos = label.as_deref().map(|l| repositories_with(&all_labels, l));
            let picked: Vec<&CveRow> = rows
                .iter()
                .filter(|r| severity.as_deref().is_none_or(|s| r.severity.eq_ignore_ascii_case(s)))
                .filter(|r| repos.as_ref().is_none_or(|set| r.repos.iter().any(|repo| set.contains(repo))))
                .collect();
            let value = measure(&metric, &picked, sbom_vulnerable);
            let lower_is_better = lower != 0;
            let status = match target {
                None => "none",
                Some(t) if (lower_is_better && value <= t) || (!lower_is_better && value >= t) => "ok",
                Some(_) => "ko",
            };
            let unit = METRICS.iter().find(|m| m.0 == metric).map_or("", |m| m.2);
            Kpi { id, name, metric, severity, label, target, lower_is_better, value, unit, status }
        })
        .collect())
}

// ── Page and API ─────────────────────────────────────────────────────────

use askama::Template;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};

use crate::auth::CurrentUser;
use crate::views::{AppError, Layout, PageResult, layout, render};

#[derive(Template)]
#[template(path = "dashboard.html")]
pub struct Dashboard {
    pub layout: Layout,
    pub kpis: Vec<Kpi>,
    /// A scan or a SBOM exists: without either, the indicators mean nothing.
    pub has_data: bool,
    pub manage: bool,
}

#[derive(Template)]
#[template(path = "indicators.html")]
pub struct Indicators {
    pub layout: Layout,
    pub kpis: Vec<Kpi>,
    pub labels: Vec<Label>,
    pub metrics: &'static [(&'static str, &'static str, &'static str)],
    pub manage: bool,
    pub can_label: bool,
}

impl Kpi {
    pub fn metric_name(&self) -> &'static str {
        METRICS.iter().find(|m| m.0 == self.metric).map_or("", |m| m.1)
    }

    pub fn shown(&self) -> String {
        if self.value.fract() == 0.0 {
            format!("{}{}", self.value as i64, self.unit)
        } else {
            format!("{:.1}{}", self.value, self.unit)
        }
    }

    pub fn target_text(&self) -> String {
        match self.target {
            None => String::new(),
            Some(t) => format!("cible {} {}{}", if self.lower_is_better { "≤" } else { "≥" }, t, self.unit),
        }
    }
}

pub async fn page(State(state): State<crate::state::AppState>, Extension(user): Extension<CurrentUser>) -> PageResult {
    let (kpis, has_data) = crate::db::run(&state.pool, |conn| {
        defaults(conn)?;
        let has_data: bool =
            conn.query_row("SELECT EXISTS (SELECT FROM scans) OR EXISTS (SELECT FROM sboms)", [], |r| r.get(0))?;
        Ok((compute(conn)?, has_data))
    })
    .await?;
    render(&Dashboard {
        layout: layout(&state, &user, "Tableau de bord", "dashboard").await?,
        kpis,
        has_data,
        manage: user.access.can(crate::tenant::Domain::OrgAdmin, crate::tenant::READ),
    })
}

/// `/admin/indicators`: the organisation's indicators and asset labels.
pub async fn admin_page(
    State(state): State<crate::state::AppState>,
    Extension(user): Extension<CurrentUser>,
) -> PageResult {
    let (kpis, labels) = crate::db::run(&state.pool, |conn| {
        defaults(conn)?;
        Ok((compute(conn)?, labels(conn)?))
    })
    .await?;
    render(&Indicators {
        layout: layout(&state, &user, "Indicateurs", "admin").await?,
        kpis,
        labels,
        metrics: METRICS,
        manage: user.access.can(crate::tenant::Domain::OrgAdmin, crate::tenant::WRITE),
        can_label: user.access.can(crate::tenant::Domain::Vulns, crate::tenant::WRITE),
    })
}

fn result(r: Result<()>) -> Response {
    match r {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(err) => {
            (StatusCode::UNPROCESSABLE_ENTITY, Json(serde_json::json!({ "error": err.to_string() }))).into_response()
        }
    }
}

/// `GET /api/v1/kpis`: the organisation's indicators, as on the dashboard.
pub async fn api_list(State(state): State<crate::state::AppState>) -> Result<Response, AppError> {
    let kpis = crate::db::run(&state.pool, |conn| compute(conn)).await?;
    Ok(Json(kpis).into_response())
}

pub async fn api_add(
    State(state): State<crate::state::AppState>,
    Json(body): Json<NewKpi>,
) -> Result<Response, AppError> {
    Ok(result(crate::db::run(&state.pool, move |conn| Ok(add_kpi(conn, &body))).await?))
}

pub async fn api_remove(
    State(state): State<crate::state::AppState>,
    Path(id): Path<i64>,
) -> Result<Response, AppError> {
    Ok(result(crate::db::run(&state.pool, move |conn| Ok(remove_kpi(conn, id))).await?))
}

#[derive(Deserialize)]
pub struct MoveBody {
    up: bool,
}

pub async fn api_move(
    State(state): State<crate::state::AppState>,
    Path(id): Path<i64>,
    Json(body): Json<MoveBody>,
) -> Result<Response, AppError> {
    Ok(result(crate::db::run(&state.pool, move |conn| Ok(move_kpi(conn, id, body.up))).await?))
}

#[derive(Deserialize)]
pub struct LabelBody {
    kind: String,
    asset: String,
    key: String,
    #[serde(default)]
    value: String,
}

pub async fn api_set_label(
    State(state): State<crate::state::AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<LabelBody>,
) -> Result<Response, AppError> {
    let by = user.name.clone();
    Ok(result(
        crate::db::run(&state.pool, move |conn| {
            Ok(set_label(conn, &body.kind, &body.asset, &body.key, &body.value, &by))
        })
        .await?,
    ))
}

pub async fn api_remove_label(
    State(state): State<crate::state::AppState>,
    Json(body): Json<LabelBody>,
) -> Result<Response, AppError> {
    Ok(result(
        crate::db::run(&state.pool, move |conn| Ok(remove_label(conn, &body.kind, &body.asset, &body.key))).await?,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db;
    use crate::queries::tests::{finding, seed_scan};

    #[test]
    fn kpis_follow_triage_severity_and_labels() {
        let pool = db::test_pool();
        let mut conn = pool.get().unwrap();
        seed_scan(
            &mut conn,
            vec![
                finding("CVE-1", "CRITICAL", "pay/api", "h1", 1, None),
                finding("CVE-2", "HIGH", "pay/api", "h1", 1, None),
                finding("CVE-3", "CRITICAL", "hr/app", "h2", 1, None),
            ],
        );
        defaults(&conn).unwrap();
        let k = compute(&conn).unwrap();
        let get = |name: &str| k.iter().find(|x| x.name == name).unwrap().clone();
        assert_eq!((get("Critiques non triées").value, get("Critiques non triées").status), (2.0, "ko"));
        assert_eq!(get("Part des CVE triées").value, 0.0);
        queries::decide(&mut conn, "CVE-1", "false_positive", "", "alice").unwrap();
        queries::decide(&mut conn, "CVE-3", "accepted", "", "alice").unwrap();
        let k = compute(&conn).unwrap();
        let crit = k.iter().find(|x| x.name == "Critiques non triées").unwrap();
        assert_eq!((crit.value, crit.status), (0.0, "ok"));
        assert_eq!(k.iter().find(|x| x.metric == "triaged_share").unwrap().value, 66.7);

        set_label(&conn, "repository", "pay/api", "équipe", "paiement", "alice").unwrap();
        assert!(set_label(&conn, "repository", "pay/api", "a=b", "x", "alice").is_err());
        add_kpi(
            &conn,
            &NewKpi {
                name: "Ouvertes paiement".into(),
                metric: "open_cves".into(),
                severity: String::new(),
                label: "équipe=paiement".into(),
                target: None,
                lower_is_better: true,
            },
        )
        .unwrap();
        let k = compute(&conn).unwrap();
        assert_eq!(k.last().unwrap().value, 2.0);
        let first = k[0].id;
        move_kpi(&conn, k.last().unwrap().id, true).unwrap();
        assert_eq!(compute(&conn).unwrap()[0].id, first, "un seul cran");
        assert_eq!(label_choices(&labels(&conn).unwrap()), ["équipe=paiement"]);
    }
}
