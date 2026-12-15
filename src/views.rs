//! Server-rendered pages. Filters, sort and pagination live in the URL, so
//! every state is shareable and reproducible. Volumes are small (hundreds of
//! CVEs), so filtering and sorting happen in Rust on complete rows.

use std::cmp::Ordering;
use std::collections::BTreeSet;

use askama::Template;
use axum::extract::{Path, Query, RawQuery, State};
use axum::http::{StatusCode, Uri, header};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::{Extension, Form};
use chrono::Utc;
use serde::Deserialize;

use crate::auth::{self, CurrentUser, Peer};
use crate::db;
use crate::queries::{self, CveRow, ImageRow, PathRow, SEVERITIES, sev_rank};
use crate::settings;
use crate::state::AppState;

pub const PAGE_SIZE: usize = 50;

// ── Errors ───────────────────────────────────────────────────────────────

pub struct AppError(anyhow::Error);

impl<E: Into<anyhow::Error>> From<E> for AppError {
    fn from(err: E) -> Self {
        Self(err.into())
    }
}

impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        tracing::error!(error = %format!("{:#}", self.0), "erreur interne");
        (StatusCode::INTERNAL_SERVER_ERROR, Html("<h1>Erreur interne</h1><p>Consultez les journaux du conteneur.</p>"))
            .into_response()
    }
}

pub type PageResult = Result<Response, AppError>;

pub(crate) fn render<T: Template>(tpl: &T) -> PageResult {
    Ok(Html(tpl.render()?).into_response())
}

// ── Labels and formatting ────────────────────────────────────────────────

pub fn triage_label(status: &str) -> &'static str {
    match status {
        "to_mitigate" => "À mitiger",
        "mitigated" => "Atténué",
        "false_positive" => "Faux positif",
        "not_exploitable" => "Non exploitable",
        "accepted" => "Accepté",
        _ => "—",
    }
}

pub fn fmt_dt(value: Option<&str>) -> String {
    value.and_then(db::parse_ts).map(|d| d.format("%Y-%m-%d %H:%M").to_string()).unwrap_or_else(|| "—".into())
}

pub fn fmt_relative(value: Option<&str>) -> String {
    let Some(ts) = value.and_then(db::parse_ts) else { return "jamais".into() };
    let secs = (Utc::now() - ts).num_seconds();
    let (n, past) = (secs.unsigned_abs(), secs >= 0);
    let text = match n {
        0..=59 => return "à l'instant".into(),
        60..=3599 => format!("{} min", n / 60),
        3600..=86_399 => format!("{} h", n / 3600),
        _ => format!("{} j", n / 86_400),
    };
    if past { format!("il y a {text}") } else { format!("dans {text}") }
}

fn fmt_duration(start: Option<&str>, end: Option<&str>) -> String {
    match (start.and_then(db::parse_ts), end.and_then(db::parse_ts)) {
        (Some(a), Some(b)) => {
            let s = (b - a).num_seconds().max(0);
            if s < 60 { format!("{s} s") } else { format!("{} min {:02} s", s / 60, s % 60) }
        }
        _ => "—".into(),
    }
}

fn fmt_opt<T: std::fmt::Display>(value: Option<T>) -> String {
    value.map(|v| v.to_string()).unwrap_or_else(|| "—".into())
}

fn sev_class(s: &str) -> String {
    let rank = sev_rank(s);
    SEVERITIES[4 - rank as usize].to_ascii_lowercase()
}

fn short_hash(hash: &str) -> String {
    let h = hash.trim_start_matches("sha256:");
    h.chars().take(12).collect()
}

// ── URL state ────────────────────────────────────────────────────────────

#[derive(Clone, Debug, Default)]
pub struct Params {
    path: String,
    pairs: Vec<(String, String)>,
}

impl Params {
    pub fn parse(path: &str, raw: Option<&str>) -> Self {
        let pairs = raw.map(|q| url::form_urlencoded::parse(q.as_bytes()).into_owned().collect()).unwrap_or_default();
        Self { path: path.to_owned(), pairs }
    }

    pub fn get(&self, key: &str) -> Option<&str> {
        self.pairs.iter().find(|(k, _)| k == key).map(|(_, v)| v.trim()).filter(|v| !v.is_empty())
    }

    /// Accepts both `?x=A,B` and repeated `?x=A&x=B`.
    pub fn all(&self, key: &str) -> Vec<String> {
        self.pairs
            .iter()
            .filter(|(k, _)| k == key)
            .flat_map(|(_, v)| v.split(','))
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty())
            .collect()
    }

    /// Current URL with some keys replaced (`None` removes the key).
    pub fn with(&self, overrides: &[(&str, Option<&str>)]) -> String {
        let mut ser = url::form_urlencoded::Serializer::new(String::new());
        for (k, v) in &self.pairs {
            if !overrides.iter().any(|(o, _)| o == k) && !v.is_empty() {
                ser.append_pair(k, v);
            }
        }
        for (k, v) in overrides {
            if let Some(v) = v {
                ser.append_pair(k, v);
            }
        }
        let query = ser.finish();
        if query.is_empty() { self.path.clone() } else { format!("{}?{query}", self.path) }
    }

    pub fn query_string(&self) -> String {
        let full = self.with(&[]);
        full.split_once('?').map(|(_, q)| format!("?{q}")).unwrap_or_default()
    }
}

pub const REVEALS: [(&str, &str); 4] =
    [("new", "Nouvelles"), ("exploit", "Exploit public"), ("fix", "Correctif dispo."), ("no_path", "Sans chemin")];

#[derive(Clone, Debug, Default)]
pub struct Filters {
    pub severities: BTreeSet<String>,
    pub triage: String,
    pub reveals: BTreeSet<String>,
    pub q: String,
    pub repo: String,
    pub layers: BTreeSet<String>,
    /// `image` or `machine`; empty: both.
    pub asset: String,
    /// Finding sources (`inspector`, `defender_vm`…); empty: all.
    pub sources: BTreeSet<String>,
    /// `?application=<id>` (027 FR-019): only the occurrences of the application, read
    /// from the graph by `application_occurrences_in` (the rows alone do not know them).
    pub application: Option<i64>,
    /// `?risk_min=` (023 FR-015), 0–100: applied to the rows whose score rests on no field at
    /// the default; the others stay (export) or are counted in a banner (list).
    pub risk_min: Option<f64>,
    /// `?context=default`: only the rows whose score rests on a field at the default.
    pub context_default: bool,
}

/// Occurrences of the application of `filters` (`None`: no application filter). An
/// application that no longer exists keeps nothing.
#[cfg(test)]
pub fn application_occurrences(
    conn: &crate::db::sql::Connection,
    filters: &Filters,
) -> anyhow::Result<Option<BTreeSet<String>>> {
    if filters.application.is_none() {
        return Ok(None);
    }
    Ok(application_occurrences_in(&crate::context::Graph::load(conn)?, filters))
}

/// Same, from a graph already loaded (the list reuses the risk score's, 023 FR-013).
pub fn application_occurrences_in(graph: &crate::context::Graph, filters: &Filters) -> Option<BTreeSet<String>> {
    let id = filters.application?;
    Some(if graph.application(id).is_some() { graph.occurrences(id) } else { BTreeSet::new() })
}

/// Occurrences of a scope of the list (entity, label, application): the row's score is the
/// maximum over those only (023, edge cases). `None`: no scope, every occurrence counts.
pub struct RiskScope {
    pub entity: Option<crate::entities::Scope>,
    pub repositories: Option<BTreeSet<String>>,
    pub application: Option<BTreeSet<String>>,
}

impl RiskScope {
    pub fn allows(&self, occurrence: &str) -> bool {
        self.entity.as_ref().is_none_or(|s| s.allows(occurrence))
            && self.repositories.as_ref().is_none_or(|r| r.contains(occurrence))
            && self.application.as_ref().is_none_or(|a| a.contains(occurrence))
    }

    /// Rescore the rows within the scope, when there is one.
    pub fn apply(&self, rows: &mut [CveRow]) {
        if self.entity.is_none() && self.repositories.is_none() && self.application.is_none() {
            return;
        }
        for row in rows {
            row.rescore(|o| self.allows(o));
        }
    }
}

/// Keep the CVEs found on an occurrence of the application, inside the entity scope when
/// there is one (an occurrence `machine:<id>` is in no entity scope, as in the list).
pub fn keep_application(
    rows: &mut Vec<CveRow>,
    occurrences: &BTreeSet<String>,
    scope: Option<&crate::entities::Scope>,
) {
    rows.retain(|r| r.occurrences().any(|o| occurrences.contains(&o) && scope.is_none_or(|s| s.allows(&o))));
}

impl Filters {
    pub fn from(params: &Params) -> Self {
        let triage = params.get("triage").unwrap_or_default().to_ascii_lowercase();
        let triage_ok =
            triage == "none" || triage == "untreated" || queries::TRIAGE_STATUSES.contains(&triage.as_str());
        Self {
            severities: params
                .all("severity")
                .into_iter()
                .map(|s| s.to_ascii_uppercase())
                .filter(|s| SEVERITIES.contains(&s.as_str()))
                .collect(),
            triage: if triage_ok { triage } else { String::new() },
            reveals: params
                .all("reveal")
                .into_iter()
                .map(|s| s.to_ascii_lowercase())
                .filter(|s| REVEALS.iter().any(|(k, _)| k == s))
                .collect(),
            q: params.get("q").unwrap_or_default().chars().take(200).collect(),
            repo: params.get("repo").unwrap_or_default().chars().take(200).collect(),
            layers: params
                .all("layer")
                .into_iter()
                .filter_map(|l| crate::layers::Layer::parse(&l))
                .map(|l| l.as_str().to_owned())
                .collect(),
            asset: match params.get("asset").unwrap_or_default() {
                a @ ("image" | "machine") => a.to_owned(),
                _ => String::new(),
            },
            sources: params.all("source").into_iter().filter(|s| SOURCES.iter().any(|(k, _)| k == s)).collect(),
            application: params.get("application").and_then(|v| v.parse::<i64>().ok()).filter(|id| *id > 0),
            risk_min: params
                .get("risk_min")
                .and_then(|v| v.replace(',', ".").parse::<f64>().ok())
                .filter(|v| v.is_finite())
                .map(|v| v.clamp(0.0, 100.0)),
            context_default: params.get("context") == Some("default"),
        }
    }

    /// `risk_min` keeps the rows whose score reaches it, and those whose score rests on a
    /// field at the default: a score on a default is no measure (FR-015). The score compared
    /// is the one displayed, rounded to the unit.
    fn risk(&self, row: &CveRow) -> bool {
        match self.risk_min {
            None => true,
            Some(min) => row.risk_defaulted() || row.risk.is_some_and(|r| r.round() >= min),
        }
    }

    fn layer(&self, layers: &[String]) -> bool {
        self.layers.is_empty() || layers.iter().any(|l| self.layers.contains(l))
    }

    pub fn image(&self, row: &queries::ImageRow) -> bool {
        self.layers.is_empty()
            || row.layer_counts.iter().any(|(l, c)| self.layers.contains(l) && c.iter().sum::<i64>() > 0)
    }

    fn severity(&self, s: &str) -> bool {
        self.severities.is_empty() || self.severities.contains(SEVERITIES[4 - sev_rank(s) as usize])
    }

    fn triage(&self, status: Option<&str>) -> bool {
        let status = status.unwrap_or("none");
        match self.triage.as_str() {
            "" => true,
            // Untreated: still to triage, or to mitigate (a decision, not a resolution).
            "untreated" => status == "none" || status == "to_mitigate",
            t => status == t,
        }
    }

    fn text(&self, fields: &[Option<&str>]) -> bool {
        if self.q.is_empty() {
            return true;
        }
        let needle = self.q.to_lowercase();
        fields.iter().flatten().any(|f| f.to_lowercase().contains(&needle))
    }

    fn repo_match(&self, repo: Option<&str>) -> bool {
        self.repo.is_empty() || repo.is_some_and(|r| r.to_lowercase().contains(&self.repo.to_lowercase()))
    }

    pub fn cve(&self, row: &CveRow) -> bool {
        self.severity(&row.severity)
            && match self.triage.as_str() {
                "" => true,
                "untreated" => row.in_debt(),
                t => row.has_state(t),
            }
            && (!self.reveals.contains("new") || row.is_new)
            && (!self.reveals.contains("exploit") || row.exploit)
            && (!self.reveals.contains("fix") || row.fix)
            && (self.repo.is_empty() || row.repos.iter().any(|r| self.repo_match(Some(r))))
            && self.layer(&row.layers)
            && match self.asset.as_str() {
                "image" => row.images > 0,
                "machine" => row.machines > 0,
                _ => true,
            }
            && (self.sources.is_empty() || row.sources.iter().any(|s| self.sources.contains(s)))
            && self.risk(row)
            && (!self.context_default || row.risk_defaulted())
            && self.text(&[
                Some(&row.cve),
                row.note.as_deref(),
                row.title.as_deref(),
                row.description.as_deref(),
                Some(&row.packages.join(" ")),
            ])
    }

    pub fn active(&self) -> bool {
        !(self.severities.is_empty()
            && self.triage.is_empty()
            && self.reveals.is_empty()
            && self.q.is_empty()
            && self.repo.is_empty()
            && self.layers.is_empty()
            && self.asset.is_empty()
            && self.sources.is_empty()
            && self.risk_min.is_none()
            && !self.context_default)
    }
}

// ── Sorting ──────────────────────────────────────────────────────────────

#[derive(Clone, Copy, PartialEq, Eq)]
enum Dir {
    Asc,
    Desc,
}

fn ordering(params: &Params, allowed: &[&str], default: (&str, Dir)) -> (String, Dir) {
    match params.get("sort") {
        Some(s) if allowed.contains(&s) => {
            (s.to_owned(), if params.get("dir") == Some("desc") { Dir::Desc } else { Dir::Asc })
        }
        _ => (default.0.to_owned(), default.1),
    }
}

#[derive(Clone, Debug, PartialEq, PartialOrd)]
enum Key {
    Missing,
    Num(f64),
    Text(String),
}

/// Stable sort; rows without a value always come last, whatever the direction.
fn sort_rows<T>(rows: &mut [T], dir: Dir, key: impl Fn(&T) -> Key) {
    rows.sort_by(|a, b| {
        let (ka, kb) = (key(a), key(b));
        match (&ka, &kb) {
            (Key::Missing, Key::Missing) => Ordering::Equal,
            (Key::Missing, _) => Ordering::Greater,
            (_, Key::Missing) => Ordering::Less,
            _ => {
                let o = ka.partial_cmp(&kb).unwrap_or(Ordering::Equal);
                if dir == Dir::Desc { o.reverse() } else { o }
            }
        }
    });
}

fn text(v: Option<&str>) -> Key {
    v.map(|s| Key::Text(s.to_lowercase())).unwrap_or(Key::Missing)
}

fn num<T: Into<f64>>(v: Option<T>) -> Key {
    v.map(|n| Key::Num(n.into())).unwrap_or(Key::Missing)
}

pub struct SortTh {
    pub label: &'static str,
    pub href: String,
    pub aria: &'static str,
    pub arrow: &'static str,
    pub numeric: bool,
}

fn headers(params: &Params, sort: &str, dir: Dir, cols: &[(&'static str, &'static str, bool)]) -> Vec<SortTh> {
    cols.iter()
        .map(|&(label, key, numeric)| {
            let active = key == sort;
            let next = if active && dir == Dir::Asc {
                "desc"
            } else if active {
                "asc"
            } else if numeric {
                "desc"
            } else {
                "asc"
            };
            SortTh {
                label,
                href: params.with(&[("sort", Some(key)), ("dir", Some(next)), ("page", None)]),
                aria: match (active, dir) {
                    (false, _) => "none",
                    (true, Dir::Asc) => "ascending",
                    (true, Dir::Desc) => "descending",
                },
                arrow: match (active, dir) {
                    (false, _) => "",
                    (true, Dir::Asc) => "↑",
                    (true, Dir::Desc) => "↓",
                },
                numeric,
            }
        })
        .collect()
}

pub struct Pager {
    pub page: usize,
    pub pages: usize,
    pub total: usize,
    pub prev: Option<String>,
    pub next: Option<String>,
    pub from: usize,
    pub to: usize,
}

fn paginate<T>(rows: Vec<T>, params: &Params) -> (Vec<T>, Pager) {
    let total = rows.len();
    let pages = total.div_ceil(PAGE_SIZE).max(1);
    let page = params.get("page").and_then(|p| p.parse::<usize>().ok()).unwrap_or(1).clamp(1, pages);
    let start = (page - 1) * PAGE_SIZE;
    let slice: Vec<T> = rows.into_iter().skip(start).take(PAGE_SIZE).collect();
    let to = start + slice.len();
    let link = |p: usize| params.with(&[("page", Some(&p.to_string()))]);
    let pager = Pager {
        page,
        pages,
        total,
        prev: (page > 1).then(|| link(page - 1)),
        next: (page < pages).then(|| link(page + 1)),
        from: if total == 0 { 0 } else { start + 1 },
        to,
    };
    (slice, pager)
}

// ── Layout ───────────────────────────────────────────────────────────────

/// Cache-busting key of the static files (served `immutable` for a year): a hash of their
/// content, so a new app.js or app.css reaches browsers even when the version is unchanged.
pub fn asset_v() -> &'static str {
    static V: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        for name in ["app.js", "app.css", "theme.js", "print.css", "favicon.svg"] {
            for &b in crate::asset(name).map(|a| a.body).unwrap_or_default() {
                h = (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3);
            }
        }
        format!("{h:016x}")
    });
    &V
}

pub struct Layout {
    pub v: &'static str,
    pub title: String,
    pub active: &'static str,
    pub user: String,
    pub csrf: String,
    pub creds_label: &'static str,
    pub creds_class: &'static str,
    pub sso_configured: bool,
    pub sso_valid: bool,
    pub sso_label: String,
    pub last_scan: String,
    pub last_scan_class: String,
    pub next_scan: String,
    pub scan_running: bool,
    pub stale_warning: Option<String>,
    /// Shows the administration icon.
    pub admin: bool,
    /// Copilot Chat URL when the "Ask Copilot" button is enabled.
    pub copilot_url: Option<&'static str>,
    /// Newer published version, shown to administrators.
    pub update: Option<String>,
    pub update_url: &'static str,
    pub version: &'static str,
    /// Active organisation, and those the user can switch to (spec 016).
    pub org_name: String,
    pub orgs: Vec<crate::tenant::OrgChoice>,
    /// Rights in the active organisation (menus and controls shown).
    pub access: crate::tenant::Access,
}

pub(crate) async fn layout(
    state: &AppState,
    user: &CurrentUser,
    title: &str,
    active: &'static str,
) -> Result<Layout, AppError> {
    let sso = state.credentials.sso_status().await;
    let origin = state.credentials.planned_origin().await;
    let (name, org) = (user.name.clone(), user.org);
    let orgs = db::run(&state.pool, move |conn| crate::tenant::choices(conn, &name, org)).await?;
    let history = db::run(&state.pool, |conn| {
        let rows = queries::scan_history(conn, 1)?;
        let last_ok = crate::scan::last_success(conn)?;
        Ok((rows, last_ok, crate::admin::load_options(conn)?, crate::update::available(conn)?))
    })
    .await?;
    let (rows, last_ok, options, update) = history;
    let last = rows.first();
    let interval = state.config.scan_interval_hours;
    let stale_warning = last_ok.and_then(|ok| {
        let age_h = (Utc::now() - ok).num_minutes() as f64 / 60.0;
        let limit = if interval > 0.0 { interval * 1.5 } else { 48.0 };
        (age_h > limit).then(|| {
            format!("Dernier scan réussi {} — les vues montrent ce scan.", fmt_relative(Some(&ok.to_rfc3339())))
        })
    });
    let sso_label = if !sso.configured {
        String::new()
    } else if sso.valid {
        let until = sso.expires_at.as_deref().and_then(db::parse_ts).map(|d| d.format("%H:%M UTC").to_string());
        format!("SSO valide{}", until.map(|u| format!(" jusqu'à {u}")).unwrap_or_default())
    } else if sso.refreshable {
        "SSO renouvelable".into()
    } else {
        "SSO expiré".into()
    };
    let next = *state.next_scan.lock().expect("next_scan");
    Ok(Layout {
        v: asset_v(),
        title: title.to_owned(),
        active,
        user: user.name.clone(),
        csrf: user.csrf.clone().unwrap_or_default(),
        creds_label: origin.label(),
        creds_class: match origin {
            crate::aws::Origin::Sso => "ok",
            crate::aws::Origin::Fallback => "warn",
            crate::aws::Origin::Ambient => "neutral",
        },
        sso_configured: sso.configured,
        sso_valid: sso.valid || sso.refreshable,
        sso_label,
        last_scan: last
            .map(|s| format!("{} · {}", fmt_relative(s.started_at.as_deref()), status_label(&s.status)))
            .unwrap_or_else(|| "aucun scan".into()),
        last_scan_class: last.map(|s| s.status.clone()).unwrap_or_default(),
        next_scan: if interval <= 0.0 {
            "désactivé".into()
        } else {
            next.map(|n| fmt_relative(Some(&n.to_rfc3339()))).unwrap_or_else(|| "—".into())
        },
        scan_running: last.is_some_and(|s| s.status == "running"),
        stale_warning,
        admin: user.admin,
        copilot_url: (crate::admin::COPILOT_AVAILABLE && options.copilot).then_some(crate::admin::COPILOT_URL),
        update: update.filter(|_| user.admin),
        update_url: crate::update::RELEASES_URL,
        version: crate::VERSION,
        org_name: orgs.iter().find(|o| o.active).map(|o| o.name.clone()).unwrap_or_default(),
        orgs,
        access: user.access,
    })
}

fn status_label(status: &str) -> &'static str {
    match status {
        "success" => "réussi",
        "failed" => "échec",
        "running" => "en cours",
        _ => "—",
    }
}

pub struct Option2 {
    pub value: &'static str,
    pub label: &'static str,
    pub selected: bool,
}

pub struct FilterView {
    pub action: String,
    pub sev: Vec<Option2>,
    pub triage: Vec<Option2>,
    pub reveals: Vec<Option2>,
    pub layers: Vec<Option2>,
    /// Asset type choices (CVE list only).
    pub assets: Vec<Option2>,
    /// Finding source choices (CVE list only).
    pub sources: Vec<Option2>,
    /// Entities of the organisation: (id, indented label, selected).
    pub entities: Vec<(String, String, bool)>,
    /// Repository labels `key=value`, selected.
    pub labels: Vec<(String, bool)>,
    /// Applications of the organisation: (id, name, selected) (027 FR-019).
    pub applications: Vec<(String, String, bool)>,
    pub show_triage: bool,
    pub q: String,
    pub repo: String,
    pub sort: String,
    pub dir: String,
    pub active: bool,
    /// Risk filters (CVE list only, 023 FR-015): `risk_min` as typed, `context=default`.
    pub show_risk: bool,
    pub risk_min: String,
    pub context_default: bool,
    /// Rows at a default context left out by `risk_min`, and the link that lists them.
    pub risk_hidden: usize,
    pub risk_hidden_href: String,
}

fn filter_view(params: &Params, f: &Filters, show_triage: bool, reveals: &[&str]) -> FilterView {
    let mut triage = vec![
        Option2 { value: "", label: "Tous", selected: f.triage.is_empty() },
        Option2 {
            value: "untreated", label: "Non traitées (à trier ou à mitiger)", selected: f.triage == "untreated"
        },
        Option2 { value: "none", label: "Non triées", selected: f.triage == "none" },
    ];
    triage.extend(queries::TRIAGE_STATUSES.iter().map(|s| Option2 {
        value: s,
        label: triage_label(s),
        selected: f.triage == *s,
    }));
    FilterView {
        entities: Vec::new(),
        labels: Vec::new(),
        applications: Vec::new(),
        action: params.path.clone(),
        sev: SEVERITIES.iter().map(|s| Option2 { value: s, label: s, selected: f.severities.contains(*s) }).collect(),
        triage,
        reveals: REVEALS
            .iter()
            .filter(|(k, _)| reveals.contains(k))
            .map(|(k, l)| Option2 { value: k, label: l, selected: f.reveals.contains(*k) })
            .collect(),
        layers: crate::layers::LAYERS
            .iter()
            .map(|l| Option2 { value: l.as_str(), label: l.label(), selected: f.layers.contains(l.as_str()) })
            .collect(),
        assets: if show_triage {
            vec![
                Option2 { value: "", label: "Tous", selected: f.asset.is_empty() },
                Option2 { value: "image", label: "Images", selected: f.asset == "image" },
                Option2 { value: "machine", label: "Machines", selected: f.asset == "machine" },
            ]
        } else {
            Vec::new()
        },
        sources: if show_triage {
            SOURCES.iter().map(|(k, l)| Option2 { value: k, label: l, selected: f.sources.contains(*k) }).collect()
        } else {
            Vec::new()
        },
        show_triage,
        q: f.q.clone(),
        repo: f.repo.clone(),
        sort: params.get("sort").unwrap_or_default().to_owned(),
        dir: params.get("dir").unwrap_or_default().to_owned(),
        active: f.active(),
        show_risk: false,
        risk_min: f.risk_min.map(|v| v.to_string()).unwrap_or_default(),
        context_default: f.context_default,
        risk_hidden: 0,
        risk_hidden_href: params.with(&[("context", Some("default")), ("page", None)]),
    }
}

// ── Shared row views ─────────────────────────────────────────────────────

pub struct TriageView {
    pub cve: String,
    pub status: String,
    pub note: String,
    pub options: Vec<Option2>,
}

fn triage_view(cve: &str, status: Option<&str>, note: Option<&str>) -> TriageView {
    TriageView {
        cve: cve.to_owned(),
        status: status.unwrap_or_default().to_owned(),
        note: note.unwrap_or_default().to_owned(),
        options: queries::TRIAGE_STATUSES
            .iter()
            .map(|s| Option2 { value: s, label: triage_label(s), selected: status == Some(*s) })
            .collect(),
    }
}

/// Containers (images when none run) under one decision, for the table.
pub struct StateView {
    pub class: String,
    pub label: &'static str,
    pub count: String,
    pub title: String,
}

fn state_views(states: &[queries::StateCount]) -> Vec<StateView> {
    states
        .iter()
        .map(|s| {
            let label = if s.status == "none" { "À trier" } else { triage_label(&s.status) };
            StateView {
                class: s.status.clone(),
                label,
                count: match (s.containers > 0 || s.images == 0, s.machines) {
                    (_, m) if m > 0 && s.images == 0 => format!("{m} mach."),
                    (true, m) if m > 0 => format!("{} + {m} mach.", s.containers),
                    (false, m) if m > 0 => format!("{} img. + {m} mach.", s.images),
                    (true, _) => s.containers.to_string(),
                    (false, _) => format!("{} img.", s.images),
                },
                title: format!(
                    "{label} : {} conteneur(s), {} image(s), {} machine(s)",
                    s.containers, s.images, s.machines
                ),
            }
        })
        .collect()
}

pub struct CveView {
    pub cve: String,
    pub severity: String,
    pub sev_class: String,
    pub images: i64,
    pub containers: i64,
    pub machines: i64,
    /// Sources other than Inspector, labelled.
    pub sources: Vec<&'static str>,
    pub packages: String,
    pub packages_more: usize,
    pub score: String,
    /// Where the CVSS comes from (AWS, ENISA, cve.org).
    pub score_source: &'static str,
    pub epss: String,
    pub epss_source: &'static str,
    pub epss_high: bool,
    pub exploit: bool,
    pub fix: bool,
    pub last_in_use: String,
    pub is_new: bool,
    pub title: String,
    pub triage: TriageView,
    /// Its containers counted per decision (own or the CVE's).
    pub states: Vec<StateView>,
    /// (value, label) of each layer of its packages.
    pub layers: Vec<(&'static str, &'static str)>,
    /// Risk score rounded to the unit, `—` when none (023 FR-014).
    pub risk: String,
    /// Tranche of the score, 1 to 4 (0: no score), for the colour.
    pub risk_band: u8,
    /// The score rests on a field at the default: « contexte par défaut ».
    pub risk_defaulted: bool,
    /// Every occurrence is treated: greyed.
    pub risk_closed: bool,
    /// Tooltip: occurrence, element, I and E with origin, coefficient, G, formula, I × C.
    pub risk_title: String,
}

fn layer_pairs(values: &[String]) -> Vec<(&'static str, &'static str)> {
    crate::layers::LAYERS
        .iter()
        .filter(|l| values.iter().any(|v| v == l.as_str()))
        .map(|l| (l.as_str(), l.label()))
        .collect()
}

/// Count of CVEs of one layer in an image, linked to the filtered list.
pub struct LayerCount {
    pub value: &'static str,
    pub label: &'static str,
    pub total: i64,
    pub critical: i64,
    pub href: String,
}

fn cve_view(row: CveRow, settings: &crate::risk::RiskSettings) -> CveView {
    let more = row.packages.len().saturating_sub(2);
    let risk_title = row
        .top_risk()
        .map(|top| crate::risk::explain(top, row.risk_closed, row.cvss, &row.severity, settings))
        .unwrap_or_default();
    CveView {
        risk: row.risk.map(|r| format!("{}", r.round())).unwrap_or_else(|| "—".into()),
        risk_band: row.risk.map(crate::risk::band).unwrap_or(0),
        risk_defaulted: row.risk_defaulted(),
        risk_closed: row.risk_closed,
        risk_title,
        sev_class: sev_class(&row.severity),
        packages: row.packages.iter().take(2).cloned().collect::<Vec<_>>().join(", "),
        packages_more: more,
        score: row.cvss.map(|s| format!("{s:.1}")).unwrap_or_else(|| "—".into()),
        score_source: row.cvss_source.as_deref().map(crate::scores::source_label).unwrap_or_default(),
        epss_source: row.epss_source.as_deref().map(crate::scores::source_label).unwrap_or_default(),
        epss: row.epss.map(|s| format!("{:.1} %", s * 100.0)).unwrap_or_else(|| "—".into()),
        epss_high: row.epss.is_some_and(|e| e >= 0.1),
        last_in_use: fmt_dt(row.last_in_use.as_deref()),
        title: row
            .title
            .as_deref()
            .map(|t| t.trim_start_matches(&row.cve).trim_start_matches([' ', '-']).to_owned())
            .unwrap_or_default(),
        triage: triage_view(&row.cve, row.triage_status.as_deref(), row.note.as_deref()),
        states: state_views(&row.states),
        layers: layer_pairs(&row.layers),
        cve: row.cve,
        severity: row.severity,
        images: row.images,
        containers: row.containers,
        machines: row.machines,
        sources: row.sources.iter().filter(|s| *s != "inspector").map(|s| source_label(s)).collect(),
        exploit: row.exploit,
        fix: row.fix,
        is_new: row.is_new,
    }
}

/// Sources a finding can come from, as filter choices. Machine scans and SBOM
/// imports join this list when they produce findings (specs 019, 021).
pub const SOURCES: [(&str, &str); 3] = [
    ("inspector", "AWS Inspector"),
    (crate::defender::VM, "Microsoft Defender (machines)"),
    (crate::defender::CLOUD, "Microsoft Defender for Cloud"),
];

/// Label of a finding source.
pub fn source_label(source: &str) -> &'static str {
    match source {
        "inspector" => "AWS Inspector",
        crate::defender::VM => "Defender VM",
        crate::defender::CLOUD => "Defender for Cloud",
        _ => "?",
    }
}

pub struct SevBar {
    pub label: &'static str,
    pub class: String,
    pub count: usize,
    pub pct: String,
    pub href: String,
}

fn sev_bars(counts: &[usize; 5], base: &str, extra: &str) -> Vec<SevBar> {
    let total: usize = counts.iter().sum();
    SEVERITIES
        .iter()
        .zip(counts)
        .map(|(s, &c)| SevBar {
            label: s,
            class: s.to_ascii_lowercase(),
            count: c,
            pct: if total == 0 { "0".into() } else { format!("{:.2}", c as f64 * 100.0 / total as f64) },
            href: format!("{base}?severity={s}{extra}"),
        })
        .collect()
}

// ── CVE page (home) ──────────────────────────────────────────────────────

#[derive(Template)]
#[template(path = "cves.html")]
pub struct CvesPage {
    pub layout: Layout,
    pub filters: FilterView,
    pub heads: Vec<SortTh>,
    pub rows: Vec<CveView>,
    pub pager: Pager,
    pub summary: queries::Summary,
    pub bars: Vec<SevBar>,
    pub export_href: String,
    pub has_scan: bool,
}

const CVE_COLS: &[(&str, &str, bool)] = &[
    ("CVE", "cve", false),
    ("Sévérité", "severity", true),
    ("Images", "images", true),
    ("Conteneurs", "containers", true),
    ("Paquets", "packages", false),
    ("Score", "inspector_score", true),
    ("EPSS", "epss", true),
    ("Risque", "risk", true),
    ("Dernier usage", "last_in_use", true),
];

/// Order of the list: `sort=` when given, else the organisation's default (023 FR-011).
fn cve_ordering(params: &Params, default_sort: crate::risk::DefaultSort) -> (String, Dir) {
    let sorts: Vec<&str> = CVE_COLS.iter().map(|c| c.1).chain(["is_new", "triage_status", "exploit"]).collect();
    ordering(params, &sorts, (default_sort.as_str(), Dir::Desc))
}

/// The list's rows, filtered and sorted, ordered by severity without `sort=`.
#[cfg(test)]
pub fn filtered_cves(rows: Vec<CveRow>, params: &Params) -> Vec<CveRow> {
    select_cves(rows, params, crate::risk::DefaultSort::Severity, false).0
}

/// Filter and sort the rows. With `risk_min`, the rows whose score rests on a field at the
/// default are left out and counted (list), or kept (`keep_defaulted`, export) (FR-015).
pub fn select_cves(
    rows: Vec<CveRow>,
    params: &Params,
    default_sort: crate::risk::DefaultSort,
    keep_defaulted: bool,
) -> (Vec<CveRow>, usize) {
    let filters = Filters::from(params);
    let (sort, dir) = cve_ordering(params, default_sort);
    let mut rows: Vec<CveRow> = rows.into_iter().filter(|r| filters.cve(r)).collect();
    let mut hidden = 0;
    if filters.risk_min.is_some() && !filters.context_default && !keep_defaulted {
        let before = rows.len();
        rows.retain(|r| !r.risk_defaulted());
        hidden = before - rows.len();
    }
    rows.sort_by(|a, b| a.cve.cmp(&b.cve));
    let severity = |r: &CveRow| Key::Num(f64::from(sev_rank(&r.severity)) + r.cvss.unwrap_or(0.0) / 100.0);
    if sort == "risk" {
        // Equal scores: the order of the severity sort, then the CVE.
        sort_rows(&mut rows, Dir::Desc, severity);
    }
    sort_rows(&mut rows, dir, |r| match sort.as_str() {
        "cve" => text(Some(&r.cve)),
        "severity" => severity(r),
        "risk" => num(r.risk),
        "images" => Key::Num(r.images as f64),
        "containers" => Key::Num(r.containers as f64),
        "packages" => text(r.packages.first().map(String::as_str)),
        "inspector_score" => num(r.cvss),
        "epss" => num(r.epss),
        "last_in_use" => text(r.last_in_use.as_deref()),
        "is_new" => Key::Num(f64::from(u8::from(r.is_new))),
        "exploit" => Key::Num(f64::from(u8::from(r.exploit))),
        _ => text(r.triage_status.as_deref()),
    });
    (rows, hidden)
}

pub async fn cves_page(State(state): State<AppState>, Extension(user): Extension<CurrentUser>, uri: Uri) -> PageResult {
    let params = Params::parse(uri.path(), uri.query());
    let chosen = params.get("entity").and_then(|v| v.parse::<i64>().ok());
    let label = params.get("label").unwrap_or_default().to_owned();
    let (name, org) = (user.name.clone(), user.org);
    let wanted = label.clone();
    let filters = Filters::from(&params);
    let wanted_application = filters.clone();
    let read_applications = user.access.can(crate::tenant::Domain::Applications, crate::tenant::READ);
    let (mut rows, mut images, has_scan, entities, label_choices, applications, settings) =
        db::run(&state.pool, move |conn| {
            let scope = crate::entities::visible(conn, &name, org, chosen)?;
            let mut rows = queries::cve_rows(conn)?;
            let mut images = queries::image_rows(conn)?;
            // One graph for the score and the application filter (023 FR-013).
            let mut scorer = crate::risk::Scorer::load(conn)?;
            if let Some(scope) = &scope {
                rows.retain(|r| r.repos.iter().any(|repo| scope.allows(repo)));
                images.retain(|i| scope.allows(&i.repo));
            }
            let application = application_occurrences_in(scorer.graph(), &wanted_application);
            if let Some(occurrences) = &application {
                keep_application(&mut rows, occurrences, scope.as_ref());
                images.retain(|i| occurrences.contains(&i.repo));
            }
            let all = crate::kpi::labels(conn)?;
            let mut repositories = None;
            if !wanted.is_empty() {
                let repos = crate::kpi::repositories_with(&all, &wanted);
                rows.retain(|r| r.repos.iter().any(|repo| repos.contains(repo)));
                images.retain(|i| repos.contains(&i.repo));
                repositories = Some(repos);
            }
            // The score of a row is the maximum over the occurrences of the scope only.
            scorer.score_rows(&mut rows);
            RiskScope { entity: scope, repositories, application }.apply(&mut rows);
            Ok((
                rows,
                images,
                queries::current_scans(conn)?.0.is_some(),
                crate::entities::list(conn, org)?,
                crate::kpi::label_choices(&all),
                if read_applications { crate::applications::list(conn)? } else { Vec::new() },
                *scorer.settings(),
            ))
        })
        .await?;
    rows.shrink_to_fit();
    images.shrink_to_fit();
    let summary = queries::summary(&rows, &images);
    let (sort, dir) = cve_ordering(&params, settings.default_sort);
    let (rows, risk_hidden) = select_cves(rows, &params, settings.default_sort, false);
    let (rows, pager) = paginate(rows, &params);
    let page = CvesPage {
        layout: layout(&state, &user, "Vulnérabilités", "cves").await?,
        filters: FilterView {
            entities: entities
                .iter()
                .map(|e| {
                    let label = format!("{}{}", "· ".repeat((e.depth - 1) as usize), e.name);
                    (e.id.to_string(), label, chosen == Some(e.id))
                })
                .collect(),
            labels: label_choices.into_iter().map(|l| (l.clone(), l == label)).collect(),
            applications: applications
                .into_iter()
                .map(|a| (a.id.to_string(), a.name, filters.application == Some(a.id)))
                .collect(),
            active: filters.active() || filters.application.is_some(),
            show_risk: true,
            risk_hidden,
            ..filter_view(&params, &filters, true, &["new", "exploit", "fix"])
        },
        heads: headers(&params, &sort, dir, CVE_COLS),
        rows: rows.into_iter().map(|r| cve_view(r, &settings)).collect(),
        pager,
        bars: sev_bars(&summary.by_severity, "/", ""),
        summary,
        export_href: format!("/export/cves.csv{}", params.query_string()),
        has_scan,
    };
    render(&page)
}

// ── Images ───────────────────────────────────────────────────────────────

pub struct ArtefactView {
    pub name: String,
    pub packages: Vec<(String, String)>,
    pub worst_class: String,
    pub cves: Vec<ArtefactCveView>,
}

pub struct ArtefactCveView {
    pub cve: String,
    pub severity: String,
    pub sev_class: String,
    pub paths: Vec<String>,
    pub triage: String,
    pub triage_class: String,
    pub note: String,
}

pub struct ImageView {
    pub repo: String,
    pub hash: String,
    pub short_hash: String,
    pub tags: Vec<String>,
    pub in_use: i64,
    pub lambdas: Vec<String>,
    pub containers: Vec<queries::Container>,
    pub last_in_use: String,
    pub cve_count: i64,
    pub sev_max: String,
    pub sev_class: String,
    pub artefact_count: i64,
    pub bars: Vec<SevBar>,
    pub artefacts: Vec<ArtefactView>,
    pub layer_counts: Vec<LayerCount>,
    /// Effective importance and exposure of its repository and their origin, read only
    /// (023 FR-016), with « Classer » (application of origin) or « Rattacher » (027).
    pub context: ImageContext,
}

#[derive(Default)]
pub struct ImageContext {
    pub values: String,
    pub origin: String,
    pub defaulted: bool,
    /// Empty: no link (no read right on the applications).
    pub href: String,
    pub action: &'static str,
}

impl ImageContext {
    fn of(graph: &crate::context::Graph, repository: &str, links: bool) -> ImageContext {
        let e = graph.resolve(crate::context::Level::Image, repository);
        let (values, origin) = graph.describe(&e);
        let defaulted = e.importance.defaulted() || e.exposure.defaulted();
        let application = e.importance.application.or(e.exposure.application).filter(|_| e.attached);
        let (action, href) = match application {
            Some(id) => ("Classer", format!("/applications/{id}")),
            None => ("Rattacher", crate::risk::attach_href(crate::context::Level::Image, repository)),
        };
        ImageContext {
            values,
            origin,
            defaulted,
            href: if links { href } else { String::new() },
            action: if links { action } else { "" },
        }
    }
}

fn image_view(row: ImageRow, groups: Vec<queries::ArtefactGroup>) -> ImageView {
    let counts: [usize; 5] = row.sev_counts.map(|c| c.max(0) as usize);
    let repo_q: String = url::form_urlencoded::byte_serialize(row.repo.as_bytes()).collect();
    let layer_counts = crate::layers::LAYERS
        .iter()
        .filter_map(|l| {
            let c = row.layer_counts.get(l.as_str())?;
            Some(LayerCount {
                value: l.as_str(),
                label: l.label(),
                total: c.iter().sum(),
                critical: c[0],
                href: format!("/?repo={repo_q}&layer={}", l.as_str()),
            })
        })
        .filter(|c| c.total > 0)
        .collect();
    ImageView {
        layer_counts,
        context: ImageContext::default(),
        bars: sev_bars(&counts, "/", &format!("&repo={repo_q}")),
        short_hash: short_hash(&row.hash),
        sev_class: sev_class(&row.sev_max),
        last_in_use: fmt_dt(row.last_in_use.as_deref()),
        artefacts: groups
            .into_iter()
            .map(|g| ArtefactView {
                name: g.artefact.unwrap_or_else(|| "— sans artéfact —".into()),
                packages: g.packages.into_iter().map(|(n, v)| (n.unwrap_or_default(), v.unwrap_or_default())).collect(),
                worst_class: sev_class(&g.worst),
                cves: g
                    .cves
                    .into_iter()
                    .map(|c| ArtefactCveView {
                        sev_class: sev_class(&c.severity),
                        paths: c.paths.into_iter().flatten().collect(),
                        triage: c.triage_status.as_deref().map(triage_label).unwrap_or("Dette").to_owned(),
                        triage_class: c.triage_status.clone().unwrap_or_else(|| "none".into()),
                        note: c.note.unwrap_or_default(),
                        cve: c.cve,
                        severity: c.severity,
                    })
                    .collect(),
            })
            .collect(),
        repo: row.repo,
        hash: row.hash,
        tags: row.tags,
        in_use: row.in_use,
        lambdas: row.lambdas,
        containers: row.containers,
        cve_count: row.cve_count,
        sev_max: row.sev_max,
        artefact_count: row.artefact_count,
    }
}

const IMAGE_COLS: &[(&str, &str, bool)] = &[
    ("Image", "repo", false),
    ("Conteneurs", "in_use", true),
    ("Dernier usage", "last_in_use", true),
    ("CVE", "cve_count", true),
    ("Sévérité max", "sev_max", true),
    ("Artéfacts", "artefact_count", true),
];

fn select_images(rows: Vec<ImageRow>, params: &Params) -> Vec<ImageRow> {
    let f = Filters::from(params);
    let (sort, dir) = ordering(params, &IMAGE_COLS.iter().map(|c| c.1).collect::<Vec<_>>(), ("sev_max", Dir::Desc));
    let mut rows: Vec<ImageRow> = rows
        .into_iter()
        .filter(|r| {
            f.severity(&r.sev_max)
                && f.image(r)
                && f.repo_match(Some(&r.repo))
                && f.text(&[Some(&r.repo), Some(&r.hash), Some(&r.tags.join(" "))])
        })
        .collect();
    rows.sort_by(|a, b| (&a.repo, &a.hash).cmp(&(&b.repo, &b.hash)));
    sort_rows(&mut rows, dir, |r| match sort.as_str() {
        "repo" => text(Some(&r.repo)),
        "in_use" => Key::Num(r.in_use as f64),
        "last_in_use" => text(r.last_in_use.as_deref()),
        "cve_count" => Key::Num(r.cve_count as f64),
        "artefact_count" => Key::Num(r.artefact_count as f64),
        _ => Key::Num(f64::from(sev_rank(&r.sev_max)) * 10_000.0 + r.cve_count as f64),
    });
    rows
}

#[derive(Template)]
#[template(path = "images.html")]
pub struct ImagesPage {
    pub layout: Layout,
    pub filters: FilterView,
    pub heads: Vec<SortTh>,
    pub rows: Vec<ImageView>,
    pub pager: Pager,
    pub print_href: String,
}

pub async fn images_page(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    uri: Uri,
) -> PageResult {
    let params = Params::parse(uri.path(), uri.query());
    let p = params.clone();
    let (name, org) = (user.name.clone(), user.org);
    let links = user.access.can(crate::tenant::Domain::Applications, crate::tenant::READ);
    let (rows, pager) = db::run(&state.pool, move |conn| {
        let mut all = queries::image_rows(conn)?;
        // Members limited to entities see their images only.
        if let Some(scope) = crate::entities::visible(conn, &name, org, None)? {
            all.retain(|i| scope.allows(&i.repo));
        }
        let rows = select_images(all, &p);
        let (rows, pager) = paginate(rows, &p);
        // Same graph and coefficients as the score (`GRAPH_QUERIES` + 1 queries).
        let graph = crate::risk::graph(conn)?.0;
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let groups = queries::image_detail(conn, &row.repo, &row.hash)?;
            let context = ImageContext::of(&graph, &row.repo, links);
            out.push(ImageView { context, ..image_view(row, groups) });
        }
        Ok((out, pager))
    })
    .await?;
    let filters = Filters::from(&params);
    let (sort, dir) = ordering(&params, &IMAGE_COLS.iter().map(|c| c.1).collect::<Vec<_>>(), ("sev_max", Dir::Desc));
    let page = ImagesPage {
        layout: layout(&state, &user, "Images", "images").await?,
        filters: filter_view(&params, &filters, false, &[]),
        heads: headers(&params, &sort, dir, IMAGE_COLS),
        rows,
        pager,
        print_href: format!("/images/print{}", params.query_string()),
    };
    render(&page)
}

#[derive(Template)]
#[template(path = "images_print.html")]
pub struct ImagesPrint {
    pub generated: String,
    pub scan: String,
    pub rows: Vec<ImageView>,
    pub cve_total: usize,
    pub filtered: bool,
}

/// Every image unrolled (artefacts → CVEs → paths) for print / PDF.
pub async fn images_print(State(state): State<AppState>, uri: Uri) -> PageResult {
    let params = Params::parse("/images", uri.query());
    let all = params.get("all") == Some("1");
    let p = params.clone();
    let (rows, scan) = db::run(&state.pool, move |conn| {
        let rows = queries::image_rows(conn)?;
        let rows = if all { rows } else { select_images(rows, &p) };
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let groups = queries::image_detail(conn, &row.repo, &row.hash)?;
            out.push(image_view(row, groups));
        }
        let scan = queries::scan_history(conn, 50)?
            .into_iter()
            .find(|s| s.status == "success")
            .map(|s| format!("scan #{} du {}", s.id, fmt_dt(s.started_at.as_deref())))
            .unwrap_or_else(|| "aucun scan réussi".into());
        Ok((out, scan))
    })
    .await?;
    let cve_total = rows.iter().map(|r| r.cve_count as usize).sum();
    render(&ImagesPrint {
        generated: Utc::now().format("%Y-%m-%d %H:%M UTC").to_string(),
        scan,
        rows,
        cve_total,
        filtered: !all && Filters::from(&params).active(),
    })
}

// ── Treatment report ─────────────────────────────────────────────────────

pub struct ReportEntry {
    pub at: String,
    pub cve: String,
    pub severity: String,
    pub sev_class: String,
    pub title: String,
    pub description: String,
    pub scores: String,
    pub packages: String,
    /// Absent from the current scan: details are those still known.
    pub gone: bool,
    pub entities: Vec<String>,
    pub assets: Vec<String>,
    pub scope: String,
    pub decision: String,
    pub previous: String,
    pub by: String,
    pub note: String,
}

#[derive(Template)]
#[template(path = "triage_report.html")]
pub struct TriageReport {
    pub generated: String,
    pub from: String,
    pub to: String,
    pub entries: Vec<ReportEntry>,
    pub people: usize,
}

fn report_day(params: &Params, key: &str) -> Option<chrono::NaiveDate> {
    params.get(key).and_then(|v| chrono::NaiveDate::parse_from_str(v, "%Y-%m-%d").ok())
}

/// Decisions taken between two dates (both included), in order, for print / PDF.
pub async fn triage_report(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    uri: Uri,
) -> PageResult {
    let params = Params::parse(uri.path(), uri.query());
    let today = Utc::now().date_naive();
    let to = report_day(&params, "to").unwrap_or(today);
    let from = report_day(&params, "from").unwrap_or(to - chrono::Duration::days(30));
    let (from, to) = if from <= to { (from, to) } else { (to, from) };
    let start = from.and_hms_opt(0, 0, 0).unwrap_or_default().and_utc();
    let end = (to + chrono::Duration::days(1)).and_hms_opt(0, 0, 0).unwrap_or_default().and_utc();
    let (name, org) = (user.name.clone(), user.org);
    let (journal, rows, entities, scope) = db::run(&state.pool, move |conn| {
        Ok((
            queries::triage_journal(conn, start, end)?,
            queries::cve_rows(conn)?,
            crate::entities::list(conn, org)?,
            crate::entities::visible(conn, &name, org, None)?,
        ))
    })
    .await?;
    let lookup: std::collections::HashMap<&str, &CveRow> = rows.iter().map(|r| (r.cve.as_str(), r)).collect();
    let mut entries = Vec::with_capacity(journal.len());
    for e in journal {
        let row = lookup.get(e.cve.as_str()).copied();
        // The repositories the decision is about: its own, or every one touched by the CVE.
        let repos: Vec<String> = match (&e.repository, row) {
            (Some(r), _) => vec![r.clone()],
            (None, Some(row)) => row.repos.clone(),
            (None, None) => Vec::new(),
        };
        if let Some(scope) = &scope
            && !repos.iter().any(|r| scope.allows(r))
        {
            continue;
        }
        let mut names = BTreeSet::new();
        for repo in &repos {
            names.extend(crate::entities::owners(&entities, repo).into_iter().map(str::to_owned));
        }
        let mut assets = repos;
        if e.repository.is_none()
            && let Some(row) = row
            && row.machines > 0
        {
            assets.push(format!("{} machine{}", row.machines, if row.machines > 1 { "s" } else { "" }));
        }
        let severity = row.map(|r| r.severity.clone()).unwrap_or_else(|| "—".into());
        let mut scores = Vec::new();
        if let Some(c) = row.and_then(|r| r.cvss) {
            scores.push(format!("CVSS {c:.1}"));
        }
        if let Some(p) = row.and_then(|r| r.epss) {
            scores.push(format!("EPSS {:.1} %", p * 100.0));
        }
        if row.is_some_and(|r| r.exploit) {
            scores.push("exploit public".into());
        }
        if row.is_some_and(|r| r.fix) {
            scores.push("correctif disponible".into());
        }
        entries.push(ReportEntry {
            at: e.changed_at.format("%Y-%m-%d %H:%M").to_string(),
            sev_class: severity.to_ascii_lowercase(),
            severity,
            title: row.and_then(|r| r.title.clone()).unwrap_or_default(),
            description: row.and_then(|r| r.description.clone()).unwrap_or_default(),
            scores: scores.join(" · "),
            packages: row.map(|r| r.packages.join(", ")).unwrap_or_default(),
            gone: row.is_none(),
            entities: names.into_iter().collect(),
            assets,
            scope: match &e.repository {
                Some(r) => format!("dépôt {r}"),
                None => "toute la CVE".into(),
            },
            decision: match e.new_status.as_deref() {
                Some(s) => triage_label(s).to_owned(),
                None => "Décision retirée".into(),
            },
            previous: e.old_status.as_deref().map(triage_label).unwrap_or("À trier").to_owned(),
            by: e.changed_by.unwrap_or_else(|| "—".into()),
            note: e.note.unwrap_or_default(),
            cve: e.cve,
        });
    }
    let people = entries.iter().map(|e| e.by.as_str()).collect::<BTreeSet<_>>().len();
    render(&TriageReport {
        generated: Utc::now().format("%Y-%m-%d %H:%M UTC").to_string(),
        from: from.to_string(),
        to: to.to_string(),
        entries,
        people,
    })
}

// ── Paths ────────────────────────────────────────────────────────────────

pub struct PathView {
    pub repo: String,
    pub tags: Vec<String>,
    pub file_path: Option<String>,
    pub package: String,
    pub version: String,
    pub manager: String,
    pub cve: String,
    pub severity: String,
    pub sev_class: String,
    pub fixed_in: String,
    pub triage: String,
    pub triage_class: String,
}

const PATH_COLS: &[(&str, &str, bool)] = &[
    ("Image", "repo", false),
    ("Chemin", "file_path", false),
    ("Paquet", "package", false),
    ("Version", "version", false),
    ("Gestionnaire", "package_manager", false),
    ("CVE", "cve", false),
    ("Sévérité", "severity", true),
    ("Corrigé en", "fixed_in", false),
    ("Triage", "triage_status", false),
];

#[derive(Template)]
#[template(path = "paths.html")]
pub struct PathsPage {
    pub layout: Layout,
    pub filters: FilterView,
    pub heads: Vec<SortTh>,
    pub rows: Vec<PathView>,
    pub pager: Pager,
}

pub async fn paths_page(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    uri: Uri,
) -> PageResult {
    let params = Params::parse(uri.path(), uri.query());
    let f = Filters::from(&params);
    let needs_cves = f.reveals.iter().any(|r| r != "no_path");
    let (paths, cves) = db::run(&state.pool, move |conn| {
        Ok((queries::path_rows(conn)?, if needs_cves { queries::cve_rows(conn)? } else { Vec::new() }))
    })
    .await?;
    let lookup: std::collections::HashMap<&str, &CveRow> = cves.iter().map(|c| (c.cve.as_str(), c)).collect();
    let mut rows: Vec<PathRow> = paths
        .into_iter()
        .filter(|r| {
            f.severity(&r.severity)
                && f.triage(r.triage_status.as_deref())
                && (!f.reveals.contains("no_path") || r.file_path.is_none())
                && f.repo_match(r.repo.as_deref())
                && (!needs_cves
                    || lookup.get(r.cve.as_str()).is_some_and(|c| {
                        (!f.reveals.contains("new") || c.is_new)
                            && (!f.reveals.contains("exploit") || c.exploit)
                            && (!f.reveals.contains("fix") || c.fix)
                    }))
                && f.text(&[
                    Some(&r.cve),
                    r.package.as_deref(),
                    r.version.as_deref(),
                    r.package_manager.as_deref(),
                    r.file_path.as_deref(),
                    r.fixed_in.as_deref(),
                    r.repo.as_deref(),
                    Some(&r.tags.join(" ")),
                ])
        })
        .collect();
    let (sort, dir) = ordering(&params, &PATH_COLS.iter().map(|c| c.1).collect::<Vec<_>>(), ("file_path", Dir::Asc));
    sort_rows(&mut rows, dir, |r| match sort.as_str() {
        "repo" => text(r.repo.as_deref()),
        "package" => text(r.package.as_deref()),
        "version" => text(r.version.as_deref()),
        "package_manager" => text(r.package_manager.as_deref()),
        "cve" => text(Some(&r.cve)),
        "severity" => Key::Num(f64::from(sev_rank(&r.severity))),
        "fixed_in" => text(r.fixed_in.as_deref()),
        "triage_status" => text(r.triage_status.as_deref()),
        _ => text(r.file_path.as_deref()),
    });
    let (rows, pager) = paginate(rows, &params);
    let page = PathsPage {
        layout: layout(&state, &user, "Chemins", "paths").await?,
        filters: filter_view(&params, &f, true, &["new", "exploit", "fix", "no_path"]),
        heads: headers(&params, &sort, dir, PATH_COLS),
        rows: rows
            .into_iter()
            .map(|r| PathView {
                repo: r.repo.unwrap_or_default(),
                tags: r.tags,
                file_path: r.file_path,
                package: r.package.unwrap_or_else(|| "—".into()),
                version: r.version.unwrap_or_else(|| "—".into()),
                manager: r.package_manager.unwrap_or_else(|| "—".into()),
                sev_class: sev_class(&r.severity),
                severity: r.severity,
                cve: r.cve,
                fixed_in: r.fixed_in.filter(|v| v != "NotAvailable").unwrap_or_else(|| "—".into()),
                triage: r.triage_status.as_deref().map(triage_label).unwrap_or("Dette").to_owned(),
                triage_class: r.triage_status.unwrap_or_else(|| "none".into()),
            })
            .collect(),
        pager,
    };
    render(&page)
}

// ── Diff ─────────────────────────────────────────────────────────────────

pub struct DiffCveView {
    pub cve: String,
    pub severity: String,
    pub sev_class: String,
    pub triage: String,
    /// Triage status, or `none`, for the pill colour.
    pub triage_class: String,
    /// Gone because its machines left the Defender review scope, not fixed.
    pub out_of_scope: bool,
}

pub struct UsageView {
    pub repo: String,
    pub short_hash: String,
    pub old: String,
    pub new: String,
    pub delta: String,
    pub up: bool,
}

#[derive(Template)]
#[template(path = "diff.html")]
pub struct DiffPage {
    pub layout: Layout,
    pub available: bool,
    pub new: Vec<DiffCveView>,
    pub gone: Vec<DiffCveView>,
    pub usage: Vec<UsageView>,
}

pub async fn diff_page(State(state): State<AppState>, Extension(user): Extension<CurrentUser>) -> PageResult {
    let diff = db::run(&state.pool, |conn| queries::diff(conn)).await?;
    let conv = |v: Vec<queries::DiffCve>| -> Vec<DiffCveView> {
        v.into_iter()
            .map(|c| DiffCveView {
                sev_class: sev_class(&c.severity),
                triage_class: c.triage_status.clone().unwrap_or_else(|| "none".into()),
                triage: c.triage_status.as_deref().map(triage_label).unwrap_or("Dette").to_owned(),
                out_of_scope: c.out_of_scope,
                cve: c.cve,
                severity: c.severity,
            })
            .collect()
    };
    let page = DiffPage {
        layout: layout(&state, &user, "Différentiel", "diff").await?,
        available: diff.available,
        new: conv(diff.new),
        gone: conv(diff.gone),
        usage: diff
            .usage
            .into_iter()
            .map(|u| UsageView {
                short_hash: short_hash(&u.hash),
                repo: u.repo,
                old: fmt_opt(u.old),
                new: fmt_opt(u.new),
                delta: format!("{:+}", u.delta),
                up: u.delta > 0,
            })
            .collect(),
    };
    render(&page)
}

// ── Debt ─────────────────────────────────────────────────────────────────

#[derive(Template)]
#[template(path = "debt.html")]
pub struct DebtPage {
    pub layout: Layout,
    pub total: usize,
    pub triaged: usize,
    pub progress: String,
    pub bars: Vec<SevBar>,
    pub rows: Vec<CveView>,
    pub pager: Pager,
}

pub async fn debt_page(State(state): State<AppState>, Extension(user): Extension<CurrentUser>, uri: Uri) -> PageResult {
    let params = Params::parse(uri.path(), uri.query());
    let (rows, images) =
        db::run(&state.pool, |conn| Ok((queries::cve_rows(conn)?, queries::image_rows(conn)?))).await?;
    let summary = queries::summary(&rows, &images);
    let mut debt: Vec<CveRow> = rows.into_iter().filter(CveRow::in_debt).collect();
    // Worst first: severity, then exploitability, then reach.
    debt.sort_by(|a, b| {
        sev_rank(&b.severity)
            .cmp(&sev_rank(&a.severity))
            .then(b.exploit.cmp(&a.exploit))
            .then(b.containers.cmp(&a.containers))
            .then(a.cve.cmp(&b.cve))
    });
    let (debt, pager) = paginate(debt, &params);
    let page = DebtPage {
        layout: layout(&state, &user, "Dette", "debt").await?,
        total: summary.debt,
        triaged: summary.triaged,
        progress: if summary.cves == 0 {
            "0".into()
        } else {
            format!("{:.0}", summary.triaged as f64 * 100.0 / summary.cves as f64)
        },
        bars: sev_bars(&summary.debt_by_severity, "/", "&triage=untreated"),
        rows: debt.into_iter().map(|r| cve_view(r, &crate::risk::RiskSettings::standard())).collect(),
        pager,
    };
    render(&page)
}

// ── Scans ────────────────────────────────────────────────────────────────

pub struct ScanView {
    pub id: i64,
    pub started: String,
    pub duration: String,
    pub status: String,
    pub status_label: &'static str,
    pub error: String,
    pub findings: String,
    pub cves: String,
    pub credentials: String,
    pub region: String,
    pub scope: String,
    pub warning: String,
}

#[derive(Template)]
#[template(path = "scans.html")]
pub struct ScansPage {
    pub layout: Layout,
    pub scans: Vec<ScanView>,
    pub running: bool,
    pub interval: String,
    pub scope: &'static str,
    pub regions: Vec<(String, String, bool)>,
}

/// Region choices for a `<select>`: the known list, plus the current value
/// when it is a region Pathos does not list (opt-in regions).
fn region_options(current: &str) -> Vec<(String, String, bool)> {
    let mut out: Vec<(String, String, bool)> = settings::REGIONS
        .iter()
        .map(|(code, label)| ((*code).to_owned(), format!("{label} — {code}"), *code == current))
        .collect();
    if !out.iter().any(|(_, _, selected)| *selected) {
        out.insert(0, (current.to_owned(), current.to_owned(), true));
    }
    out
}

pub async fn scans_page(State(state): State<AppState>, Extension(user): Extension<CurrentUser>) -> PageResult {
    let history = db::run(&state.pool, |conn| queries::scan_history(conn, 200)).await?;
    let default_region = state.config.aws_region.clone();
    let current = db::run(&state.pool, move |conn| settings::load(conn, &default_region)).await?;
    let running = history.iter().any(|s| s.status == "running");
    let interval = state.config.scan_interval_hours;
    let page = ScansPage {
        layout: layout(&state, &user, "Scans", "scans").await?,
        running,
        regions: region_options(&current.region),
        scope: current.scope.as_str(),
        interval: if interval <= 0.0 { "désactivée".into() } else { format!("toutes les {interval} h") },
        scans: history
            .into_iter()
            .map(|s| ScanView {
                id: s.id,
                started: fmt_dt(s.started_at.as_deref()),
                duration: fmt_duration(s.started_at.as_deref(), s.finished_at.as_deref()),
                status_label: status_label(&s.status),
                status: s.status,
                error: s.error.unwrap_or_default(),
                findings: fmt_opt(s.findings_count),
                cves: fmt_opt(s.cve_count),
                region: s.region.unwrap_or_else(|| "—".into()),
                scope: s
                    .scope
                    .as_deref()
                    .and_then(settings::Scope::parse)
                    .map_or("—", |scope| match scope {
                        settings::Scope::InUse => "Utilisées",
                        settings::Scope::All => "Toutes",
                    })
                    .to_owned(),
                warning: s.warning.unwrap_or_default(),
                credentials: match s.credentials.as_deref() {
                    Some("sso") => "SSO",
                    Some("fallback") => "Clés de secours",
                    Some("ambient") => "Environnement",
                    _ => "—",
                }
                .to_owned(),
            })
            .collect(),
    };
    render(&page)
}

// ── AWS access ───────────────────────────────────────────────────────────

#[derive(Template)]
#[template(path = "aws.html")]
pub struct AwsPage {
    pub layout: Layout,
    pub region: String,
    pub scope: &'static str,
    pub sso_configured: bool,
    pub sso_start_url: String,
    pub sso_account: String,
    pub sso_role: String,
    pub sso_valid: bool,
    pub sso_expires: String,
    pub fallback_present: bool,
    pub fallback_account: String,
    pub fallback_principal: String,
    pub fallback_validated: String,
    pub fallback_hint: String,
    pub origin: &'static str,
    pub origin_key: &'static str,
}

pub async fn aws_page(State(state): State<AppState>, Extension(user): Extension<CurrentUser>) -> PageResult {
    if !user.access.can(crate::tenant::Domain::Connectors, crate::tenant::READ) {
        return Ok(forbidden());
    }
    let sso = state.credentials.sso_status().await;
    let fallback = state.credentials.fallback_summary().await?;
    let origin = state.credentials.planned_origin().await;
    let cfg = state.credentials.sso_config();
    let default_region = state.config.aws_region.clone();
    let current = db::run(&state.pool, move |conn| settings::load(conn, &default_region)).await?;
    let page = AwsPage {
        layout: layout(&state, &user, "Accès AWS", "admin").await?,
        region: settings::region_label(&current.region),
        scope: current.scope.label(),
        sso_configured: sso.configured,
        sso_start_url: cfg.map(|c| c.start_url.clone()).unwrap_or_default(),
        sso_account: cfg.map(|c| c.account_id.clone()).unwrap_or_default(),
        sso_role: cfg.map(|c| c.role_name.clone()).unwrap_or_default(),
        sso_valid: sso.valid,
        sso_expires: fmt_dt(sso.expires_at.as_deref()),
        fallback_present: fallback.present,
        fallback_account: fallback.account_id.unwrap_or_else(|| "—".into()),
        fallback_principal: fallback.principal_arn.unwrap_or_else(|| "—".into()),
        fallback_validated: fmt_dt(fallback.validated_at.as_deref()),
        fallback_hint: fallback.access_key_hint.unwrap_or_default(),
        origin: origin.label(),
        origin_key: origin.as_str(),
    };
    render(&page)
}

// ── Administration ───────────────────────────────────────────────────────

pub struct AdminUserView {
    pub username: String,
    pub admin: bool,
    pub is_self: bool,
    pub created: String,
    pub password_changed: String,
    pub sessions: i64,
}

#[derive(Template)]
#[template(path = "admin.html")]
pub struct AdminPage {
    pub layout: Layout,
    pub users: Vec<AdminUserView>,
    pub copilot: bool,
    pub copilot_available: bool,
    pub copilot_url: &'static str,
    pub cvss_highest: bool,
    pub auto_triage_threshold: u8,
    pub quality_gate: bool,
    pub sonar_configured: bool,
    pub min_password: usize,
}

fn forbidden() -> Response {
    (
        StatusCode::FORBIDDEN,
        Html("<h1>Accès refusé</h1><p>L'administration est réservée aux administrateurs. <a href=\"/\">Retour</a></p>"),
    )
        .into_response()
}

pub async fn admin_page(State(state): State<AppState>, Extension(user): Extension<CurrentUser>) -> PageResult {
    if !user.admin {
        return Ok(forbidden());
    }
    let (users, options, sonar) = db::run(&state.pool, |conn| {
        Ok((crate::admin::list_users(conn)?, crate::admin::load_options(conn)?, crate::sonar::summary(conn)?))
    })
    .await?;
    let page = AdminPage {
        layout: layout(&state, &user, "Administration", "admin").await?,
        users: users
            .into_iter()
            .map(|u| AdminUserView {
                is_self: u.username == user.name,
                created: fmt_dt(Some(&u.created_at)),
                password_changed: fmt_dt(Some(&u.password_changed_at)),
                username: u.username,
                admin: u.admin,
                sessions: u.sessions,
            })
            .collect(),
        copilot: options.copilot,
        copilot_available: crate::admin::COPILOT_AVAILABLE,
        copilot_url: crate::admin::COPILOT_URL,
        cvss_highest: options.cvss_highest,
        auto_triage_threshold: options.auto_triage_threshold,
        quality_gate: options.quality_gate,
        sonar_configured: sonar.present,
        min_password: auth::MIN_PASSWORD_LEN,
    };
    render(&page)
}

// ── SonarQube ────────────────────────────────────────────────────────────

#[derive(Template)]
#[template(path = "sonar.html")]
pub struct SonarPage {
    pub layout: Layout,
    pub present: bool,
    pub url: String,
    pub organization: String,
    pub server_version: String,
    pub validated: String,
    pub links: usize,
    pub insecure_tls: bool,
}

pub async fn sonar_page(State(state): State<AppState>, Extension(user): Extension<CurrentUser>) -> PageResult {
    if !user.access.can(crate::tenant::Domain::Connectors, crate::tenant::READ) {
        return Ok(forbidden());
    }
    let (summary, links) =
        db::run(&state.pool, |conn| Ok((crate::sonar::summary(conn)?, crate::sonar::links(conn)?.len()))).await?;
    let page = SonarPage {
        layout: layout(&state, &user, "SonarQube", "admin").await?,
        present: summary.present,
        url: summary.url.unwrap_or_default(),
        organization: summary.organization.unwrap_or_default(),
        server_version: summary.server_version.unwrap_or_else(|| "—".into()),
        validated: fmt_dt(summary.validated_at.as_deref()),
        links,
        insecure_tls: summary.insecure_tls,
    };
    render(&page)
}

#[derive(Template)]
#[template(path = "network.html")]
pub struct NetworkPage {
    pub layout: Layout,
    pub variables: Vec<(String, String)>,
    pub extra_ca: String,
    pub defaults: String,
    pub max_targets: usize,
}

pub async fn network_page(State(state): State<AppState>, Extension(user): Extension<CurrentUser>) -> PageResult {
    if !user.admin {
        return Ok(forbidden());
    }
    let urls = db::run(&state.pool, |conn| Ok(crate::code_urls(conn))).await?;
    let env = crate::netcheck::ProxyEnv::from_env();
    let page = NetworkPage {
        layout: layout(&state, &user, "Réseau", "admin").await?,
        variables: env.variables(),
        extra_ca: state.config.extra_ca_file.as_ref().map_or_else(|| "(aucune)".into(), |p| p.display().to_string()),
        defaults: crate::netcheck::default_targets(&state.config, &urls).join("\n"),
        max_targets: crate::netcheck::MAX_TARGETS,
    };
    render(&page)
}

#[derive(Template)]
#[template(path = "gitlab.html")]
pub struct GitlabPage {
    pub layout: Layout,
    pub present: bool,
    pub url: String,
    pub server_version: String,
    pub user: String,
    pub validated: String,
    pub insecure_tls: bool,
}

#[derive(Template)]
#[template(path = "gitea.html")]
pub struct GiteaPage {
    pub layout: Layout,
    pub present: bool,
    pub url: String,
    pub server_version: String,
    pub user: String,
    pub validated: String,
    pub insecure_tls: bool,
}

#[derive(Template)]
#[template(path = "layer_rules.html")]
pub struct LayersPage {
    pub layout: Layout,
    pub rules: Vec<crate::layers::Rule>,
    pub conflicts: std::collections::BTreeMap<i64, Vec<i64>>,
    pub layers: Vec<(&'static str, &'static str)>,
    pub images_read: i64,
    pub last_read: String,
}

impl LayersPage {
    pub fn conflict_text(&self, id: &i64) -> String {
        self.conflicts
            .get(id)
            .map(|c| c.iter().map(|i| format!("n° {i}")).collect::<Vec<_>>().join(", "))
            .unwrap_or_default()
    }
}

pub async fn layers_page(State(state): State<AppState>, Extension(user): Extension<CurrentUser>) -> PageResult {
    if !user.access.can(crate::tenant::Domain::Connectors, crate::tenant::READ) {
        return Ok(forbidden());
    }
    let (rules, images_read, last_read) = db::run(&state.pool, |conn| {
        let rules = crate::layers::Rules::load(conn)?;
        let (n, at): (i64, Option<String>) =
            conn.query_row("SELECT COUNT(DISTINCT image_hash), MAX(read_at) FROM image_layers", [], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })?;
        Ok((rules, n, at))
    })
    .await?;
    let page = LayersPage {
        layout: layout(&state, &user, "Couches", "admin").await?,
        conflicts: rules.conflicts(),
        rules: rules.0,
        layers: crate::layers::LAYERS.iter().take(3).map(|l| (l.as_str(), l.label())).collect(),
        images_read,
        last_read: fmt_dt(last_read.as_deref()),
    };
    render(&page)
}

pub async fn gitlab_page(State(state): State<AppState>, Extension(user): Extension<CurrentUser>) -> PageResult {
    if !user.access.can(crate::tenant::Domain::Connectors, crate::tenant::READ) {
        return Ok(forbidden());
    }
    let summary = db::run(&state.pool, |conn| crate::gitlab::summary(conn)).await?;
    let page = GitlabPage {
        layout: layout(&state, &user, "GitLab", "admin").await?,
        present: summary.present,
        url: summary.url.unwrap_or_default(),
        server_version: summary.server_version.unwrap_or_else(|| "—".into()),
        user: summary.user.unwrap_or_else(|| "—".into()),
        validated: fmt_dt(summary.validated_at.as_deref()),
        insecure_tls: summary.insecure_tls,
    };
    render(&page)
}

pub async fn gitea_page(State(state): State<AppState>, Extension(user): Extension<CurrentUser>) -> PageResult {
    if !user.access.can(crate::tenant::Domain::Connectors, crate::tenant::READ) {
        return Ok(forbidden());
    }
    let summary = db::run(&state.pool, |conn| crate::gitea::summary(conn)).await?;
    let page = GiteaPage {
        layout: layout(&state, &user, "Gitea", "admin").await?,
        present: summary.present,
        url: summary.url.unwrap_or_default(),
        server_version: summary.server_version.unwrap_or_else(|| "—".into()),
        user: summary.user.unwrap_or_else(|| "—".into()),
        validated: fmt_dt(summary.validated_at.as_deref()),
        insecure_tls: summary.insecure_tls,
    };
    render(&page)
}

pub struct DefenderSyncView {
    pub started: String,
    pub source: &'static str,
    pub trigger: &'static str,
    pub result: &'static str,
    pub class: &'static str,
    pub items: String,
    pub machines: String,
    pub error: String,
}

#[derive(Template)]
#[template(path = "defender.html")]
pub struct DefenderPage {
    pub layout: Layout,
    pub present: bool,
    pub disabled_by_env: bool,
    pub enabled: bool,
    pub tenant_id: String,
    pub client_id: String,
    pub secret_hint: String,
    pub machines: bool,
    pub images: bool,
    pub subscriptions: String,
    pub kind_server: bool,
    pub kind_workstation: bool,
    pub groups: String,
    pub tags: String,
    pub os: String,
    pub name_patterns: String,
    pub include: String,
    pub exclude: String,
    pub scope_confirmed_all: bool,
    pub scope_changed: String,
    pub status: String,
    pub status_label: &'static str,
    pub validated: String,
    pub machines_known: i64,
    pub machines_in_scope: i64,
    pub syncs: Vec<DefenderSyncView>,
}

pub async fn defender_page(State(state): State<AppState>, Extension(user): Extension<CurrentUser>) -> PageResult {
    if !user.access.can(crate::tenant::Domain::Connectors, crate::tenant::READ) {
        return Ok(forbidden());
    }
    let off = !state.config.defender;
    let s = db::run(&state.pool, move |conn| crate::defender::summary(conn, off)).await?;
    let lines = |v: &[String]| v.join("\n");
    let syncs = s
        .syncs
        .iter()
        .map(|l| {
            let (result, class) = match l.result.as_str() {
                "success" => ("réussie", "st-ok"),
                "failed" => ("en échec", "st-danger"),
                _ => ("ignorée", "muted"),
            };
            DefenderSyncView {
                started: fmt_dt(l.started_at.as_deref()),
                source: if l.source == "machines" { "Machines" } else { "Images" },
                trigger: if l.trigger == "scan" { "après scan" } else { "manuel" },
                result,
                class,
                items: l.items.map(|n| n.to_string()).unwrap_or_default(),
                machines: l.machines.clone().unwrap_or_default(),
                error: l.error.clone().unwrap_or_default(),
            }
        })
        .collect();
    let status = s.status.clone().unwrap_or_default();
    let page = DefenderPage {
        layout: layout(&state, &user, "Microsoft Defender", "admin").await?,
        present: s.present,
        disabled_by_env: s.disabled_by_env,
        enabled: s.enabled,
        tenant_id: s.tenant_id.clone().unwrap_or_default(),
        client_id: s.client_id.clone().unwrap_or_default(),
        secret_hint: s.secret_hint.clone().unwrap_or_default(),
        machines: s.machines || !s.present,
        images: s.images,
        subscriptions: lines(&s.subscriptions),
        kind_server: s.scope.kinds.iter().any(|k| k == "server"),
        kind_workstation: s.scope.kinds.iter().any(|k| k == "workstation"),
        groups: lines(&s.scope.groups),
        tags: lines(&s.scope.tags),
        os: lines(&s.scope.os),
        name_patterns: lines(&s.scope.name_patterns),
        include: lines(&s.scope.include),
        exclude: lines(&s.scope.exclude),
        scope_confirmed_all: s.scope_confirmed_all,
        scope_changed: match (&s.scope_changed_at, &s.scope_changed_by) {
            (Some(at), Some(by)) => format!("{} UTC par {by}", fmt_dt(Some(at))),
            (Some(at), None) => format!("{} UTC", fmt_dt(Some(at))),
            _ => String::new(),
        },
        status_label: match status.as_str() {
            "ok" => "opérationnel",
            "secret_expired" => "secret à renouveler",
            "error" => "dernier test en échec",
            _ => "—",
        },
        status,
        validated: fmt_dt(s.validated_at.as_deref()),
        machines_known: s.machines_known,
        machines_in_scope: s.machines_in_scope,
        syncs,
    };
    render(&page)
}

pub struct LinkView {
    pub id: i64,
    pub repository: String,
    pub in_scan: bool,
    pub source: &'static str,
    pub project_key: String,
    pub project_name: String,
    pub dashboard: String,
    pub created: String,
    pub created_by: String,
}

pub struct RepoOption {
    pub name: String,
    pub links: usize,
}

#[derive(Template)]
#[template(path = "projects.html")]
pub struct ProjectsPage {
    pub layout: Layout,
    pub configured: bool,
    pub links: Vec<LinkView>,
    pub repositories: Vec<RepoOption>,
    pub unlinked: usize,
    pub sonar_projects: Vec<ProjectOption>,
    pub gitlab_projects: Vec<ProjectOption>,
    pub gitea_projects: Vec<ProjectOption>,
    pub gates: Vec<GateRow>,
    pub can_write: bool,
    pub errors: Vec<String>,
    pub admin: bool,
}

/// A linked GitLab or Gitea repository and its SonarQube project (spec 022).
pub struct GateRow {
    pub key: String,
    pub name: String,
    pub source: &'static str,
    /// Chosen by hand; empty: automatic.
    pub chosen: String,
    /// The chosen project is among the listed ones.
    pub chosen_listed: bool,
    /// What automatic matching finds among the listed projects; empty: none.
    pub auto: String,
}

pub struct ProjectOption {
    pub key: String,
    pub label: String,
}

pub async fn projects_page(State(state): State<AppState>, Extension(user): Extension<CurrentUser>) -> PageResult {
    let secrets = state.secrets.clone();
    let (sonar, gitlab, gitea, links, repositories, scanned, chosen) = db::run(&state.pool, move |conn| {
        let scanned: BTreeSet<String> = queries::image_rows(conn)?.into_iter().map(|i| i.repo).collect();
        Ok((
            crate::sonar::load(conn, &secrets)?,
            crate::gitlab::load(conn, &secrets)?,
            crate::gitea::load(conn, &secrets)?,
            crate::sonar::links(conn)?,
            crate::sonar::repositories(conn)?,
            scanned,
            crate::quality_gate::overrides(conn)?,
        ))
    })
    .await?;
    let mut errors = Vec::new();
    let mut listed: Vec<crate::sonar::Project> = Vec::new();
    let sonar_projects = match &sonar {
        Some(server) => match crate::sonar::projects(&state.http, server).await {
            Ok(projects) => {
                listed = projects.clone();
                projects
                    .into_iter()
                    .map(|p| ProjectOption { label: format!("{} — {}", p.name, p.key), key: p.key })
                    .collect()
            }
            Err(err) => {
                tracing::warn!(error = %format!("{err:#}"), "liste des projets SonarQube");
                errors.push(format!("SonarQube : {err:#}"));
                Vec::new()
            }
        },
        None => Vec::new(),
    };
    let gitlab_projects = match &gitlab {
        Some(server) => match crate::gitlab::projects(&state.http, server).await {
            Ok(projects) => projects
                .into_iter()
                .map(|p| ProjectOption { key: crate::gitlab::link_key(p.id), label: p.path_with_namespace })
                .collect(),
            Err(err) => {
                tracing::warn!(error = %format!("{err:#}"), "liste des projets GitLab");
                errors.push(format!("GitLab : {err:#}"));
                Vec::new()
            }
        },
        None => Vec::new(),
    };
    let gitea_projects = match &gitea {
        Some(server) => match crate::gitea::projects(&state.http, server).await {
            Ok(projects) => projects
                .into_iter()
                .map(|p| ProjectOption { key: crate::gitea::link_key(p.id), label: p.full_name })
                .collect(),
            Err(err) => {
                tracing::warn!(error = %format!("{err:#}"), "liste des dépôts Gitea");
                errors.push(format!("Gitea : {err:#}"));
                Vec::new()
            }
        },
        None => Vec::new(),
    };
    let sonar_url = sonar.as_ref().map(|s| s.url.clone()).unwrap_or_default();
    let gitlab_url = gitlab.as_ref().map(|s| s.url.clone()).unwrap_or_default();
    let gitea_url = gitea.as_ref().map(|s| s.url.clone()).unwrap_or_default();
    let forge_url = |base: &str, name: &str| if base.is_empty() { String::new() } else { format!("{base}/{name}") };
    let mut gates: Vec<GateRow> = Vec::new();
    if sonar.is_some() {
        for l in links.iter().filter(|l| crate::quality_gate::is_forge(&l.project_key)) {
            if gates.iter().all(|g| g.key != l.project_key) {
                gates.push(GateRow {
                    key: l.project_key.clone(),
                    name: l.project_name.clone(),
                    source: crate::code::source_label(&l.project_key),
                    chosen: chosen.get(&l.project_key).cloned().unwrap_or_default(),
                    chosen_listed: chosen.get(&l.project_key).is_some_and(|k| listed.iter().any(|p| &p.key == k)),
                    auto: crate::quality_gate::resolve(&l.project_name, &listed).unwrap_or_default(),
                });
            }
        }
        gates.sort_by(|a, b| a.name.cmp(&b.name));
    }
    let repositories: Vec<RepoOption> = repositories
        .into_iter()
        .map(|name| RepoOption { links: links.iter().filter(|l| l.repository_name == name).count(), name })
        .collect();
    let page = ProjectsPage {
        layout: layout(&state, &user, "Projets", "projects").await?,
        configured: sonar.is_some() || gitlab.is_some() || gitea.is_some(),
        unlinked: repositories.iter().filter(|r| r.links == 0 && scanned.contains(&r.name)).count(),
        links: links
            .into_iter()
            .map(|l| {
                let (source, dashboard) = if crate::gitlab::project_id(&l.project_key).is_some() {
                    ("GitLab", forge_url(&gitlab_url, &l.project_name))
                } else if crate::gitea::project_id(&l.project_key).is_some() {
                    ("Gitea", forge_url(&gitea_url, &crate::gitea::segments(&l.project_name)))
                } else {
                    (
                        "SonarQube",
                        if sonar_url.is_empty() {
                            String::new()
                        } else {
                            crate::sonar::dashboard_url(&sonar_url, &l.project_key)
                        },
                    )
                };
                LinkView {
                    id: l.id,
                    in_scan: scanned.contains(&l.repository_name),
                    source,
                    dashboard,
                    created: fmt_dt(Some(&l.created_at)),
                    repository: l.repository_name,
                    project_key: l.project_key,
                    project_name: l.project_name,
                    created_by: l.created_by,
                }
            })
            .collect(),
        repositories,
        sonar_projects,
        gitlab_projects,
        gitea_projects,
        gates,
        can_write: user.access.can(crate::tenant::Domain::Code, crate::tenant::WRITE),
        errors,
        admin: user.admin,
    };
    render(&page)
}

// ── Diagnostic ───────────────────────────────────────────────────────────

/// Redacted report: configuration, scans, live state and the recent journal.
async fn diagnostic_report(state: &AppState) -> Result<String, AppError> {
    let config = state.config.clone();
    let base = db::run(&state.pool, move |conn| crate::diagnostic::base_report(conn, &config)).await?;
    let sso = state.credentials.sso_status().await;
    let origin = state.credentials.planned_origin().await;
    let fallback = state.credentials.fallback_summary().await?;
    let next = *state.next_scan.lock().expect("next_scan");
    let live = [
        ("Identifiants du prochain scan", origin.label().to_owned()),
        (
            "SSO",
            if !sso.configured {
                "non configuré".into()
            } else if sso.valid {
                format!("valide jusqu'au {}", sso.expires_at.unwrap_or_default())
            } else {
                format!("absent ou expiré (renouvelable : {})", if sso.refreshable { "oui" } else { "non" })
            },
        ),
        ("Clés de secours", if fallback.present { "présentes" } else { "absentes" }.into()),
        ("Scan en cours", if state.scan_lock.try_lock().is_err() { "oui" } else { "non" }.into()),
        ("Prochain scan planifié", next.map_or("—".into(), |n| n.to_rfc3339())),
    ];
    let lines = crate::diagnostic::recent_lines(crate::diagnostic::REPORT_LINES);
    Ok(crate::diagnostic::full_report(&base, &live, &lines))
}

#[derive(Template)]
#[template(path = "diagnostic.html")]
pub struct DiagnosticPage {
    pub layout: Layout,
    pub report: String,
    pub mailto: Option<String>,
    pub support_email: String,
    pub support_url: Option<String>,
}

pub async fn diagnostic_page(State(state): State<AppState>, Extension(user): Extension<CurrentUser>) -> PageResult {
    let report = diagnostic_report(&state).await?;
    let summary = report.lines().take_while(|l| !l.starts_with("== Base")).collect::<Vec<_>>().join("\n");
    let summary: String = summary.chars().take(1200).collect();
    let page = DiagnosticPage {
        layout: layout(&state, &user, "Diagnostic", "diagnostic").await?,
        mailto: state.config.support_email.as_deref().map(|to| crate::diagnostic::mailto(to, &summary)),
        support_email: state.config.support_email.clone().unwrap_or_default(),
        support_url: state.config.support_url.clone(),
        report,
    };
    render(&page)
}

pub async fn diagnostic_download(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> Result<Response, AppError> {
    tracing::info!(user = %user.name, "rapport de diagnostic téléchargé");
    let report = diagnostic_report(&state).await?;
    Ok(download(report, "text/plain; charset=utf-8", "pathos-diagnostic.txt"))
}

// ── Login ────────────────────────────────────────────────────────────────

#[derive(Template)]
#[template(path = "login.html")]
pub struct LoginPage {
    pub error: Option<String>,
    pub next: String,
    pub username: String,
    /// Directory sign-ins offered: (organisation id, name, `ldap` / `oidc`).
    pub choices: Vec<(i64, String, String)>,
}

impl LoginPage {
    pub fn has_ldap(&self) -> bool {
        self.choices.iter().any(|c| c.2 == "ldap")
    }
}

async fn sign_in_choices(state: &AppState) -> Vec<(i64, String, String)> {
    db::run(&state.pool, |conn| crate::directory::sign_in_choices(conn)).await.unwrap_or_default()
}

/// `/auth/oidc/{org}`: off to the organisation's OIDC provider.
pub async fn oidc_start(
    State(state): State<AppState>,
    Path(org): Path<i64>,
    headers: axum::http::HeaderMap,
    Query(q): Query<NextQuery>,
) -> PageResult {
    let redirect_uri = format!("{}/auth/oidc/callback", public_base(&state, &headers));
    match crate::directory::oidc_start(&state, org, redirect_uri, safe_next(q.next.as_deref())).await {
        Ok(url) => Ok(Redirect::to(&url).into_response()),
        Err(err) => {
            tracing::warn!(org, error = %format!("{err:#}"), "connexion OIDC impossible");
            login_error(&state, "Connexion par l'annuaire indisponible.", String::new()).await
        }
    }
}

#[derive(Deserialize)]
pub struct OidcCallback {
    #[serde(default)]
    code: String,
    #[serde(default)]
    state: String,
    #[serde(default)]
    error: Option<String>,
}

pub async fn oidc_callback(State(state): State<AppState>, Query(q): Query<OidcCallback>) -> PageResult {
    if q.error.is_some() || q.code.is_empty() {
        return login_error(&state, "Connexion refusée par le fournisseur d'identité.", String::new()).await;
    }
    match crate::directory::oidc_finish(&state, &q.state, &q.code).await {
        Ok((org, Some(user), next)) => {
            let hours = state.config.session_hours;
            let token = db::run(&state.pool, move |conn| crate::directory::session(conn, user, org, hours)).await?;
            tracing::info!(user_id = user, org, "connexion OIDC");
            login_audit(&state, &format!("compte {user}"), "-", 302, &format!("connexion OIDC, organisation {org}"))
                .await;
            let mut resp = Redirect::to(&next).into_response();
            resp.headers_mut().insert(header::SET_COOKIE, auth::session_cookie(&state, &token));
            Ok(resp)
        }
        Ok((org, None, _)) => {
            tracing::warn!(org, "connexion OIDC sans groupe autorisé");
            login_audit(&state, "-", "-", 403, &format!("connexion OIDC sans groupe autorisé, organisation {org}"))
                .await;
            login_error(
                &state,
                "Aucun accès à cette organisation : vos groupes d'annuaire n'y donnent pas de profil.",
                String::new(),
            )
            .await
        }
        Err(err) => {
            tracing::warn!(error = %format!("{err:#}"), "connexion OIDC refusée");
            login_audit(&state, "-", "-", 401, "connexion OIDC refusée").await;
            login_error(&state, "Connexion par l'annuaire refusée.", String::new()).await
        }
    }
}

/// Sign-in events go to the platform chain of the audit log.
async fn login_audit(state: &AppState, who: &str, ip: impl std::fmt::Display, status: i64, detail: &str) {
    let entry = crate::audit::Entry {
        actor: who.to_owned(),
        ip: ip.to_string(),
        kind: "login",
        method: "POST".into(),
        path: "/login".into(),
        status,
        detail: detail.to_owned(),
    };
    crate::audit::record(&state.pool, crate::audit::PLATFORM, entry).await;
}

async fn login_error(state: &AppState, msg: &str, username: String) -> PageResult {
    let page =
        LoginPage { error: Some(msg.to_owned()), next: "/".into(), username, choices: sign_in_choices(state).await };
    Ok((StatusCode::UNAUTHORIZED, Html(page.render()?)).into_response())
}

/// Public address of the instance: `PATHOS_PUBLIC_URL`, else the request's host.
fn public_base(state: &AppState, headers: &axum::http::HeaderMap) -> String {
    if let Ok(url) = std::env::var("PATHOS_PUBLIC_URL") {
        return url.trim_end_matches('/').to_owned();
    }
    let host = headers.get(header::HOST).and_then(|h| h.to_str().ok()).unwrap_or("localhost");
    let scheme = if state.config.cookie_secure { "https" } else { "http" };
    format!("{scheme}://{host}")
}

#[derive(Deserialize)]
pub struct NextQuery {
    next: Option<String>,
}

/// Only same-site relative paths are accepted as a post-login target.
fn safe_next(next: Option<&str>) -> String {
    match next {
        Some(n) if n.starts_with('/') && !n.starts_with("//") && !n.contains('\\') && !n.starts_with("/login") => {
            n.to_owned()
        }
        _ => "/".into(),
    }
}

pub async fn login_form(State(state): State<AppState>, Query(q): Query<NextQuery>) -> PageResult {
    render(&LoginPage {
        error: None,
        next: safe_next(q.next.as_deref()),
        username: String::new(),
        choices: sign_in_choices(&state).await,
    })
}

#[derive(Deserialize)]
pub struct LoginForm {
    username: String,
    password: String,
    next: Option<String>,
    /// Organisation whose LDAP directory checks the password; empty: local account.
    #[serde(default)]
    directory: String,
}

pub async fn login_submit(
    State(state): State<AppState>,
    peer: Peer,
    headers: axum::http::HeaderMap,
    Form(form): Form<LoginForm>,
) -> PageResult {
    let next = safe_next(form.next.as_deref());
    if !auth::same_origin(&headers) {
        return Ok((StatusCode::FORBIDDEN, "requête refusée").into_response());
    }
    let ip = auth::client_ip(&state, &headers, peer.map(|p| (p.0).0));
    let choices = sign_in_choices(&state).await;
    let fail = |msg: &str, status: StatusCode| -> PageResult {
        let html = LoginPage {
            error: Some(msg.to_owned()),
            next: next.clone(),
            username: form.username.clone(),
            choices: choices.clone(),
        }
        .render()?;
        Ok((status, Html(html)).into_response())
    };
    if auth::throttled(&state, ip) {
        return fail("Trop de tentatives. Réessayez dans 15 minutes.", StatusCode::TOO_MANY_REQUESTS);
    }
    let (username, password, hours) =
        (form.username.trim().to_owned(), form.password.clone(), state.config.session_hours);
    let token = match form.directory.parse::<i64>() {
        // LDAP: the directory checks the password, never stored.
        Ok(org) => match crate::directory::ldap_login(&state, org, &username, &password).await {
            Ok(Some(user)) => {
                Some(db::run(&state.pool, move |conn| crate::directory::session(conn, user, org, hours)).await?)
            }
            Ok(None) => {
                auth::record_failure(&state, ip);
                return fail(
                    "Aucun accès à cette organisation : vos groupes d'annuaire n'y donnent pas de profil.",
                    StatusCode::FORBIDDEN,
                );
            }
            Err(err) => {
                tracing::warn!(org, %ip, error = %format!("{err:#}"), "connexion LDAP refusée");
                None
            }
        },
        Err(_) => db::run(&state.pool, move |conn| auth::login(conn, &username, &password, hours)).await?,
    };
    match token {
        Some(token) => {
            auth::clear_failures(&state, ip);
            tracing::info!(user = %form.username.trim(), %ip, "connexion");
            login_audit(&state, form.username.trim(), ip, 302, "connexion réussie").await;
            let mut resp = Redirect::to(&next).into_response();
            resp.headers_mut().insert(header::SET_COOKIE, auth::session_cookie(&state, &token));
            Ok(resp)
        }
        None => {
            auth::record_failure(&state, ip);
            tracing::warn!(user = %form.username.trim(), %ip, "échec de connexion");
            login_audit(&state, form.username.trim(), ip, 401, "échec de connexion").await;
            fail("Identifiant ou mot de passe incorrect.", StatusCode::UNAUTHORIZED)
        }
    }
}

pub async fn logout(State(state): State<AppState>, headers: axum::http::HeaderMap) -> PageResult {
    if let Some(token) = auth::session_token(&state, &headers) {
        db::run(&state.pool, move |conn| auth::logout(conn, &token)).await?;
    }
    let mut resp = Redirect::to("/login").into_response();
    resp.headers_mut().insert(header::SET_COOKIE, auth::clear_cookie(&state));
    Ok(resp)
}

// ── Exports (cookie session, GET) ────────────────────────────────────────

/// Neutralise spreadsheet formulas (CSV injection) and quote every field.
pub fn csv_field(value: &str) -> String {
    let risky = value.starts_with(['=', '+', '-', '@', '\t', '\r']);
    let value = if risky { format!("'{value}") } else { value.to_owned() };
    format!("\"{}\"", value.replace('"', "\"\""))
}

pub fn csv(header: &[&str], rows: impl Iterator<Item = Vec<String>>) -> String {
    let mut out = header.iter().map(|h| csv_field(h)).collect::<Vec<_>>().join(",");
    out.push_str("\r\n");
    for row in rows {
        out.push_str(&row.iter().map(|f| csv_field(f)).collect::<Vec<_>>().join(","));
        out.push_str("\r\n");
    }
    out
}

pub fn download(body: String, content_type: &'static str, filename: &str) -> Response {
    (
        [
            (header::CONTENT_TYPE, content_type.to_owned()),
            (header::CONTENT_DISPOSITION, format!("attachment; filename=\"{filename}\"")),
            (header::CACHE_CONTROL, "no-store".to_owned()),
        ],
        body,
    )
        .into_response()
}

pub async fn export_cves(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    RawQuery(query): RawQuery,
) -> PageResult {
    let params = Params::parse("/", query.as_deref());
    let filters = Filters::from(&params);
    let chosen = params.get("entity").and_then(|v| v.parse::<i64>().ok());
    let (name, org) = (user.name.clone(), user.org);
    let (rows, default_sort) = db::run(&state.pool, move |conn| {
        // Same entity scope as the list (FR-019, FR-027).
        let scope = crate::entities::visible(conn, &name, org, chosen)?;
        let mut rows = queries::cve_rows(conn)?;
        if let Some(scope) = &scope {
            rows.retain(|r| r.repos.iter().any(|repo| scope.allows(repo)));
        }
        let mut scorer = crate::risk::Scorer::load(conn)?;
        let application = application_occurrences_in(scorer.graph(), &filters);
        if let Some(occurrences) = &application {
            keep_application(&mut rows, occurrences, scope.as_ref());
        }
        scorer.score_rows(&mut rows);
        RiskScope { entity: scope, repositories: None, application }.apply(&mut rows);
        Ok((rows, scorer.settings().default_sort))
    })
    .await?;
    // Rows at a default context stay when `risk_min` is active (023 FR-015): no banner here.
    let (rows, _) = select_cves(rows, &params, default_sort, true);
    let body = csv(
        &[
            "cve",
            "severite",
            "images",
            "conteneurs",
            "machines",
            "sources",
            "paquets",
            "score",
            "score_source",
            "epss",
            "epss_source",
            "exploit",
            "correctif",
            "dernier_usage",
            "triage",
            "note",
            "etats_conteneurs",
            "nouvelle",
            "couches",
            "risque",
            "risque_actif",
            "risque_par_defaut",
        ],
        rows.into_iter().map(|r| {
            let defaulted = r.risk_defaulted();
            vec![
                r.cve,
                r.severity,
                r.images.to_string(),
                r.containers.to_string(),
                r.machines.to_string(),
                r.sources.iter().map(|s| source_label(s)).collect::<Vec<_>>().join(" | "),
                r.packages.join(" | "),
                r.cvss.map(|s| s.to_string()).unwrap_or_default(),
                r.cvss_source.unwrap_or_default(),
                r.epss.map(|s| s.to_string()).unwrap_or_default(),
                r.epss_source.unwrap_or_default(),
                if r.exploit { "oui" } else { "non" }.into(),
                if r.fix { "oui" } else { "non" }.into(),
                r.last_in_use.unwrap_or_default(),
                r.triage_status.unwrap_or_default(),
                r.note.unwrap_or_default(),
                r.states.iter().map(|s| format!("{}:{}", s.status, s.containers)).collect::<Vec<_>>().join(" | "),
                if r.is_new { "oui" } else { "non" }.into(),
                r.layers.join(" | "),
                r.risk.map(|v| v.to_string()).unwrap_or_default(),
                r.risk_asset.unwrap_or_default(),
                if defaulted { "oui" } else { "non" }.into(),
            ]
        }),
    );
    Ok(download(body, "text/csv; charset=utf-8", &format!("pathos-cves-{}.csv", Utc::now().format("%Y%m%d-%H%M"))))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn params_roundtrip_and_override() {
        let p = Params::parse("/", Some("severity=HIGH&severity=LOW,CRITICAL&q=jack%20son&page=3"));
        assert_eq!(p.all("severity"), ["HIGH", "LOW", "CRITICAL"]);
        assert_eq!(p.get("q"), Some("jack son"));
        let url = p.with(&[("page", None), ("sort", Some("cve"))]);
        assert!(
            url.starts_with("/?") && !url.contains("page=") && url.contains("sort=cve") && url.contains("q=jack+son")
        );
    }

    #[test]
    fn filters_ignore_unknown_values() {
        let f = Filters::from(&Params::parse("/", Some("severity=BOGUS&triage=drop&reveal=xss&source=nmap")));
        assert!(!f.active());
    }

    #[test]
    fn untreated_means_to_triage_or_to_mitigate() {
        let f = Filters::from(&Params::parse("/", Some("triage=untreated")));
        assert!(f.active());
        assert!(f.triage(None) && f.triage(Some("to_mitigate")));
        assert!(!f.triage(Some("mitigated")) && !f.triage(Some("accepted")));
    }

    #[test]
    fn filters_keep_known_sources() {
        let f = Filters::from(&Params::parse("/", Some("source=inspector,defender_vm&source=bogus")));
        assert!(f.active());
        assert_eq!(f.sources.iter().map(String::as_str).collect::<Vec<_>>(), ["defender_vm", "inspector"]);
    }

    #[test]
    fn safe_next_blocks_open_redirects() {
        assert_eq!(safe_next(Some("/images?x=1")), "/images?x=1");
        assert_eq!(safe_next(Some("//evil.example")), "/");
        assert_eq!(safe_next(Some("https://evil.example")), "/");
        assert_eq!(safe_next(Some("/\\evil")), "/");
        assert_eq!(safe_next(None), "/");
    }

    #[test]
    fn csv_neutralises_formulas() {
        assert_eq!(csv_field("=HYPERLINK(\"x\")"), "\"'=HYPERLINK(\"\"x\"\")\"");
        assert_eq!(csv_field("CVE-1"), "\"CVE-1\"");
    }

    #[test]
    fn missing_values_sort_last_both_ways() {
        let mut v = vec![Some(2.0), None, Some(1.0)];
        sort_rows(&mut v, Dir::Asc, |x| num(*x));
        assert_eq!(v, [Some(1.0), Some(2.0), None]);
        sort_rows(&mut v, Dir::Desc, |x| num(*x));
        assert_eq!(v, [Some(2.0), Some(1.0), None]);
    }

    #[test]
    fn pagination_clamps() {
        let p = Params::parse("/", Some("page=99"));
        let (rows, pager) = paginate((0..120).collect::<Vec<_>>(), &p);
        assert_eq!((pager.page, pager.pages, rows.len(), pager.from, pager.to), (3, 3, 20, 101, 120));
        assert!(pager.next.is_none() && pager.prev.is_some());
    }

    fn cves(rows: &[CveRow]) -> Vec<&str> {
        let mut out: Vec<&str> = rows.iter().map(|r| r.cve.as_str()).collect();
        out.sort_unstable();
        out
    }

    /// 027 T028: `?application=` keeps the CVEs of the application's occurrences (its
    /// repositories and Defender machines), within the entity scope; without it, nothing
    /// changes (SC-002).
    #[test]
    fn the_application_filter_keeps_its_occurrences() {
        use crate::db::sql::params;
        let pool = crate::db::test_pool();
        let conn = pool.get().unwrap();
        let scan: i64 = conn
            .query_row(
                "INSERT INTO scans (status, started_at, finished_at, scope) VALUES ('success', 'a', 'a', 'in_use') RETURNING id",
                [],
                |r| r.get(0),
            )
            .unwrap();
        for (cve, repository) in [("CVE-1", "portal/front"), ("CVE-2", "portal/api"), ("CVE-3", "batch/reporting")] {
            conn.execute(
                "INSERT INTO findings (scan_id, cve, severity, status, repository_name, image_hash, resource_arn)
                 VALUES (?1, ?2, 'HIGH', 'ACTIVE', ?3, 'sha256:1', ?4)",
                params![scan, cve, repository, format!("arn:{repository}:{cve}")],
            )
            .unwrap();
        }
        for (cve, device) in [("CVE-4", "dev-1"), ("CVE-5", "dev-2")] {
            conn.execute(
                "INSERT INTO findings (scan_id, cve, severity, status, machine_id, resource_arn, sources)
                 VALUES (?1, ?2, 'CRITICAL', 'ACTIVE', ?3, ?4, 'defender_vm')",
                params![scan, cve, device, format!("defender:{device}:{cve}")],
            )
            .unwrap();
        }
        conn.execute(
            "INSERT INTO defender_machines (id, name, rbac_group, in_scope) VALUES ('dev-1', 'vm-portal', 'Prod', 1), ('dev-2', 'vm-x', 'Autre', 1)",
            [],
        )
        .unwrap();
        let app = crate::applications::create(
            &conn,
            &crate::applications::Input { name: "Portail".into(), ..Default::default() },
            "alice",
        )
        .unwrap();
        crate::applications::link(&conn, app.id, "image", "portal/*", "manuel", "alice").unwrap();

        let all = queries::cve_rows(&conn).unwrap();
        let filtered = |query: &str| -> Vec<CveRow> {
            let params = Params::parse("/", Some(query));
            let filters = Filters::from(&params);
            let mut rows = all.clone();
            if let Some(occurrences) = application_occurrences(&conn, &filters).unwrap() {
                keep_application(&mut rows, &occurrences, None);
            }
            filtered_cves(rows, &params)
        };
        // Same CVEs as the manual filter on the attached repositories.
        let by_application = filtered(&format!("application={}", app.id));
        assert_eq!(cves(&by_application), cves(&filtered("repo=portal/")));
        assert_eq!(cves(&by_application), ["CVE-1", "CVE-2"]);
        // A Defender machine attached (here by its group) counts.
        crate::applications::link(&conn, app.id, "machine", "defender-group:Prod", "manuel", "alice").unwrap();
        assert_eq!(cves(&filtered(&format!("application={}", app.id))), ["CVE-1", "CVE-2", "CVE-4"]);
        // Combined with the other filters and with the entity scope.
        assert_eq!(cves(&filtered(&format!("application={}&severity=CRITICAL", app.id))), ["CVE-4"]);
        crate::entities::add(&conn, 1, None, "équipe", "Front").unwrap();
        let front: i64 = conn.query_row("SELECT id FROM entities WHERE name = 'Front'", [], |r| r.get(0)).unwrap();
        crate::entities::attach(&conn, 1, front, "repository", "portal/front").unwrap();
        let scope = crate::entities::scope(&conn, &[front]).unwrap();
        let mut rows = all.clone();
        rows.retain(|r| r.repos.iter().any(|repo| scope.allows(repo)));
        let filters = Filters::from(&Params::parse("/", Some(&format!("application={}", app.id))));
        keep_application(&mut rows, &application_occurrences(&conn, &filters).unwrap().unwrap(), Some(&scope));
        assert_eq!(cves(&rows), ["CVE-1"]);
        // An application that no longer exists keeps nothing; no application, nothing changes.
        assert!(cves(&filtered("application=999999")).is_empty());
        assert_eq!(filtered("application=abc").len(), all.len());
        assert_eq!(filtered("").len(), all.len());
        assert_eq!(Filters::from(&Params::parse("/", Some("application=-3"))).application, None);
        assert!(application_occurrences(&conn, &Filters::from(&Params::parse("/", None))).unwrap().is_none());
    }

    /// 023 T021: `sort=risk`, the organisation's default sort, `risk_min` (rows at a default
    /// context counted, kept by the export), `context=default`, no filter = same rows (SC-002),
    /// SC-001 and SC-005.
    #[test]
    fn the_risk_sorts_and_filters_the_list() {
        use crate::db::sql::params;
        use crate::risk::DefaultSort;
        let pool = crate::db::test_pool();
        let conn = pool.get().unwrap();
        let scan: i64 = conn
            .query_row(
                "INSERT INTO scans (status, started_at, finished_at, scope) VALUES ('success', 'a', 'a', 'in_use') RETURNING id",
                [],
                |r| r.get(0),
            )
            .unwrap();
        for (cve, severity, cvss, repository) in [
            ("CVE-M", "MEDIUM", 5.5, "billing/front"),
            ("CVE-H", "HIGH", 8.0, "tools/cron"),
            ("CVE-X", "CRITICAL", 9.8, "orphan/x"),
            ("CVE-I", "LOW", 2.0, "half/api"),
        ] {
            conn.execute(
                "INSERT INTO findings (scan_id, cve, severity, status, repository_name, image_hash, resource_arn, inspector_score)
                 VALUES (?1, ?2, ?3, 'ACTIVE', ?4, 'sha256:1', ?5, ?6)",
                params![scan, cve, severity, repository, format!("arn:{repository}:{cve}"), cvss],
            )
            .unwrap();
        }
        let app = |name: &str, importance: i64, exposure: Option<&str>, repository: &str| {
            let input = crate::applications::Input {
                name: name.into(),
                importance: Some(importance),
                exposure: exposure.map(str::to_owned),
                ..Default::default()
            };
            let id = crate::applications::create(&conn, &input, "alice").unwrap().id;
            crate::applications::link(&conn, id, "image", repository, "manuel", "alice").unwrap();
        };
        app("Facturation", 10, Some("internet"), "billing/front");
        app("Outil interne", 3, Some("air_gap"), "tools/cron");
        app("Moitié", 8, None, "half/api");

        let mut all = queries::cve_rows(&conn).unwrap();
        queries::with_risk(&conn, &mut all).unwrap();
        let pick = |query: &str, default_sort: DefaultSort, keep: bool| -> (Vec<String>, usize) {
            let (rows, hidden) = select_cves(all.clone(), &Params::parse("/", Some(query)), default_sort, keep);
            (rows.into_iter().map(|r| r.cve).collect(), hidden)
        };
        let score = |cve: &str| all.iter().find(|r| r.cve == cve).unwrap().risk.unwrap();
        // SC-001: the MEDIUM of the critical application comes before the air-gapped HIGH.
        assert_eq!((score("CVE-M"), score("CVE-H"), score("CVE-X"), score("CVE-I")), (55.0, 4.8, 49.0, 16.0));
        assert_eq!(pick("sort=risk&dir=desc", DefaultSort::Severity, false).0, ["CVE-M", "CVE-X", "CVE-I", "CVE-H"]);
        assert_eq!(pick("sort=risk&dir=asc", DefaultSort::Severity, false).0, ["CVE-H", "CVE-I", "CVE-X", "CVE-M"]);
        // Default sort: severity, unless the organisation chose the risk; `sort=` wins.
        assert_eq!(pick("", DefaultSort::Severity, false).0, ["CVE-X", "CVE-H", "CVE-M", "CVE-I"]);
        assert_eq!(pick("", DefaultSort::Risk, false).0, ["CVE-M", "CVE-X", "CVE-I", "CVE-H"]);
        assert_eq!(pick("sort=cve&dir=asc", DefaultSort::Risk, false).0, ["CVE-H", "CVE-I", "CVE-M", "CVE-X"]);
        // No filter: every row, each with a score (SC-002).
        assert_eq!(pick("", DefaultSort::Severity, false).0.len(), all.len());
        assert!(all.iter().all(|r| r.risk.is_some()));

        // risk_min: only the measured rows are filtered; the CVSS 9.8 on an unattached element
        // and the row whose exposure is at the default are counted, never hidden without trace.
        assert_eq!(pick("risk_min=50", DefaultSort::Severity, false), (vec!["CVE-M".to_owned()], 2));
        assert_eq!(pick("risk_min=50", DefaultSort::Severity, true).0, ["CVE-X", "CVE-M", "CVE-I"], "export");
        assert_eq!(
            pick("risk_min=50,5&context=default", DefaultSort::Severity, false),
            (vec!["CVE-X".into(), "CVE-I".into()], 0)
        );
        assert_eq!(pick("risk_min=abc", DefaultSort::Severity, false).0.len(), all.len());
        assert_eq!(Filters::from(&Params::parse("/", Some("risk_min=500"))).risk_min, Some(100.0));
        // SC-005: only the importance comes from an application → « contexte par défaut ».
        let half = all.iter().find(|r| r.cve == "CVE-I").unwrap();
        assert!(!half.importance_defaulted && half.exposure_defaulted && half.risk_defaulted());
        assert_eq!(pick("context=default", DefaultSort::Severity, false).0, ["CVE-X", "CVE-I"]);
        assert!(Filters::from(&Params::parse("/", Some("context=default"))).active());

        // The row view: rounded score, tranche, tooltip with the formula and the raw product.
        let settings = crate::risk::RiskSettings::standard();
        let view = cve_view(all.iter().find(|r| r.cve == "CVE-M").unwrap().clone(), &settings);
        assert_eq!((view.risk.as_str(), view.risk_band, view.risk_defaulted), ("55", 3, false));
        assert!(view.risk_title.contains("occurrence billing/front"), "{}", view.risk_title);
        assert!(
            view.risk_title.contains("héritée de Facturation") && view.risk_title.contains("Produit brut I × C = 50")
        );
        assert!(view.risk_title.contains("G = CVSS / 10 = 0,55") && view.risk_title.contains("Formule produit"));
        let view = cve_view(all.iter().find(|r| r.cve == "CVE-X").unwrap().clone(), &settings);
        assert!(view.risk_defaulted && view.risk_title.contains("Contexte par défaut"));
        // One value everywhere: the rounded score shown sets the colour and meets `risk_min`.
        let at = |risk: f64| {
            let mut row = all.iter().find(|r| r.cve == "CVE-M").unwrap().clone();
            row.risk = Some(risk);
            row
        };
        let filter = |query: &str| Filters::from(&Params::parse("/", Some(query)));
        assert!(filter("risk_min=50").risk(&at(49.6)) && !filter("risk_min=50").risk(&at(49.4)));
        assert!(!filter("risk_min=50.5").risk(&at(49.6)));
        let view = cve_view(at(74.6), &settings);
        assert_eq!((view.risk.as_str(), view.risk_band), ("75", 4));
        let view = cve_view(at(49.5), &settings);
        assert_eq!((view.risk.as_str(), view.risk_band), ("50", 3));
    }
}
