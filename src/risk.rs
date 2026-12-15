//! Risk factor of a vulnerability (spec 023): the organisation's settings
//! (`meta` `risk_settings`), the context of an element from its effective
//! importance and exposure (spec 027, `context::Graph`), the score of an
//! occurrence (context × severity factor from the displayed CVSS), and the
//! context of each occurrence of the list (model 5.1: the present containers
//! of an image, their maximum; else the image; the machine for a Defender
//! device). Pure Rust: no formula typed by a user is ever parsed or evaluated.
//! Importance and exposure are stored by 027 only, the defaults included
//! (`context_defaults`): 023 stores nothing but its settings.

use std::collections::HashMap;
use std::sync::Arc;

use anyhow::{Result, bail};
use axum::extract::{Query, State};
use axum::http::{HeaderMap, Method, StatusCode, Uri};
use axum::response::Response;
use axum::{Extension, Json};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::applications_pages::{Request, outcome};
use crate::auth::CurrentUser;
use crate::context::{Coefficients, Effective, Exposure, Graph, Level};
use crate::db::{self, sql::Connection};
use crate::state::AppState;
use crate::views::AppError;

/// Key of `meta` holding the organisation's settings.
pub const SETTINGS_KEY: &str = "risk_settings";

/// Upper bound of a coefficient and of a weight.
const MAX_COEFFICIENT: f64 = 10.0;
const MAX_WEIGHT: f64 = 3.0;

/// How importance and exposure combine (FR-008).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum Formula {
    /// (I / 10)^wI × (C / Cmax)^wE.
    #[default]
    #[serde(rename = "produit")]
    Product,
    /// (wI × I / 10 + wE × C / Cmax) / (wI + wE).
    #[serde(rename = "somme")]
    Sum,
}

impl Formula {
    pub fn as_str(self) -> &'static str {
        match self {
            Formula::Product => "produit",
            Formula::Sum => "somme",
        }
    }

    fn parse(text: &str) -> Option<Formula> {
        [Formula::Product, Formula::Sum].into_iter().find(|f| f.as_str() == text)
    }
}

/// Share of the severity in the score (FR-010).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum Gravity {
    /// G = displayed CVSS / 10, else the severity table.
    #[default]
    #[serde(rename = "cvss")]
    Cvss,
    /// G = 1: the owner's formula alone, the severity only breaks ties.
    #[serde(rename = "aucune")]
    None,
}

impl Gravity {
    pub fn as_str(self) -> &'static str {
        match self {
            Gravity::Cvss => "cvss",
            Gravity::None => "aucune",
        }
    }

    fn parse(text: &str) -> Option<Gravity> {
        [Gravity::Cvss, Gravity::None].into_iter().find(|g| g.as_str() == text)
    }
}

/// Order of the vulnerability list without `sort=` (FR-011).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DefaultSort {
    #[default]
    Severity,
    Risk,
}

impl DefaultSort {
    pub fn as_str(self) -> &'static str {
        match self {
            DefaultSort::Severity => "severity",
            DefaultSort::Risk => "risk",
        }
    }

    fn parse(text: &str) -> Option<DefaultSort> {
        [DefaultSort::Severity, DefaultSort::Risk].into_iter().find(|s| s.as_str() == text)
    }
}

/// One coefficient per exposure, from 0 to 10.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub struct ExposureCoefficients {
    pub internet: f64,
    pub internet_restreint: f64,
    pub intranet: f64,
    pub reseau_restreint: f64,
    pub air_gap: f64,
}

impl Default for ExposureCoefficients {
    /// 5, 4, 3, 2, 1: the values of the request.
    fn default() -> Self {
        ExposureCoefficients {
            internet: 5.0,
            internet_restreint: 4.0,
            intranet: 3.0,
            reseau_restreint: 2.0,
            air_gap: 1.0,
        }
    }
}

impl ExposureCoefficients {
    pub fn of(&self, exposure: Exposure) -> f64 {
        match exposure {
            Exposure::Internet => self.internet,
            Exposure::InternetRestreint => self.internet_restreint,
            Exposure::Intranet => self.intranet,
            Exposure::ReseauRestreint => self.reseau_restreint,
            Exposure::AirGap => self.air_gap,
        }
    }

    fn slot(&mut self, exposure: Exposure) -> &mut f64 {
        match exposure {
            Exposure::Internet => &mut self.internet,
            Exposure::InternetRestreint => &mut self.internet_restreint,
            Exposure::Intranet => &mut self.intranet,
            Exposure::ReseauRestreint => &mut self.reseau_restreint,
            Exposure::AirGap => &mut self.air_gap,
        }
    }

    /// The largest coefficient set (Cmax of FR-008).
    pub fn max(&self) -> f64 {
        Exposure::ALL.iter().map(|e| self.of(*e)).fold(0.0, f64::max)
    }
}

/// Settings of the organisation (FR-007). No default importance or exposure:
/// those are 027's `context_defaults` (model, C30).
#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct RiskSettings {
    pub formula: Formula,
    pub importance_weight: f64,
    pub exposure_weight: f64,
    pub coefficients: ExposureCoefficients,
    pub severity: Gravity,
    pub default_sort: DefaultSort,
}

impl RiskSettings {
    /// Defaults: product, weights 1, coefficients 5/4/3/2/1, CVSS, sort by severity.
    pub fn standard() -> RiskSettings {
        RiskSettings { importance_weight: 1.0, exposure_weight: 1.0, ..RiskSettings::default() }
    }

    /// Every value brought back within its bounds (FR-009, on reading).
    pub fn clamp(mut self) -> RiskSettings {
        let standard = RiskSettings::standard();
        self.importance_weight = clamp_weight(self.importance_weight, standard.importance_weight);
        self.exposure_weight = clamp_weight(self.exposure_weight, standard.exposure_weight);
        for exposure in Exposure::ALL {
            let fallback = standard.coefficients.of(exposure);
            let slot = self.coefficients.slot(exposure);
            *slot = if slot.is_finite() { slot.clamp(0.0, MAX_COEFFICIENT) } else { fallback };
        }
        self
    }

    /// The coefficients `Graph::resolve` compares parents with (same order as `Exposure::ALL`).
    pub fn graph_coefficients(&self) -> Coefficients {
        Coefficients(Exposure::ALL.map(|e| self.coefficients.of(e)))
    }

    /// Settings from stored JSON: unreadable → defaults; a missing or unreadable field
    /// takes its default, a value out of bounds is clamped. Keys left by a working version
    /// (`default_importance`, `default_exposure`) are ignored.
    pub fn parse(text: &str) -> RiskSettings {
        let standard = RiskSettings::standard();
        let Ok(value) = serde_json::from_str::<Value>(text) else { return standard };
        let mut out = standard;
        if let Some(f) = value.get("formula").and_then(Value::as_str).and_then(Formula::parse) {
            out.formula = f;
        }
        if let Some(w) = value.get("importance_weight").and_then(number) {
            out.importance_weight = w;
        }
        if let Some(w) = value.get("exposure_weight").and_then(number) {
            out.exposure_weight = w;
        }
        if let Some(coefficients) = value.get("coefficients") {
            for exposure in Exposure::ALL {
                if let Some(c) = coefficients.get(exposure.as_str()).and_then(number) {
                    *out.coefficients.slot(exposure) = c;
                }
            }
        }
        if let Some(g) = value.get("severity").and_then(Value::as_str).and_then(Gravity::parse) {
            out.severity = g;
        }
        if let Some(s) = value.get("default_sort").and_then(Value::as_str).and_then(DefaultSort::parse) {
            out.default_sort = s;
        }
        out.clamp()
    }

    /// Settings from user input, or the faulty field (FR-009, 422). A missing field takes
    /// its default; numbers may come as JSON numbers or as text (query string).
    pub fn validate(value: &Value) -> Result<RiskSettings> {
        if !value.is_object() {
            bail!("réglages : un objet JSON attendu");
        }
        let mut out = RiskSettings::standard();
        let text = |field: &str| value.get(field).filter(|v| !v.is_null());
        if let Some(v) = text("formula") {
            let Some(f) = v.as_str().and_then(Formula::parse) else { bail!("formula : produit ou somme") };
            out.formula = f;
        }
        for (field, slot) in
            [("importance_weight", &mut out.importance_weight), ("exposure_weight", &mut out.exposure_weight)]
        {
            if let Some(v) = text(field) {
                match number(v) {
                    Some(w) if (0.0..=MAX_WEIGHT).contains(&w) && is_quarter(w) => *slot = w,
                    _ => bail!("{field} : un nombre de 0 à 3 par pas de 0,25"),
                }
            }
        }
        if let Some(coefficients) = text("coefficients") {
            if !coefficients.is_object() {
                bail!("coefficients : un nombre de 0 à 10 par exposition");
            }
            for exposure in Exposure::ALL {
                let Some(v) = coefficients.get(exposure.as_str()).filter(|v| !v.is_null()) else { continue };
                match number(v) {
                    Some(c) if (0.0..=MAX_COEFFICIENT).contains(&c) => *out.coefficients.slot(exposure) = c,
                    _ => bail!("coefficients.{} : un nombre de 0 à 10", exposure.as_str()),
                }
            }
        }
        if let Some(v) = text("severity") {
            let Some(g) = v.as_str().and_then(Gravity::parse) else { bail!("severity : cvss ou aucune") };
            out.severity = g;
        }
        if let Some(v) = text("default_sort") {
            let Some(s) = v.as_str().and_then(DefaultSort::parse) else { bail!("default_sort : severity ou risk") };
            out.default_sort = s;
        }
        Ok(out)
    }
}

/// A finite number, from a JSON number or a numeric text.
fn number(value: &Value) -> Option<f64> {
    value
        .as_f64()
        .or_else(|| value.as_str().and_then(|s| s.trim().replace(',', ".").parse::<f64>().ok()))
        .filter(|n| n.is_finite())
}

fn is_quarter(w: f64) -> bool {
    ((w * 4.0) - (w * 4.0).round()).abs() < 1e-9
}

fn clamp_weight(w: f64, fallback: f64) -> f64 {
    if !w.is_finite() {
        return fallback;
    }
    ((w.clamp(0.0, MAX_WEIGHT) * 4.0).round()) / 4.0
}

/// The organisation's settings (defaults when absent or unreadable).
pub fn load(conn: &Connection) -> Result<RiskSettings> {
    Ok(db::meta_get(conn, SETTINGS_KEY)?.as_deref().map(RiskSettings::parse).unwrap_or_else(RiskSettings::standard))
}

pub fn save(conn: &Connection, settings: &RiskSettings) -> Result<()> {
    let checked = RiskSettings::validate(&serde_json::to_value(settings)?)?;
    db::meta_set(conn, SETTINGS_KEY, &serde_json::to_string(&checked)?)?;
    Ok(())
}

/// The graph with the organisation's coefficients, so that every screen picks the parent
/// the score picks (US4, scenario 2): `GRAPH_QUERIES` + 1 queries.
pub fn graph(conn: &Connection) -> Result<(Graph, RiskSettings)> {
    let settings = load(conn)?;
    let mut graph = Graph::load(conn)?;
    graph.set_coefficients(settings.graph_coefficients());
    Ok((graph, settings))
}

/// `coefficients.internet 5 → 0 ; formula produit → somme`, for the audit line (FR-024).
pub fn change_text(before: &RiskSettings, after: &RiskSettings) -> String {
    let mut parts = Vec::new();
    if before.formula != after.formula {
        parts.push(format!("formula {} → {}", before.formula.as_str(), after.formula.as_str()));
    }
    if before.importance_weight != after.importance_weight {
        parts.push(format!("importance_weight {} → {}", before.importance_weight, after.importance_weight));
    }
    if before.exposure_weight != after.exposure_weight {
        parts.push(format!("exposure_weight {} → {}", before.exposure_weight, after.exposure_weight));
    }
    for exposure in Exposure::ALL {
        let (b, a) = (before.coefficients.of(exposure), after.coefficients.of(exposure));
        if b != a {
            parts.push(format!("coefficients.{} {b} → {a}", exposure.as_str()));
        }
    }
    if before.severity != after.severity {
        parts.push(format!("severity {} → {}", before.severity.as_str(), after.severity.as_str()));
    }
    if before.default_sort != after.default_sort {
        parts.push(format!("default_sort {} → {}", before.default_sort.as_str(), after.default_sort.as_str()));
    }
    let what = if parts.is_empty() { "aucun changement".to_owned() } else { parts.join(" ; ") };
    format!("facteur de risque : {what}")
}

// ── Formulas (FR-008, FR-010) ────────────────────────────────────────────

/// Context of an element, in [0, 1]: 0 when every coefficient is 0.
pub fn context(importance: u8, exposure: Exposure, settings: &RiskSettings) -> f64 {
    let cmax = settings.coefficients.max();
    if cmax <= 0.0 {
        return 0.0;
    }
    let i = f64::from(importance.min(10)) / 10.0;
    let c = (settings.coefficients.of(exposure) / cmax).clamp(0.0, 1.0);
    let (wi, we) = (settings.importance_weight, settings.exposure_weight);
    let value = match settings.formula {
        Formula::Product => i.powf(wi) * c.powf(we),
        Formula::Sum if wi + we <= 0.0 => 0.0,
        Formula::Sum => (wi * i + we * c) / (wi + we),
    };
    value.clamp(0.0, 1.0)
}

/// Severity factor without a CVSS (edge cases of the spec).
pub fn severity_factor(severity: &str) -> f64 {
    match severity.to_ascii_uppercase().as_str() {
        "CRITICAL" => 0.95,
        "HIGH" => 0.8,
        "MEDIUM" => 0.55,
        "LOW" => 0.25,
        _ => 0.1,
    }
}

/// G of FR-010: displayed CVSS / 10, else the severity table; 1 with `severity = aucune`.
pub fn gravity(cvss: Option<f64>, severity: &str, settings: &RiskSettings) -> f64 {
    match settings.severity {
        Gravity::None => 1.0,
        Gravity::Cvss => match cvss.filter(|c| c.is_finite()) {
            Some(c) => (c / 10.0).clamp(0.0, 1.0),
            None => severity_factor(severity),
        },
    }
}

/// Score of an occurrence, 0–100, rounded to one decimal.
pub fn score(context: f64, cvss: Option<f64>, severity: &str, settings: &RiskSettings) -> f64 {
    let raw = 100.0 * context.clamp(0.0, 1.0) * gravity(cvss, severity, settings);
    (raw * 10.0).round() / 10.0
}

// ── Context of the occurrences (FR-006) ──────────────────────────────────

/// Context of an occurrence of the list (`repository_name` or `machine:<Defender id>`): the
/// element it is evaluated on, its effective values and their origin.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct OccurrenceContext {
    pub occurrence: String,
    /// Element of evaluation: a present container of the image, else the image; the machine.
    pub level: Level,
    pub key: String,
    pub label: String,
    pub effective: Effective,
    pub coefficient: f64,
    pub context: f64,
    /// I × C, the owner's formula before normalisation (tooltip).
    pub raw: f64,
}

impl OccurrenceContext {
    pub fn importance_defaulted(&self) -> bool {
        self.effective.importance.defaulted()
    }

    pub fn exposure_defaulted(&self) -> bool {
        self.effective.exposure.defaulted()
    }
}

fn evaluate(graph: &Graph, settings: &RiskSettings, occurrence: &str, level: Level, key: &str) -> OccurrenceContext {
    let effective = graph.resolve_with(level, key, &settings.graph_coefficients());
    let (importance, exposure) = (effective.importance.value, effective.exposure.value);
    let coefficient = settings.coefficients.of(exposure);
    OccurrenceContext {
        occurrence: occurrence.to_owned(),
        level,
        key: graph.key_of(level, key),
        label: graph.label(level, key),
        context: context(importance, exposure, settings),
        raw: f64::from(importance) * coefficient,
        coefficient,
        effective,
    }
}

/// Context of one occurrence (model 5.1): an image vulnerability is evaluated on each present
/// container that runs the image (SSH, ECS, Lambda), the largest context kept; without a known
/// container, on the image; a Defender device on its machine (`ssh:<id>` once matched). Equal
/// contexts: the element with fewer fields at the default, then the smaller key.
pub fn occurrence_context(graph: &Graph, settings: &RiskSettings, occurrence: &str) -> OccurrenceContext {
    if let Some(device) = occurrence.strip_prefix("machine:") {
        return evaluate(graph, settings, occurrence, Level::Machine, &format!("defender:{device}"));
    }
    let defaulted = |c: &OccurrenceContext| u8::from(c.importance_defaulted()) + u8::from(c.exposure_defaulted());
    let mut best: Option<OccurrenceContext> = None;
    for container in graph.containers_running(occurrence) {
        let candidate = evaluate(graph, settings, occurrence, Level::Container, container);
        let better = match &best {
            None => true,
            Some(b) => {
                candidate.context > b.context
                    || (candidate.context == b.context && defaulted(&candidate) < defaulted(b))
            }
        };
        if better {
            best = Some(candidate);
        }
    }
    best.unwrap_or_else(|| evaluate(graph, settings, occurrence, Level::Image, occurrence))
}

/// Context of every occurrence the list can show: the repositories of the current data and
/// the Defender devices (`machine:<id>`). The list computes them lazily (`Scorer`).
#[cfg(test)]
pub fn occurrence_contexts(
    graph: &Graph,
    settings: &RiskSettings,
) -> std::collections::BTreeMap<String, OccurrenceContext> {
    let mut occurrences: Vec<String> = graph.images().iter().cloned().collect();
    occurrences.extend(graph.machines().values().filter_map(|m| m.defender.as_ref()).map(|d| format!("machine:{d}")));
    occurrences.into_iter().map(|o| (o.clone(), occurrence_context(graph, settings, &o))).collect()
}

// ── Scores of the list and of the card (FR-012 to FR-017) ────────────────

/// The element an occurrence is evaluated on, as the tooltip, the card and the API show it:
/// effective values with their origin in words.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Site {
    pub occurrence: String,
    pub level: Level,
    pub key: String,
    pub label: String,
    pub importance: u8,
    pub importance_origin: String,
    pub importance_defaulted: bool,
    pub exposure: Exposure,
    pub exposure_label: &'static str,
    pub exposure_origin: String,
    pub exposure_defaulted: bool,
    pub coefficient: f64,
    pub context: f64,
    /// I × C, before normalisation.
    pub raw: f64,
    /// Application the values come from (link « Classer »); none for an orphan.
    pub application: Option<i64>,
    pub application_name: Option<String>,
}

impl Site {
    pub fn of(graph: &Graph, c: &OccurrenceContext) -> Site {
        let e = &c.effective;
        let application = e.importance.application.or(e.exposure.application).filter(|_| e.attached);
        Site {
            occurrence: c.occurrence.clone(),
            level: c.level,
            key: c.key.clone(),
            label: c.label.clone(),
            importance: e.importance.value,
            importance_origin: graph.origin_text(&e.importance.source, e.importance.application),
            importance_defaulted: c.importance_defaulted(),
            exposure: e.exposure.value,
            exposure_label: e.exposure.value.label(),
            exposure_origin: graph.origin_text(&e.exposure.source, e.exposure.application),
            exposure_defaulted: c.exposure_defaulted(),
            coefficient: c.coefficient,
            context: c.context,
            raw: c.raw,
            application,
            application_name: application.map(|id| graph.application_name(id)),
        }
    }

    /// Number of its fields at the organisation's default (0 to 2).
    pub fn defaulted_fields(&self) -> u8 {
        u8::from(self.importance_defaulted) + u8::from(self.exposure_defaulted)
    }

    pub fn defaulted(&self) -> bool {
        self.defaulted_fields() > 0
    }

    /// « Classer » on the application of origin, else « Rattacher » with the element preselected.
    pub fn action(&self) -> (&'static str, String) {
        match self.application {
            Some(id) => ("Classer", format!("/applications/{id}")),
            None => ("Rattacher", attach_href(self.level, &self.key)),
        }
    }
}

/// `/applications?level=image&key=portal%2Ffront`: the applications, the element preselected
/// for « Rattacher » (027).
pub fn attach_href(level: Level, key: &str) -> String {
    let query = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("level", level.as_str())
        .append_pair("key", key)
        .finish();
    format!("/applications?{query}")
}

/// Score of one occurrence of a CVE.
#[derive(Clone, Debug)]
pub struct Scored {
    /// Shared by every CVE found on the occurrence.
    pub site: Arc<Site>,
    pub score: f64,
    /// Effective decision `none` or `to_mitigate`.
    pub open: bool,
}

impl Scored {
    /// Order of the maximum: the score, then fewer fields at the default, then the smaller
    /// occurrence (`max_by` keeps the greatest).
    pub fn rank(a: &Scored, b: &Scored) -> std::cmp::Ordering {
        a.score
            .total_cmp(&b.score)
            .then(b.site.defaulted_fields().cmp(&a.site.defaulted_fields()))
            .then(b.site.occurrence.cmp(&a.site.occurrence))
    }
}

/// A decision that leaves the occurrence open: to triage or to mitigate (FR-012).
pub fn is_open(status: &str) -> bool {
    status == "none" || status == "to_mitigate"
}

/// The occurrence score that carries a CVE's score: the maximum of the open ones, else of
/// all, with `true` when every occurrence is treated (FR-012).
pub fn pick<'a>(scores: impl Iterator<Item = &'a Scored> + Clone) -> Option<(&'a Scored, bool)> {
    match scores.clone().filter(|s| s.open).max_by(|a, b| Scored::rank(a, b)) {
        Some(top) => Some((top, false)),
        None => scores.max_by(|a, b| Scored::rank(a, b)).map(|top| (top, true)),
    }
}

/// The graph and the settings of the organisation, and the element of each occurrence
/// computed once, whatever the number of CVEs found on it.
pub struct Scorer {
    graph: Graph,
    settings: RiskSettings,
    sites: HashMap<String, Arc<Site>>,
}

impl Scorer {
    /// `GRAPH_QUERIES` + 1 queries.
    pub fn load(conn: &Connection) -> Result<Scorer> {
        let (graph, settings) = graph(conn)?;
        Ok(Scorer { graph, settings, sites: HashMap::new() })
    }

    pub fn graph(&self) -> &Graph {
        &self.graph
    }

    pub fn settings(&self) -> &RiskSettings {
        &self.settings
    }

    /// The element an occurrence is evaluated on (FR-006).
    pub fn site(&mut self, occurrence: &str) -> Arc<Site> {
        if let Some(site) = self.sites.get(occurrence) {
            return Arc::clone(site);
        }
        let c = occurrence_context(&self.graph, &self.settings, occurrence);
        let site = Arc::new(Site::of(&self.graph, &c));
        self.sites.insert(occurrence.to_owned(), Arc::clone(&site));
        site
    }

    /// Score of every occurrence of every row, then the row's score (FR-012, FR-013).
    pub fn score_rows(&mut self, rows: &mut [crate::queries::CveRow]) {
        for row in rows {
            let occurrences: Vec<String> = row.occurrences().collect();
            let risks = occurrences
                .iter()
                .map(|o| {
                    let site = self.site(o);
                    Scored {
                        score: score(site.context, row.cvss, &row.severity, &self.settings),
                        open: is_open(row.decision(o)),
                        site,
                    }
                })
                .collect();
            row.risks = risks;
            row.rescore(|_| true);
        }
    }
}

/// Tranche of a score for its colour: 4 (≥ 75), 3 (≥ 50), 2 (≥ 25), 1. The score is
/// rounded to the unit first, as displayed: a 74,6 shown « 75 » is red.
pub fn band(score: f64) -> u8 {
    match score.round() {
        s if s >= 75.0 => 4,
        s if s >= 50.0 => 3,
        s if s >= 25.0 => 2,
        _ => 1,
    }
}

/// `5,5`: a number the French way, without useless decimals.
pub fn fr(value: f64) -> String {
    let rounded = (value * 100.0).round() / 100.0;
    format!("{rounded}").replace('.', ",")
}

/// The formula of the settings, in words (tooltip, FR-014).
pub fn formula_text(settings: &RiskSettings) -> String {
    let (wi, we) = (fr(settings.importance_weight), fr(settings.exposure_weight));
    let cmax = fr(settings.coefficients.max());
    match settings.formula {
        Formula::Product => format!("produit : 100 × (I/10)^{wi} × (C/Cmax)^{we} × G, Cmax = {cmax}"),
        Formula::Sum => format!("somme : 100 × ({wi} × I/10 + {we} × C/Cmax) / ({wi} + {we}) × G, Cmax = {cmax}"),
    }
}

/// G and where it comes from, in words.
pub fn gravity_text(cvss: Option<f64>, severity: &str, settings: &RiskSettings) -> String {
    let g = fr(gravity(cvss, severity, settings));
    match (settings.severity, cvss.filter(|c| c.is_finite())) {
        (Gravity::None, _) => "G = 1 (gravité non prise en compte)".to_owned(),
        (Gravity::Cvss, Some(c)) => format!("G = CVSS / 10 = {g} (CVSS {})", fr(c)),
        (Gravity::Cvss, None) => format!("G = {g} (sévérité {severity}, sans CVSS)"),
    }
}

/// Text of the tooltip of a score (FR-014): occurrence, element of evaluation, I and E with
/// their origin, coefficient, G, formula, raw I × C.
pub fn explain(scored: &Scored, closed: bool, cvss: Option<f64>, severity: &str, settings: &RiskSettings) -> String {
    let s = &scored.site;
    let mut lines = vec![
        format!(
            "Risque {} — {} : occurrence {}",
            fr(scored.score),
            if closed {
                "toutes les occurrences sont traitées, maximum de toutes"
            } else {
                "maximum des occurrences ouvertes"
            },
            s.occurrence
        ),
        format!("Évaluée sur : {} {}", s.level.label().to_lowercase(), s.label),
        format!("Importance {} ({})", s.importance, s.importance_origin),
        format!("Exposition {} ({}), coefficient {}", s.exposure_label, s.exposure_origin, fr(s.coefficient)),
        gravity_text(cvss, severity, settings),
        format!("Formule {}", formula_text(settings)),
        format!("Produit brut I × C = {}", fr(s.raw)),
    ];
    if s.defaulted() {
        lines.push("Contexte par défaut : importance ou exposition non renseignée".to_owned());
    }
    lines.join("\n")
}

/// Risk of an occurrence on the CVE card and in `GET /api/v1/cves/{cve}` (FR-017).
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct OccurrenceRisk {
    pub score: f64,
    /// Decision `none` or `to_mitigate`: counted in the CVE's maximum.
    pub open: bool,
    #[serde(flatten)]
    pub site: Site,
    pub level_label: &'static str,
    /// `Classer` (application of origin) or `Rattacher` (`/applications` with the element).
    pub action: &'static str,
    pub href: String,
}

/// Scores of the occurrences of a card and the CVE's score (`GRAPH_QUERIES` + 1 queries).
pub fn detail(conn: &Connection, detail: &mut crate::queries::CveDetail) -> Result<()> {
    let mut scorer = Scorer::load(conn)?;
    let settings = *scorer.settings();
    let mut scores = Vec::with_capacity(detail.occurrences.len());
    for o in &mut detail.occurrences {
        let site = scorer.site(&o.repository);
        let status = o.status.as_deref().or(detail.triage_status.as_deref()).unwrap_or("none");
        let scored = Scored {
            score: score(site.context, detail.cvss, &detail.severity, &settings),
            open: is_open(status),
            site,
        };
        let (action, href) = scored.site.action();
        o.risk = Some(OccurrenceRisk {
            score: scored.score,
            open: scored.open,
            site: (*scored.site).clone(),
            level_label: scored.site.level.label(),
            action,
            href,
        });
        scores.push(scored);
    }
    let top = pick(scores.iter());
    detail.risk = top.map(|(t, _)| t.score);
    detail.risk_asset = top.map(|(t, _)| t.site.occurrence.clone());
    detail.risk_closed = top.is_some_and(|(_, closed)| closed);
    Ok(())
}

// ── Typical cases of the preview (FR-019) ────────────────────────────────

#[derive(Clone, Debug, Serialize)]
pub struct Case {
    pub label: String,
    pub severity: &'static str,
    pub cvss: f64,
    pub importance: u8,
    pub exposure: Exposure,
    pub exposure_label: &'static str,
    pub coefficient: f64,
    pub context: f64,
    pub raw: f64,
    pub score: f64,
}

/// Four typical cases, the last one at the organisation's default classification.
pub fn cases(settings: &RiskSettings, defaults: crate::context::Defaults) -> Vec<Case> {
    let typical: [(&str, &'static str, f64, u8, Exposure); 4] = [
        ("MEDIUM sur une application critique exposée sur Internet", "MEDIUM", 5.5, 10, Exposure::Internet),
        ("HIGH sur un outil interne en air gap", "HIGH", 8.0, 3, Exposure::AirGap),
        ("HIGH sur une application métier en intranet", "HIGH", 7.5, 7, Exposure::Intranet),
        (
            "CRITICAL sur un élément non classé (défaut de l'organisation)",
            "CRITICAL",
            9.8,
            defaults.importance,
            defaults.exposure,
        ),
    ];
    typical
        .into_iter()
        .map(|(label, severity, cvss, importance, exposure)| {
            let c = context(importance, exposure, settings);
            let coefficient = settings.coefficients.of(exposure);
            Case {
                label: label.to_owned(),
                severity,
                cvss,
                importance,
                exposure,
                exposure_label: exposure.label(),
                coefficient,
                context: c,
                raw: f64::from(importance) * coefficient,
                score: score(c, Some(cvss), severity, settings),
            }
        })
        .collect()
}

// ── API (FR-022, FR-024) ─────────────────────────────────────────────────

pub async fn api_get(State(state): State<AppState>) -> Result<Response, AppError> {
    let settings = db::run(&state.pool, |conn| load(conn)).await?;
    Ok(outcome(Ok(settings), StatusCode::OK))
}

pub async fn api_put(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    headers: HeaderMap,
    method: Method,
    uri: Uri,
    Json(body): Json<Value>,
) -> Result<Response, AppError> {
    let req = Request::new(&state, user, &headers, &method, &uri);
    let changed = db::run(&state.pool, move |conn| {
        let after = match RiskSettings::validate(&body) {
            Ok(after) => after,
            Err(err) => return Ok(Err(err)),
        };
        let tx = conn.transaction()?;
        let before = load(&tx)?;
        save(&tx, &after)?;
        tx.commit()?;
        Ok(Ok((before, after)))
    })
    .await?;
    Ok(match changed {
        Ok((before, after)) => {
            tracing::info!(
                user = %req.user.name,
                org = req.user.org,
                formula = after.formula.as_str(),
                importance_weight = after.importance_weight,
                exposure_weight = after.exposure_weight,
                coefficients = ?after.coefficients,
                severity = after.severity.as_str(),
                default_sort = after.default_sort.as_str(),
                "facteur de risque enregistré"
            );
            req.record(&state, StatusCode::OK, change_text(&before, &after)).await;
            outcome(Ok(after), StatusCode::OK)
        }
        Err(err) => outcome::<()>(Err(err), StatusCode::OK),
    })
}

/// Settings typed in the form, as query parameters (`formula=somme`,
/// `coefficients.internet=5`…); none → the stored settings.
fn from_query(query: &HashMap<String, String>) -> Value {
    let mut object = serde_json::Map::new();
    let mut coefficients = serde_json::Map::new();
    for (key, value) in query {
        match key.strip_prefix("coefficients.") {
            Some(exposure) => {
                coefficients.insert(exposure.to_owned(), Value::String(value.clone()));
            }
            None => {
                object.insert(key.clone(), Value::String(value.clone()));
            }
        }
    }
    if !coefficients.is_empty() {
        object.insert("coefficients".into(), Value::Object(coefficients));
    }
    Value::Object(object)
}

pub async fn api_preview(
    State(state): State<AppState>,
    Query(query): Query<HashMap<String, String>>,
) -> Result<Response, AppError> {
    let previewed = db::run(&state.pool, move |conn| {
        let settings = if query.is_empty() {
            load(conn)?
        } else {
            match RiskSettings::validate(&from_query(&query)) {
                Ok(settings) => settings,
                Err(err) => return Ok(Err(err)),
            }
        };
        let defaults = crate::context::defaults(conn)?;
        Ok(Ok(json!({ "settings": settings, "cases": cases(&settings, defaults) })))
    })
    .await?;
    Ok(outcome(previewed, StatusCode::OK))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn product() -> RiskSettings {
        RiskSettings::standard()
    }

    #[test]
    fn the_defaults_are_those_of_the_request() {
        let s = product();
        assert_eq!(s.formula, Formula::Product);
        assert_eq!((s.importance_weight, s.exposure_weight), (1.0, 1.0));
        assert_eq!(Exposure::ALL.map(|e| s.coefficients.of(e)), [5.0, 4.0, 3.0, 2.0, 1.0]);
        assert_eq!((s.severity, s.default_sort), (Gravity::Cvss, DefaultSort::Severity));
        assert_eq!(s.graph_coefficients(), Coefficients::default(), "mêmes poids que le rang");
        let json = serde_json::to_value(s).unwrap();
        assert_eq!(json["formula"], "produit");
        assert_eq!(json["coefficients"]["air_gap"], 1.0);
        assert_eq!(json["default_sort"], "severity");
        assert!(json.get("default_importance").is_none(), "les défauts sont ceux de 027");
    }

    #[test]
    fn the_formulas_hold_their_bounds() {
        let s = product();
        assert_eq!(context(10, Exposure::Internet, &s), 1.0);
        assert!((context(3, Exposure::AirGap, &s) - 0.06).abs() < 1e-12);
        assert_eq!(context(0, Exposure::Internet, &s), 0.0);
        // Sum: (wI × I / 10 + wE × C / Cmax) / (wI + wE).
        let sum = RiskSettings { formula: Formula::Sum, ..s };
        assert!((context(4, Exposure::Intranet, &sum) - (0.4 + 0.6) / 2.0).abs() < 1e-12);
        let weightless = RiskSettings { importance_weight: 0.0, exposure_weight: 0.0, ..sum };
        assert_eq!(context(10, Exposure::Internet, &weightless), 0.0, "wI + wE = 0");
        // Product with zero weights: each factor is 1.
        let flat = RiskSettings { importance_weight: 0.0, exposure_weight: 0.0, ..s };
        assert_eq!(context(1, Exposure::AirGap, &flat), 1.0);
        // Every coefficient at 0: Cmax = 0, context 0.
        let mut none = s;
        for e in Exposure::ALL {
            *none.coefficients.slot(e) = 0.0;
        }
        assert_eq!(context(10, Exposure::Internet, &none), 0.0);
        assert_eq!(score(context(10, Exposure::Internet, &none), Some(9.8), "CRITICAL", &none), 0.0);
        // A weight of 2 squares the factor.
        let heavy = RiskSettings { importance_weight: 2.0, ..s };
        assert!((context(5, Exposure::Internet, &heavy) - 0.25).abs() < 1e-12);
        for i in 0..=10u8 {
            for e in Exposure::ALL {
                for f in [&s, &sum, &heavy] {
                    let c = context(i, e, f);
                    assert!((0.0..=1.0).contains(&c), "{i} {e} {c}");
                }
            }
        }
    }

    #[test]
    fn the_product_keeps_the_order_of_importance_times_coefficient() {
        let s = RiskSettings {
            coefficients: ExposureCoefficients {
                internet: 7.0,
                internet_restreint: 6.5,
                intranet: 2.0,
                reseau_restreint: 1.5,
                air_gap: 0.5,
            },
            ..product()
        };
        let mut pairs = Vec::new();
        for i in 1..=10u8 {
            for e in Exposure::ALL {
                pairs.push((f64::from(i) * s.coefficients.of(e), context(i, e, &s)));
            }
        }
        for (a, ca) in &pairs {
            for (b, cb) in &pairs {
                if (a - b).abs() < 1e-9 {
                    assert!((ca - cb).abs() < 1e-12, "{a} = {b} : {ca} / {cb}");
                } else {
                    assert_eq!(a < b, ca < cb, "{a} / {b} : {ca} / {cb}");
                }
            }
        }
    }

    #[test]
    fn sc_001_a_critical_medium_outranks_an_air_gapped_high() {
        let s = product();
        let medium = score(context(10, Exposure::Internet, &s), Some(5.5), "MEDIUM", &s);
        let high = score(context(3, Exposure::AirGap, &s), Some(8.0), "HIGH", &s);
        assert_eq!((medium, high), (55.0, 4.8));
        assert!(medium > high);
    }

    #[test]
    fn the_band_follows_the_displayed_score() {
        assert_eq!((band(74.6), band(74.4), band(49.5), band(49.4), band(24.5), band(0.0)), (4, 3, 3, 2, 2, 1));
    }

    #[test]
    fn the_severity_stands_in_for_a_missing_cvss() {
        let s = product();
        let c = context(10, Exposure::Internet, &s);
        assert_eq!(score(c, None, "CRITICAL", &s), 95.0);
        assert_eq!(score(c, None, "HIGH", &s), 80.0);
        assert_eq!(score(c, None, "medium", &s), 55.0);
        assert_eq!(score(c, None, "LOW", &s), 25.0);
        assert_eq!(score(c, None, "UNTRIAGED", &s), 10.0);
        assert_eq!(score(c, Some(f64::NAN), "HIGH", &s), 80.0);
        assert_eq!(score(c, Some(12.0), "HIGH", &s), 100.0, "CVSS borné à 10");
        // Severity « aucune »: the owner's formula alone.
        let pure = RiskSettings { severity: Gravity::None, ..s };
        assert_eq!(score(context(3, Exposure::AirGap, &pure), Some(9.8), "CRITICAL", &pure), 6.0);
        assert_eq!(score(context(7, Exposure::Intranet, &s), Some(7.3), "HIGH", &s), 30.7, "une décimale");
    }

    #[test]
    fn settings_are_validated_with_the_faulty_field() {
        let ok = RiskSettings::validate(&json!({
            "formula": "somme", "importance_weight": 1.25, "exposure_weight": "0,5",
            "coefficients": { "internet": 10, "air_gap": 0 }, "severity": "aucune", "default_sort": "risk"
        }))
        .unwrap();
        assert_eq!(ok.formula, Formula::Sum);
        assert_eq!((ok.importance_weight, ok.exposure_weight), (1.25, 0.5));
        assert_eq!((ok.coefficients.internet, ok.coefficients.intranet, ok.coefficients.air_gap), (10.0, 3.0, 0.0));
        assert_eq!((ok.severity, ok.default_sort), (Gravity::None, DefaultSort::Risk));
        assert_eq!(RiskSettings::validate(&json!({})).unwrap(), RiskSettings::standard());
        for (body, field) in [
            (json!({ "coefficients": { "internet": 11 } }), "coefficients.internet"),
            (json!({ "coefficients": { "intranet": -1 } }), "coefficients.intranet"),
            (json!({ "coefficients": { "air_gap": "beaucoup" } }), "coefficients.air_gap"),
            (json!({ "coefficients": 5 }), "coefficients"),
            (json!({ "importance_weight": 3.5 }), "importance_weight"),
            (json!({ "exposure_weight": 0.3 }), "exposure_weight"),
            (json!({ "formula": "eval(1)" }), "formula"),
            (json!({ "severity": "epss" }), "severity"),
            (json!({ "default_sort": "cvss" }), "default_sort"),
        ] {
            let err = format!("{:#}", RiskSettings::validate(&body).unwrap_err());
            assert!(err.starts_with(field), "{body} → {err}");
        }
    }

    #[test]
    fn stored_settings_fall_back_and_are_clamped() {
        assert_eq!(RiskSettings::parse("pas du json"), RiskSettings::standard());
        assert_eq!(RiskSettings::parse("[]"), RiskSettings::standard());
        // A working version's defaults are ignored; a bad field keeps its default.
        let s = RiskSettings::parse(
            r#"{"default_importance":9,"default_exposure":"air_gap","formula":"???","importance_weight":7,
                "exposure_weight":0.3,"coefficients":{"internet":42,"intranet":-3,"air_gap":"x"},"default_sort":"risk"}"#,
        );
        assert_eq!(s.formula, Formula::Product);
        assert_eq!((s.importance_weight, s.exposure_weight), (3.0, 0.25));
        assert_eq!((s.coefficients.internet, s.coefficients.intranet, s.coefficients.air_gap), (10.0, 0.0, 1.0));
        assert_eq!(s.default_sort, DefaultSort::Risk);
        let round = RiskSettings::parse(&serde_json::to_string(&s).unwrap());
        assert_eq!(round, s);
    }

    #[test]
    fn changes_are_written_old_to_new() {
        let before = RiskSettings::standard();
        let mut after = before;
        after.coefficients.internet = 0.0;
        after.formula = Formula::Sum;
        assert_eq!(
            change_text(&before, &after),
            "facteur de risque : formula produit → somme ; coefficients.internet 5 → 0"
        );
        assert_eq!(change_text(&before, &before), "facteur de risque : aucun changement");
    }

    #[test]
    fn the_preview_uses_the_same_score() {
        let s = RiskSettings { formula: Formula::Sum, exposure_weight: 2.0, ..product() };
        let defaults = crate::context::Defaults { importance: 6, exposure: Exposure::Intranet };
        let cases = cases(&s, defaults);
        assert_eq!(cases.len(), 4);
        for case in &cases {
            assert_eq!(
                case.score,
                score(context(case.importance, case.exposure, &s), Some(case.cvss), case.severity, &s)
            );
        }
        assert_eq!((cases[3].importance, cases[3].exposure), (6, Exposure::Intranet));
        assert_eq!(super::cases(&product(), crate::context::Defaults::default())[0].score, 55.0);
    }

    // ── Occurrences, from the database (T010) ────────────────────────────

    fn scan(conn: &Connection) -> i64 {
        conn.query_row(
            "INSERT INTO scans (status, started_at, finished_at, scope) VALUES ('success', ?1, ?1, 'in_use') RETURNING id",
            [db::now()],
            |r| r.get(0),
        )
        .unwrap()
    }

    fn finding(conn: &Connection, scan: i64, repository: &str, hash: &str) {
        conn.execute(
            "INSERT INTO findings (scan_id, cve, severity, status, repository_name, image_hash, resource_arn)
             VALUES (?1, 'CVE-2026-0001', 'HIGH', 'ACTIVE', ?2, ?3, ?4)",
            crate::db::sql::params![scan, repository, hash, format!("arn:{repository}@{hash}")],
        )
        .unwrap();
    }

    fn ecs(conn: &Connection, scan: i64, hash: &str, group: &str, container: &str) {
        conn.execute(
            "INSERT INTO running_containers (scan_id, image_hash, cluster, task_group, task, container)
             VALUES (?1, ?2, 'prod', ?3, 't1', ?4)",
            crate::db::sql::params![scan, hash, group, container],
        )
        .unwrap();
    }

    fn app(conn: &Connection, name: &str, importance: Option<i64>, exposure: Option<&str>) -> i64 {
        let input = crate::applications::Input {
            name: name.into(),
            importance,
            exposure: exposure.map(str::to_owned),
            ..Default::default()
        };
        crate::applications::create(conn, &input, "alice").unwrap().id
    }

    fn link(conn: &Connection, app: i64, level: &str, key: &str) {
        crate::applications::link(conn, app, level, key, "manuel", "alice").unwrap();
    }

    fn enter(conn: &Connection, level: Level, key: &str, importance: Option<i64>, exposure: Option<&str>) {
        crate::context::set_override(conn, level, key, importance, exposure, "alice").unwrap();
    }

    fn ssh_container(conn: &Connection, machine: i64, name: &str, image: &str) -> String {
        conn.execute(
            "INSERT INTO machine_containers (machine_id, container_id, name, image, state) VALUES (?1, ?2, ?2, ?3, 'running')",
            crate::db::sql::params![machine, name, image],
        )
        .unwrap();
        format!("ssh:{machine}/{name}")
    }

    fn defender(conn: &Connection, id: &str, group: Option<&str>) {
        conn.execute(
            "INSERT INTO defender_machines (id, name, rbac_group, in_scope) VALUES (?1, ?1, ?2, 1)",
            crate::db::sql::params![id, group],
        )
        .unwrap();
    }

    fn at(conn: &Connection, occurrence: &str) -> (OccurrenceContext, f64) {
        let (graph, settings) = graph(conn).unwrap();
        let c = occurrence_context(&graph, &settings, occurrence);
        let s = score(c.context, Some(8.0), "HIGH", &settings);
        (c, s)
    }

    fn pair(c: &OccurrenceContext) -> (u8, Exposure) {
        (c.effective.importance.value, c.effective.exposure.value)
    }

    #[test]
    fn occurrences_take_the_context_of_their_elements() {
        let pool = db::test_pool();
        let conn = pool.get().unwrap();
        let s = scan(&conn);
        finding(&conn, s, "portal/front", "sha256:f1");
        finding(&conn, s, "billing/api", "sha256:b1");
        finding(&conn, s, "tools/cron", "sha256:t1");
        finding(&conn, s, "shared/base", "sha256:s1");

        // Nothing attached: the default 5 / Internet, both flags set.
        let (c, score_) = at(&conn, "portal/front");
        assert_eq!((c.level, c.key.as_str(), pair(&c)), (Level::Image, "portal/front", (5, Exposure::Internet)));
        assert!(c.importance_defaulted() && c.exposure_defaulted());
        assert_eq!(score_, 40.0);
        // Changing context_defaults changes the score, nothing else written.
        crate::context::set_defaults(&conn, crate::context::Defaults { importance: 2, exposure: Exposure::Intranet })
            .unwrap();
        let (c, score_) = at(&conn, "portal/front");
        assert_eq!(pair(&c), (2, Exposure::Intranet));
        assert_eq!(score_, 9.6);
        crate::context::set_defaults(&conn, crate::context::Defaults::default()).unwrap();

        // An application (9, Internet) gives the score of its repositories.
        let portal = app(&conn, "Portail", Some(9), Some("internet"));
        link(&conn, portal, "image", "portal/front");
        let (c, score_) = at(&conn, "portal/front");
        assert_eq!(pair(&c), (9, Exposure::Internet));
        assert!(!c.importance_defaulted() && !c.exposure_defaulted());
        assert_eq!(score_, 72.0);
        // Only the importance from an application: the exposure stays flagged.
        let half = app(&conn, "Moitié", Some(8), None);
        link(&conn, half, "image", "tools/cron");
        let (c, _) = at(&conn, "tools/cron");
        assert!(!c.importance_defaulted() && c.exposure_defaulted());

        // An image of two applications: the couple of the riskiest, never mixed.
        let a = app(&conn, "A", Some(9), Some("intranet"));
        let b = app(&conn, "B", Some(4), Some("internet"));
        link(&conn, a, "image", "shared/base");
        link(&conn, b, "image", "shared/base");
        assert_eq!(pair(&at(&conn, "shared/base").0), (9, Exposure::Intranet));
        // The organisation's coefficients decide: Internet worth much more → B's couple.
        let mut settings = RiskSettings::standard();
        settings.coefficients.internet = 10.0;
        settings.coefficients.intranet = 1.0;
        save(&conn, &settings).unwrap();
        let (c, _) = at(&conn, "shared/base");
        assert_eq!(pair(&c), (4, Exposure::Internet));
        assert_eq!(c.effective.importance.application, Some(b));
        save(&conn, &RiskSettings::standard()).unwrap();

        // A container linked to two applications (image in A, direct link to B): the riskiest.
        let billing = app(&conn, "Facturation", Some(3), Some("intranet"));
        link(&conn, billing, "image", "billing/api");
        ecs(&conn, s, "sha256:b1", "service:billing", "api");
        let container = "ecs:prod/service:billing/api";
        let (c, _) = at(&conn, "billing/api");
        assert_eq!((c.level, pair(&c)), (Level::Container, (3, Exposure::Intranet)));
        let critical = app(&conn, "Critique", Some(10), Some("internet"));
        link(&conn, critical, "container", container);
        let (c, score_) = at(&conn, "billing/api");
        assert_eq!((c.key.as_str(), pair(&c)), (container, (10, Exposure::Internet)));
        assert_eq!(score_, 80.0);

        // Isolation: another organisation sees only defaults and its own settings.
        conn.execute("INSERT INTO organisations (id, slug, name, created_at) VALUES (2, 'autre', 'Autre', 'x')", [])
            .unwrap();
        let mut theirs = RiskSettings::standard();
        theirs.default_sort = DefaultSort::Risk;
        db::set_org(&conn, Some(2)).unwrap();
        save(&conn, &theirs).unwrap();
        let (c, _) = at(&conn, "portal/front");
        assert_eq!(pair(&c), (5, Exposure::Internet));
        assert!(c.importance_defaulted());
        assert_eq!(load(&conn).unwrap().default_sort, DefaultSort::Risk);
        db::set_org(&conn, Some(1)).unwrap();
        assert_eq!(load(&conn).unwrap().default_sort, DefaultSort::Severity);
        assert_eq!(pair(&at(&conn, "portal/front").0), (9, Exposure::Internet));
    }

    #[test]
    fn containers_and_machines_carry_the_context() {
        let pool = db::test_pool();
        let conn = pool.get().unwrap();
        let s = scan(&conn);
        finding(&conn, s, "portal/front", "sha256:f1");
        let portal = app(&conn, "Portail", Some(9), Some("internet"));
        link(&conn, portal, "image", "portal/front");
        let srv = crate::machines::add(&conn, "srv-12", "10.0.0.12", "").unwrap();
        let web = ssh_container(&conn, srv, "web-1", "registry.local:5000/portal/front:1.0");

        // The SSH container alone: the image's couple, evaluated on the container.
        let (c, high) = at(&conn, "portal/front");
        assert_eq!((c.level, c.key.as_str(), pair(&c)), (Level::Container, web.as_str(), (9, Exposure::Internet)));
        assert_eq!(c.label, "srv-12 › web-1");
        // The machine in Air gap caps its container: the image vulnerability's score drops.
        enter(&conn, Level::Machine, &format!("ssh:{srv}"), None, Some("air_gap"));
        let (c, capped) = at(&conn, "portal/front");
        assert_eq!(pair(&c), (9, Exposure::AirGap));
        assert!(matches!(c.effective.exposure.source, crate::context::Source::Capped { machine } if machine == srv));
        assert!(capped < high, "{capped} < {high}");
        // A second container, in ECS, not capped: the maximum over the containers.
        ecs(&conn, s, "sha256:f1", "service:portal-front", "front");
        let (c, score_) = at(&conn, "portal/front");
        assert_eq!((c.key.as_str(), pair(&c)), ("ecs:prod/service:portal-front/front", (9, Exposure::Internet)));
        assert_eq!(score_, high);
        // An override on a container that raises the maximum.
        enter(&conn, Level::Container, "ecs:prod/service:portal-front/front", Some(10), None);
        let (c, score_) = at(&conn, "portal/front");
        assert_eq!(pair(&c), (10, Exposure::Internet));
        assert!(score_ > high);
        // An override lowering the ECS container: the capped SSH one is not chosen over it
        // unless it is riskier.
        enter(&conn, Level::Container, "ecs:prod/service:portal-front/front", Some(1), Some("air_gap"));
        let (c, _) = at(&conn, "portal/front");
        assert_eq!((c.key.as_str(), pair(&c)), (web.as_str(), (9, Exposure::AirGap)));

        // An orphan Defender machine: its own values, else the default « à classer ».
        defender(&conn, "dev-1", Some("Serveurs"));
        let (c, _) = at(&conn, "machine:dev-1");
        assert_eq!((c.level, c.key.as_str(), pair(&c)), (Level::Machine, "defender:dev-1", (5, Exposure::Internet)));
        assert!(c.effective.to_classify && c.importance_defaulted());
        enter(&conn, Level::Machine, "defender:dev-1", Some(2), Some("reseau_restreint"));
        let (c, _) = at(&conn, "machine:dev-1");
        assert_eq!(pair(&c), (2, Exposure::ReseauRestreint));
        assert!(!c.effective.to_classify && !c.importance_defaulted());
        // A Defender machine attached through a group rule.
        defender(&conn, "dev-2", Some("Serveurs"));
        let infra = app(&conn, "Infrastructure", Some(8), Some("intranet"));
        link(&conn, infra, "machine", "defender-group:Serveurs");
        let (c, _) = at(&conn, "machine:dev-2");
        assert_eq!(pair(&c), (8, Exposure::Intranet));
        assert_eq!(c.effective.importance.application, Some(infra));
        // A Defender device matched to the SSH machine is evaluated as ssh:<id>.
        defender(&conn, "dev-3", None);
        conn.execute("UPDATE machines SET defender_id = 'dev-3' WHERE id = ?1", [srv]).unwrap();
        let (c, _) = at(&conn, "machine:dev-3");
        assert_eq!((c.key.clone(), c.label.as_str()), (format!("ssh:{srv}"), "srv-12"));
        assert_eq!(pair(&c), (9, Exposure::AirGap), "machine plafonnée par sa propre valeur");

        // Every occurrence of the list at once, and in a fixed number of queries.
        let before = conn.queries();
        let (graph, settings) = graph(&conn).unwrap();
        assert_eq!(conn.queries() - before, crate::context::GRAPH_QUERIES + 1);
        let all = occurrence_contexts(&graph, &settings);
        assert!(
            all.contains_key("portal/front") && all.contains_key("machine:dev-1") && all.contains_key("machine:dev-3")
        );
        assert_eq!(all["machine:dev-2"], occurrence_context(&graph, &settings, "machine:dev-2"));
    }
}
