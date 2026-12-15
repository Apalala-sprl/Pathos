//! Levels of the inherited classification (spec 027, `specs/modele-entites.md`):
//! Application › Code › Image › Container › Machine, the five exposures,
//! the element keys of each level, the normalisation of image references
//! and the organisation's default values (the only source of the defaults);
//! the graph of the elements, loaded in a fixed number of queries, and the
//! resolution of their effective values (model, section 5).
//! The word « entité » stays reserved for the entities of 016: the screens
//! speak of levels and elements.
#![cfg_attr(
    not(test),
    expect(dead_code, reason = "lu par les applications, les surcharges et les pages (027 T010 et suivantes)")
)]

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;

use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};

use crate::db::{self, sql::Connection};

/// Levels of the hierarchy, from the root.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Level {
    Application,
    Code,
    Image,
    Container,
    Machine,
}

impl Level {
    pub const ALL: [Level; 5] = [Level::Application, Level::Code, Level::Image, Level::Container, Level::Machine];

    pub fn as_str(self) -> &'static str {
        match self {
            Level::Application => "application",
            Level::Code => "code",
            Level::Image => "image",
            Level::Container => "container",
            Level::Machine => "machine",
        }
    }

    pub fn parse(text: &str) -> Option<Level> {
        Level::ALL.into_iter().find(|l| l.as_str() == text)
    }

    pub fn label(self) -> &'static str {
        match self {
            Level::Application => "Application",
            Level::Code => "Code",
            Level::Image => "Image",
            Level::Container => "Conteneur",
            Level::Machine => "Machine",
        }
    }

    /// Depth in the hierarchy: 0 for the Application, 4 for the Machine.
    pub fn rank(self) -> u8 {
        match self {
            Level::Application => 0,
            Level::Code => 1,
            Level::Image => 2,
            Level::Container => 3,
            Level::Machine => 4,
        }
    }
}

impl fmt::Display for Level {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Exposure of an element, from the most exposed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Exposure {
    Internet,
    InternetRestreint,
    Intranet,
    ReseauRestreint,
    AirGap,
}

impl Exposure {
    pub const ALL: [Exposure; 5] = [
        Exposure::Internet,
        Exposure::InternetRestreint,
        Exposure::Intranet,
        Exposure::ReseauRestreint,
        Exposure::AirGap,
    ];

    /// Value stored in the base (`applications.exposure`, `context_overrides.exposure`).
    pub fn as_str(self) -> &'static str {
        match self {
            Exposure::Internet => "internet",
            Exposure::InternetRestreint => "internet_restreint",
            Exposure::Intranet => "intranet",
            Exposure::ReseauRestreint => "reseau_restreint",
            Exposure::AirGap => "air_gap",
        }
    }

    pub fn parse(text: &str) -> Option<Exposure> {
        Exposure::ALL.into_iter().find(|e| e.as_str() == text)
    }

    pub fn label(self) -> &'static str {
        match self {
            Exposure::Internet => "Internet",
            Exposure::InternetRestreint => "Internet restreint",
            Exposure::Intranet => "Intranet",
            Exposure::ReseauRestreint => "Réseau restreint",
            Exposure::AirGap => "Air gap",
        }
    }

    /// Order used to compare two exposures until 023 brings the
    /// organisation's coefficients: Internet 5 … Air gap 1.
    pub fn rank(self) -> u8 {
        match self {
            Exposure::Internet => 5,
            Exposure::InternetRestreint => 4,
            Exposure::Intranet => 3,
            Exposure::ReseauRestreint => 2,
            Exposure::AirGap => 1,
        }
    }
}

impl fmt::Display for Exposure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Longest element key (`application_links.link_key`, `context_overrides.entity_key`).
pub const MAX_KEY: usize = 300;

/// Keys of the container and machine levels (model, section 2). Code and
/// image keys are the catalogue key (`gitlab:12`, `acme_web`) and the
/// normalised repository (`portal/front`), plain text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Key {
    /// `ssh:<machines.id>`
    SshMachine(i64),
    /// `ssh:<machines.id>/<container name>`
    SshContainer { machine: i64, name: String },
    /// `ecs:<cluster>/<task group, or ->/<container>`
    Ecs { cluster: String, group: Option<String>, container: String },
    /// `lambda:<function>` (alias or version removed)
    Lambda(String),
    /// `defender:<defender_machines.id>`, while not matched to an SSH machine
    Defender(String),
    /// `defender-group:<rbac_group>`: rule covering every Defender machine of the group
    DefenderGroup(String),
}

/// A part of a key: not empty, no control character, no `/`.
fn segment(part: &str) -> Option<&str> {
    (!part.is_empty() && !part.chars().any(|c| c.is_control() || c == '/')).then_some(part)
}

/// `machines.id` as written in a key: digits, no sign, no leading zero.
fn machine_id(digits: &str) -> Option<i64> {
    let id: i64 = digits.parse().ok()?;
    (id > 0 && id.to_string() == digits).then_some(id)
}

impl Key {
    pub fn level(&self) -> Level {
        match self {
            Key::SshMachine(_) | Key::Defender(_) | Key::DefenderGroup(_) => Level::Machine,
            Key::SshContainer { .. } | Key::Ecs { .. } | Key::Lambda(_) => Level::Container,
        }
    }

    /// The SSH machine whose deletion takes the links and overrides of this key.
    pub fn machine_id(&self) -> Option<i64> {
        match self {
            Key::SshMachine(id) | Key::SshContainer { machine: id, .. } => Some(*id),
            _ => None,
        }
    }

    /// The Lambda container of a function name or ARN, its alias removed.
    pub fn lambda(function: &str) -> Key {
        let name = function.rsplit_once(":function:").map_or(function, |(_, tail)| tail);
        Key::Lambda(name.split(':').next().unwrap_or(name).to_owned())
    }

    pub fn parse(text: &str) -> Option<Key> {
        if text.is_empty() || text.len() > MAX_KEY {
            return None;
        }
        if let Some(rest) = text.strip_prefix("ssh:") {
            return match rest.split_once('/') {
                None => machine_id(rest).map(Key::SshMachine),
                Some((id, name)) => {
                    Some(Key::SshContainer { machine: machine_id(id)?, name: segment(name)?.to_owned() })
                }
            };
        }
        if let Some(rest) = text.strip_prefix("ecs:") {
            let (cluster, rest) = rest.split_once('/')?;
            let (group, container) = rest.rsplit_once('/')?;
            if group.is_empty() || group.chars().any(char::is_control) {
                return None;
            }
            return Some(Key::Ecs {
                cluster: segment(cluster)?.to_owned(),
                group: (group != "-").then(|| group.to_owned()),
                container: segment(container)?.to_owned(),
            });
        }
        if let Some(rest) = text.strip_prefix("lambda:") {
            return segment(rest).filter(|n| !n.contains(':')).map(|n| Key::Lambda(n.to_owned()));
        }
        // Before `defender:`, which it would otherwise match.
        if let Some(rest) = text.strip_prefix("defender-group:") {
            return segment(rest).map(|g| Key::DefenderGroup(g.to_owned()));
        }
        if let Some(rest) = text.strip_prefix("defender:") {
            return segment(rest).map(|d| Key::Defender(d.to_owned()));
        }
        None
    }
}

impl fmt::Display for Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Key::SshMachine(id) => write!(f, "ssh:{id}"),
            Key::SshContainer { machine, name } => write!(f, "ssh:{machine}/{name}"),
            Key::Ecs { cluster, group, container } => {
                write!(f, "ecs:{cluster}/{}/{container}", group.as_deref().unwrap_or("-"))
            }
            Key::Lambda(name) => write!(f, "lambda:{name}"),
            Key::Defender(id) => write!(f, "defender:{id}"),
            Key::DefenderGroup(group) => write!(f, "defender-group:{group}"),
        }
    }
}

/// Check that `key` is a well-formed element key of `level` (prefix rules
/// `portal/*` and links are the business of `applications::link`).
pub fn check_key(level: Level, key: &str) -> Result<()> {
    if key.is_empty() || key.len() > MAX_KEY || key.chars().any(char::is_control) {
        bail!("clé : 1 à {MAX_KEY} caractères, sans caractère de contrôle");
    }
    match level {
        Level::Application => {
            if machine_id(key).is_none() {
                bail!("application : identifiant numérique attendu");
            }
        }
        Level::Code | Level::Image => {}
        Level::Container | Level::Machine => match Key::parse(key) {
            Some(k) if k.level() == level => {}
            _ if level == Level::Container => {
                bail!("conteneur : clé ssh:<machine>/<nom>, ecs:<cluster>/<groupe>/<conteneur> ou lambda:<fonction>")
            }
            _ => bail!("machine : clé ssh:<id>, defender:<id> ou defender-group:<groupe>"),
        },
    }
    Ok(())
}

// ── Image references ─────────────────────────────────────────────────────

/// Reference without digest nor tag (`registry/repo:tag@digest` →
/// `registry/repo`); the registry host stays.
pub fn repository(image: &str) -> &str {
    let no_digest = image.split('@').next().unwrap_or(image);
    match no_digest.rsplit_once(':') {
        Some((repo, tag)) if !tag.contains('/') => repo,
        _ => no_digest,
    }
}

/// Image key of a reference (model 2.1): without digest and tag; a known
/// repository equal to the path, or to the path without its registry; else
/// the path without its registry. Never compared on the last segment alone
/// (`team-a/api` and `team-b/api` stay apart).
pub fn normalize_image(reference: &str, known_repositories: &BTreeSet<String>) -> String {
    let path = repository(reference.trim());
    if known_repositories.contains(path) {
        return path.to_owned();
    }
    let without_registry = match path.split_once('/') {
        Some((first, rest)) if first.contains('.') || first.contains(':') || first == "localhost" => rest,
        _ => path,
    };
    without_registry.to_owned()
}

// ── Defaults of the organisation ─────────────────────────────────────────

/// Key of `meta` holding the organisation's defaults (027 owns it; 023 reads it through the graph).
pub const DEFAULTS_KEY: &str = "context_defaults";

/// Importance and exposure of what nothing classifies.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct Defaults {
    pub importance: u8,
    pub exposure: Exposure,
}

impl Default for Defaults {
    /// 5 and Internet: a forgotten element is not treated as internal.
    fn default() -> Self {
        Defaults { importance: 5, exposure: Exposure::Internet }
    }
}

impl Defaults {
    /// Defaults from user input, or the faulty field.
    pub fn validate(importance: i64, exposure: &str) -> Result<Defaults> {
        if !(1..=10).contains(&importance) {
            bail!("importance : un entier de 1 à 10");
        }
        let Some(exposure) = Exposure::parse(exposure) else {
            bail!(
                "exposition : une valeur parmi {}",
                Exposure::ALL.iter().map(|e| e.as_str()).collect::<Vec<_>>().join(", ")
            );
        };
        Ok(Defaults { importance: importance as u8, exposure })
    }

    /// Stored JSON; a missing or unreadable field takes its default.
    pub fn parse(text: &str) -> Defaults {
        let fallback = Defaults::default();
        let Ok(value) = serde_json::from_str::<serde_json::Value>(text) else { return fallback };
        let importance = value
            .get("importance")
            .and_then(serde_json::Value::as_i64)
            .filter(|i| (1..=10).contains(i))
            .map_or(fallback.importance, |i| i as u8);
        let exposure = value
            .get("exposure")
            .and_then(serde_json::Value::as_str)
            .and_then(Exposure::parse)
            .unwrap_or(fallback.exposure);
        Defaults { importance, exposure }
    }
}

/// The organisation's defaults (5 / Internet when not set or unreadable).
pub fn defaults(conn: &Connection) -> Result<Defaults> {
    Ok(db::meta_get(conn, DEFAULTS_KEY)?.as_deref().map(Defaults::parse).unwrap_or_default())
}

pub fn set_defaults(conn: &Connection, defaults: Defaults) -> Result<()> {
    let checked = Defaults::validate(i64::from(defaults.importance), defaults.exposure.as_str())?;
    db::meta_set(conn, DEFAULTS_KEY, &serde_json::to_string(&checked)?)?;
    Ok(())
}

/// `importance 5 → 7 ; exposition internet → intranet`, for the audit line (FR-029).
pub fn defaults_change_text(before: Defaults, after: Defaults) -> String {
    let mut parts = Vec::new();
    if before.importance != after.importance {
        parts.push(format!("importance {} → {}", before.importance, after.importance));
    }
    if before.exposure != after.exposure {
        parts.push(format!("exposition {} → {}", before.exposure, after.exposure));
    }
    let what = if parts.is_empty() { "aucun changement".to_owned() } else { parts.join(" ; ") };
    format!("classification par défaut : {what}")
}

// ── Values entered on an element (FR-015) ────────────────────────────────

/// Values entered on an element before and after a change, under its stored key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct OverrideChange {
    pub level: Level,
    /// The key the values are stored under: `ssh:<id>` for a matched Defender device.
    pub key: String,
    pub before: Entered,
    pub after: Entered,
}

impl OverrideChange {
    /// `image portal/front : exposition héritée → air_gap`, for the audit line (FR-026).
    pub fn text(&self) -> String {
        let field = |value: Option<String>| value.unwrap_or_else(|| "héritée".to_owned());
        let mut parts = Vec::new();
        if self.before.importance != self.after.importance {
            parts.push(format!(
                "importance {} → {}",
                field(self.before.importance.map(|i| i.to_string())),
                field(self.after.importance.map(|i| i.to_string()))
            ));
        }
        if self.before.exposure != self.after.exposure {
            parts.push(format!(
                "exposition {} → {}",
                field(self.before.exposure.map(|e| e.as_str().to_owned())),
                field(self.after.exposure.map(|e| e.as_str().to_owned()))
            ));
        }
        let what = if parts.is_empty() { "aucun changement".to_owned() } else { parts.join(" ; ") };
        format!("{} {} : {what}", self.level.label().to_lowercase(), self.key)
    }
}

fn entered_row(conn: &Connection, level: Level, key: &str) -> Result<Option<Entered>> {
    use crate::db::sql::OptionalExtension;
    let row = conn
        .query_row(
            "SELECT importance, exposure FROM context_overrides WHERE level = ?1 AND entity_key = ?2 FOR UPDATE",
            crate::db::sql::params![level.as_str(), key],
            |r| Ok((r.get::<_, Option<i64>>(0)?, r.get::<_, Option<String>>(1)?)),
        )
        .optional()?;
    Ok(row.map(|(importance, exposure)| Entered {
        importance: importance.and_then(|i| u8::try_from(i).ok()),
        exposure: exposure.as_deref().and_then(Exposure::parse),
    }))
}

/// Enter the importance and exposure of an element (`None` = inherited, or the
/// organisation's default for an orphan): an override when an application reaches it,
/// its own values when it is an orphan — the same row (model 4). The row goes when both
/// values are `None`. The application level is refused (its values live in
/// `applications`), and so are the prefix and group rules, which are no element. A
/// Defender device matched to an SSH machine is that machine: the values go under
/// `ssh:<id>` and a row left under `defender:<id>` is folded into it, so the machine
/// carries exactly what was entered.
pub fn set_override(
    conn: &Connection,
    level: Level,
    key: &str,
    importance: Option<i64>,
    exposure: Option<&str>,
    actor: &str,
) -> Result<OverrideChange> {
    use crate::db::sql::{OptionalExtension, params};
    let key = key.trim();
    if level == Level::Application {
        bail!("niveau : les valeurs d'une application se règlent sur sa fiche");
    }
    check_key(level, key)?;
    if matches!(level, Level::Code | Level::Image) && key.contains('*') {
        bail!("clé : une règle de préfixe ne porte pas de valeurs, surchargez un élément");
    }
    if let Some(importance) = importance
        && !(1..=10).contains(&importance)
    {
        bail!("importance : un entier de 1 à 10, ou vide pour hériter");
    }
    let exposure = match exposure.map(str::trim).filter(|e| !e.is_empty()) {
        None => None,
        Some(text) => match Exposure::parse(text) {
            Some(e) => Some(e),
            None => bail!(
                "exposition : une valeur parmi {}, ou vide pour hériter",
                Exposure::ALL.iter().map(|e| e.as_str()).collect::<Vec<_>>().join(", ")
            ),
        },
    };
    let after = Entered { importance: importance.and_then(|i| u8::try_from(i).ok()), exposure };

    let tx = conn.transaction()?;
    let mut stored = key.to_owned();
    let mut machine = None;
    let mut folded = None;
    let parsed = if matches!(level, Level::Container | Level::Machine) { Key::parse(key) } else { None };
    match parsed {
        Some(Key::DefenderGroup(_)) => {
            bail!("clé : une règle de groupe ne porte pas de valeurs, surchargez une machine")
        }
        Some(Key::Defender(device)) => {
            let matched: Option<i64> =
                tx.query_row("SELECT id FROM machines WHERE defender_id = ?1", [&device], |r| r.get(0)).optional()?;
            if let Some(id) = matched {
                stored = Key::SshMachine(id).to_string();
                machine = Some(id);
                folded = Some(key.to_owned());
            }
        }
        Some(k) => {
            machine = k.machine_id();
            if let (Some(id), Key::SshMachine(_)) = (machine, &k) {
                let device: Option<String> = tx
                    .query_row("SELECT defender_id FROM machines WHERE id = ?1", [id], |r| r.get(0))
                    .optional()?
                    .flatten();
                folded = device.map(|d| Key::Defender(d).to_string());
            }
        }
        None => {}
    }
    if let Some(id) = machine {
        let known: bool = tx.query_row("SELECT EXISTS (SELECT FROM machines WHERE id = ?1)", [id], |r| r.get(0))?;
        if !known {
            bail!("machine : aucune machine {id} dans l'organisation");
        }
    }
    // Before: the stored key, completed field by field by the folded Defender key (the
    // graph reads them so).
    let mut before = entered_row(&tx, level, &stored)?.unwrap_or_default();
    if let Some(device) = &folded
        && let Some(old) = entered_row(&tx, level, device)?
    {
        before.importance = before.importance.or(old.importance);
        before.exposure = before.exposure.or(old.exposure);
        tx.execute(
            "DELETE FROM context_overrides WHERE level = ?1 AND entity_key = ?2",
            params![level.as_str(), device],
        )?;
    }
    if after.importance.is_none() && after.exposure.is_none() {
        tx.execute(
            "DELETE FROM context_overrides WHERE level = ?1 AND entity_key = ?2",
            params![level.as_str(), stored],
        )?;
    } else {
        tx.execute(
            "INSERT INTO context_overrides (level, entity_key, importance, exposure, machine_id, changed_by, changed_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT (org_id, level, entity_key) DO UPDATE SET importance = excluded.importance,
                 exposure = excluded.exposure, changed_by = excluded.changed_by, changed_at = excluded.changed_at",
            params![
                level.as_str(),
                stored,
                after.importance.map(i64::from),
                after.exposure.map(Exposure::as_str),
                machine,
                actor,
                db::now()
            ],
        )?;
    }
    tx.commit()?;
    Ok(OverrideChange { level, key: stored, before, after })
}

// ── Graph ────────────────────────────────────────────────────────────────

/// Queries made by `Graph::load`, whatever the number of applications or
/// elements (model 5.2).
pub const GRAPH_QUERIES: u64 = 11;

/// Id of the current scan: the first query of `queries::current_scans`,
/// as a sub-query (no round trip of its own).
const CURRENT_SCAN: &str = "(SELECT id FROM scans WHERE status = 'success' ORDER BY started_at DESC, id DESC LIMIT 1)";

/// Weight of each exposure when two parents are compared: the rank until
/// 023 passes the organisation's coefficients (same order as `Exposure::ALL`).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Coefficients(pub [f64; 5]);

impl Default for Coefficients {
    fn default() -> Self {
        Coefficients(Exposure::ALL.map(|e| f64::from(e.rank())))
    }
}

impl Coefficients {
    pub fn of(&self, exposure: Exposure) -> f64 {
        let index = Exposure::ALL.iter().position(|e| *e == exposure).unwrap_or(0);
        self.0[index]
    }
}

/// An element of the graph: a level and its key (model, section 2).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub struct Node {
    pub level: Level,
    pub key: String,
}

impl Node {
    pub fn new(level: Level, key: impl Into<String>) -> Node {
        Node { level, key: key.into() }
    }

    fn application(id: i64) -> Node {
        Node::new(Level::Application, id.to_string())
    }
}

/// Values entered on an element (`context_overrides`): an override when an
/// application reaches it, its own values when it is an orphan.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Entered {
    pub importance: Option<u8>,
    pub exposure: Option<Exposure>,
}

/// An application and its own values (`NULL` = the organisation's default).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Application {
    pub id: i64,
    pub name: String,
    pub importance: Option<u8>,
    pub exposure: Option<Exposure>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Rule {
    Exact,
    /// `portal/*`: every key starting with `portal/` (code and image levels).
    Prefix,
    /// `defender-group:<rbac_group>`: every Defender machine of the group.
    Group,
}

/// A stored link Application → element (`application_links`).
#[derive(Clone, Debug)]
struct Link {
    application: i64,
    /// `code`, `image`, `container`, `machine` or `sbom`.
    level: String,
    key: String,
    rule: Rule,
}

impl Link {
    /// Does the link reach the element `level` / `key` (a machine of the
    /// Defender group `group`)?
    fn covers(&self, level: Level, key: &str, group: Option<&str>) -> bool {
        if self.level != level.as_str() {
            return false;
        }
        match self.rule {
            Rule::Exact => self.key == key,
            Rule::Prefix => self.key.strip_suffix('*').is_some_and(|prefix| key.starts_with(prefix)),
            Rule::Group => group.is_some_and(|g| self.key.strip_prefix("defender-group:") == Some(g)),
        }
    }
}

/// A container of the current data: ECS and Lambda from the current scan,
/// SSH from the last scan of its machine.
#[derive(Clone, Debug, Default)]
struct Container {
    images: BTreeSet<String>,
    machine: Option<i64>,
}

/// A machine: SSH (`ssh:<id>`, with its Defender device once matched) or a
/// Defender device alone (`defender:<id>`).
#[derive(Clone, Debug, Default)]
pub struct Machine {
    pub name: String,
    /// `machines.network`: an observed fact, never read as an exposure (C25).
    pub network: Option<String>,
    pub defender: Option<String>,
    pub group: Option<String>,
    pub tags: Option<String>,
    pub in_scope: bool,
    containers: BTreeSet<String>,
}

/// Where an effective value comes from.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Source {
    /// Entered on the element, which an application reaches: « surcharge ».
    Override,
    /// Entered on the element, an orphan: « valeur propre ».
    Own,
    /// Entered on an element above it.
    Element { level: Level, key: String },
    /// Set on the application.
    Application { id: i64 },
    /// The organisation's default.
    Default,
    /// Lowered to the exposure entered on the SSH machine that hosts the container (FR-032).
    Capped { machine: i64 },
}

/// An effective value and its origin.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Field<T> {
    pub value: T,
    pub source: Source,
    /// Application of the path that gave the value, if one reaches the element.
    pub application: Option<i64>,
}

impl<T> Field<T> {
    fn new(value: T, source: Source, application: Option<i64>) -> Field<T> {
        Field { value, source, application }
    }

    /// The flag « par défaut ».
    pub fn defaulted(&self) -> bool {
        self.source == Source::Default
    }
}

/// Importance and exposure of an element, computed, never stored.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Effective {
    pub importance: Field<u8>,
    pub exposure: Field<Exposure>,
    /// An application reaches the element (link, level above, hosted container).
    pub attached: bool,
    /// An orphan with a field still at the organisation's default: « à classer ».
    pub to_classify: bool,
}

impl Effective {
    fn fallback(defaults: Defaults, application: Option<i64>) -> Effective {
        Effective {
            importance: Field::new(defaults.importance, Source::Default, application),
            exposure: Field::new(defaults.exposure, Source::Default, application),
            attached: application.is_some(),
            to_classify: false,
        }
    }
}

/// Element of an application's tree.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Member {
    pub level: Level,
    pub key: String,
    /// A stored link of the application, else found by the scans or the code links.
    pub direct: bool,
    /// Present in the current data; a stored link to a vanished element stays, « absent ».
    pub present: bool,
    /// The prefix or group rule that brought it; equal to `key` for a rule that covers nothing yet.
    pub rule: Option<String>,
    pub children: Vec<Member>,
}

impl Member {
    /// `direct`, `relevé` or `absent`, as the tree shows it.
    pub fn mark(&self) -> &'static str {
        match (self.present, self.direct) {
            (false, _) => "absent",
            (true, true) => "direct",
            (true, false) => "relevé",
        }
    }
}

/// A current SBOM attached to an application or to one of its elements.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct AttachedSbom {
    pub kind: String,
    pub asset: String,
    /// Stored link (`application_links`, level `sbom`), else derived (same name, member element).
    pub direct: bool,
    pub present: bool,
}

/// Tree of an application: its elements and the SBOMs attached to them.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Members {
    pub roots: Vec<Member>,
    pub sboms: Vec<AttachedSbom>,
}

/// Every member of a tree, parents before their children.
pub fn walk<'a>(members: &'a [Member], f: &mut impl FnMut(&'a Member)) {
    for member in members {
        f(member);
        walk(&member.children, f);
    }
}

/// The elements, their stored and derived links and the entered values of
/// the organisation on the connection, loaded in `GRAPH_QUERIES` queries.
#[derive(Clone, Debug, Default)]
pub struct Graph {
    pub defaults: Defaults,
    applications: BTreeMap<i64, Application>,
    links: Vec<Link>,
    entered: HashMap<Node, Entered>,
    /// Projects of the code catalogue (present).
    codes: BTreeSet<String>,
    /// Stored aliases: forge key → SonarQube key (`quality_gate_keys`).
    aliases: BTreeMap<String, String>,
    /// Code → image (`sonar_links`): (repository, project key).
    sonar_links: BTreeSet<(String, String)>,
    /// Images of the current data (normalised).
    images: BTreeSet<String>,
    containers: BTreeMap<String, Container>,
    machines: BTreeMap<String, Machine>,
    /// Defender device → SSH machine it was matched to (`machines.defender_id`).
    matched: BTreeMap<String, i64>,
    /// Current SBOMs: (kind, asset).
    sboms: BTreeSet<(String, String)>,
    /// Weights `resolve` compares parents with: the rank, or the organisation's
    /// coefficients once 023 sets them (`risk::graph`).
    coefficients: Coefficients,
}

impl Graph {
    pub fn load(conn: &Connection) -> Result<Graph> {
        let mut graph = Graph::default();

        // 1. Applications.
        let mut stmt = conn.prepare("SELECT id, name, importance, exposure FROM applications")?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, Option<i64>>(2)?,
                r.get::<_, Option<String>>(3)?,
            ))
        })?;
        for row in rows {
            let (id, name, importance, exposure) = row?;
            let importance = importance.and_then(|i| u8::try_from(i).ok());
            let exposure = exposure.as_deref().and_then(Exposure::parse);
            graph.applications.insert(id, Application { id, name, importance, exposure });
        }

        // 2. Stored links, prefix and group rules.
        let mut stmt = conn.prepare("SELECT application_id, level, link_key, rule FROM application_links")?;
        let rows = stmt.query_map([], |r| {
            Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?, r.get::<_, Option<String>>(3)?))
        })?;
        for row in rows {
            let (application, level, key, rule) = row?;
            let rule = match rule.as_deref() {
                Some("prefix") => Rule::Prefix,
                Some("group") => Rule::Group,
                _ => Rule::Exact,
            };
            graph.links.push(Link { application, level, key, rule });
        }

        // 3. Entered values.
        let mut stmt = conn.prepare("SELECT level, entity_key, importance, exposure FROM context_overrides")?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, Option<i64>>(2)?,
                r.get::<_, Option<String>>(3)?,
            ))
        })?;
        let mut entered = Vec::new();
        for row in rows {
            let (level, key, importance, exposure) = row?;
            let Some(level) = Level::parse(&level) else { continue };
            let importance = importance.and_then(|i| u8::try_from(i).ok());
            let exposure = exposure.as_deref().and_then(Exposure::parse);
            entered.push((Node::new(level, key), Entered { importance, exposure }));
        }

        // 4. Code → image.
        let mut stmt = conn.prepare("SELECT repository_name, project_key FROM sonar_links")?;
        for row in stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))? {
            graph.sonar_links.insert(row?);
        }

        // 5. Code catalogue and stored aliases Git → SonarQube. A target that is a forge key
        //    is ignored: an alias never points back to a forge (no cycle).
        let mut stmt = conn.prepare(
            "SELECT c.project_key, q.project_key, q.sonar_key
               FROM code_catalog c FULL JOIN quality_gate_keys q ON q.project_key = c.project_key",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((r.get::<_, Option<String>>(0)?, r.get::<_, Option<String>>(1)?, r.get::<_, Option<String>>(2)?))
        })?;
        for row in rows {
            let (present, forge, sonar) = row?;
            graph.codes.extend(present);
            if let (Some(forge), Some(sonar)) = (forge, sonar)
                && crate::quality_gate::is_forge(&forge)
                && !crate::quality_gate::is_forge(&sonar)
            {
                graph.aliases.insert(forge, sonar);
            }
        }

        // 6. Current SBOMs.
        let mut stmt = conn.prepare("SELECT DISTINCT kind, asset FROM sboms WHERE current = 1")?;
        for row in stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))? {
            graph.sboms.insert(row?);
        }

        // 7. Repositories and Lambda functions of the current scan.
        let mut stmt = conn.prepare(&format!(
            "SELECT DISTINCT repository_name, lambda_functions FROM findings
              WHERE scan_id = {CURRENT_SCAN} AND repository_name IS NOT NULL"
        ))?;
        for row in stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?)))? {
            let (repository, lambdas) = row?;
            for function in crate::queries::lambdas(lambdas) {
                let key = Key::lambda(&function).to_string();
                graph.containers.entry(key).or_default().images.insert(repository.clone());
            }
            graph.images.insert(repository);
        }

        // 8. ECS containers of the current scan and the repository of their digest.
        let mut stmt = conn.prepare(&format!(
            "SELECT DISTINCT rc.cluster, rc.task_group, rc.container, f.repository_name
               FROM running_containers rc
               LEFT JOIN (SELECT DISTINCT image_hash, repository_name FROM findings
                           WHERE scan_id = {CURRENT_SCAN} AND repository_name IS NOT NULL) f
                 ON f.image_hash = rc.image_hash
              WHERE rc.scan_id = {CURRENT_SCAN}"
        ))?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, Option<String>>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, Option<String>>(3)?,
            ))
        })?;
        for row in rows {
            let (cluster, group, container, repository) = row?;
            let group = group.filter(|g| !g.is_empty());
            let key = Key::Ecs { cluster, group, container }.to_string();
            let node = graph.containers.entry(key).or_default();
            if let Some(repository) = repository {
                node.images.insert(repository.clone());
                graph.images.insert(repository);
            }
        }
        // Repositories of the scan: the known names of the normalisation (model 2.1).
        let known = graph.images.clone();

        // 9. SSH machines, their containers and their matched Defender device.
        let mut stmt = conn.prepare(
            "SELECT m.id, m.name, m.network, m.defender_id, c.name, c.image
               FROM machines m LEFT JOIN machine_containers c ON c.machine_id = m.id",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, Option<String>>(2)?,
                r.get::<_, Option<String>>(3)?,
                r.get::<_, Option<String>>(4)?,
                r.get::<_, Option<String>>(5)?,
            ))
        })?;
        for row in rows {
            let (id, name, network, defender, container, image) = row?;
            if let Some(defender) = &defender {
                graph.matched.insert(defender.clone(), id);
            }
            let machine = graph.machines.entry(Key::SshMachine(id).to_string()).or_default();
            machine.name = name;
            machine.network = network;
            machine.defender = defender;
            if let (Some(container), Some(image)) = (container, image) {
                let key = Key::SshContainer { machine: id, name: container }.to_string();
                machine.containers.insert(key.clone());
                let image = normalize_image(&image, &known);
                let node = graph.containers.entry(key).or_default();
                node.machine = Some(id);
                node.images.insert(image.clone());
                graph.images.insert(image);
            }
        }

        // 10. Defender devices: one node `ssh:<id>` once matched, else `defender:<id>`.
        let mut stmt = conn.prepare("SELECT id, name, rbac_group, tags, in_scope FROM defender_machines")?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, Option<String>>(2)?,
                r.get::<_, Option<String>>(3)?,
                r.get::<_, i64>(4)?,
            ))
        })?;
        for row in rows {
            let (id, name, group, tags, in_scope) = row?;
            let key = match graph.matched.get(&id) {
                Some(machine) => Key::SshMachine(*machine).to_string(),
                None => Key::Defender(id.clone()).to_string(),
            };
            let machine = graph.machines.entry(key).or_default();
            if machine.name.is_empty() {
                machine.name = name;
            }
            machine.defender = Some(id);
            machine.group = group.filter(|g| !g.is_empty());
            machine.tags = tags;
            machine.in_scope = in_scope != 0;
        }

        // 11. The organisation's defaults.
        graph.defaults = defaults(conn)?;

        // Image SBOMs name an image too (model 2.1).
        let sbom_images: Vec<String> = graph
            .sboms
            .iter()
            .filter(|(kind, _)| kind == "image")
            .map(|(_, asset)| normalize_image(asset, &known))
            .collect();
        graph.images.extend(sbom_images);

        // A matched Defender device is the SSH machine: its links and values follow it; the
        // values entered on the SSH key win field by field (the matching refuses a conflict).
        for i in 0..graph.links.len() {
            if graph.links[i].level == Level::Machine.as_str() {
                let key = graph.canonical(Level::Machine, &graph.links[i].key);
                graph.links[i].key = key;
            }
        }
        let (aliased, direct): (Vec<_>, Vec<_>) =
            entered.into_iter().partition(|(node, _)| graph.canonical(node.level, &node.key) != node.key);
        graph.entered.extend(direct);
        for (node, values) in aliased {
            let key = graph.canonical(node.level, &node.key);
            let slot = graph.entered.entry(Node::new(node.level, key)).or_default();
            slot.importance = slot.importance.or(values.importance);
            slot.exposure = slot.exposure.or(values.exposure);
        }
        Ok(graph)
    }

    /// The key of the node that carries `key`: `defender:<id>` of a matched device → `ssh:<id>`.
    fn canonical(&self, level: Level, key: &str) -> String {
        if level == Level::Machine
            && let Some(device) = key.strip_prefix("defender:")
            && let Some(machine) = self.matched.get(device)
        {
            return Key::SshMachine(*machine).to_string();
        }
        key.to_owned()
    }

    pub fn application(&self, id: i64) -> Option<&Application> {
        self.applications.get(&id)
    }

    /// Images of the current data (normalised repositories).
    pub fn images(&self) -> &BTreeSet<String> {
        &self.images
    }

    /// Keys of the containers of the current data.
    pub fn containers(&self) -> impl Iterator<Item = &String> {
        self.containers.keys()
    }

    /// Machines by key (`ssh:<id>`, `defender:<id>`).
    pub fn machines(&self) -> &BTreeMap<String, Machine> {
        &self.machines
    }

    pub fn machine(&self, key: &str) -> Option<&Machine> {
        self.machines.get(&self.canonical(Level::Machine, key))
    }

    /// The key that carries an element's values: `ssh:<id>` for a matched Defender device.
    pub fn key_of(&self, level: Level, key: &str) -> String {
        self.canonical(level, key)
    }

    /// Values entered on an element (those of a matched Defender device included).
    pub fn entered(&self, level: Level, key: &str) -> Entered {
        self.entered.get(&Node::new(level, self.canonical(level, key))).copied().unwrap_or_default()
    }

    /// Present containers that run an image.
    pub fn containers_running(&self, image: &str) -> Vec<&String> {
        self.containers.iter().filter(|(_, c)| c.images.contains(image)).map(|(key, _)| key).collect()
    }

    /// Applications that reach an element: stored links, levels above, hosted containers.
    pub fn applications_of(&self, level: Level, key: &str) -> BTreeSet<i64> {
        let mut out = BTreeSet::new();
        self.collect_applications(&Node::new(level, self.canonical(level, key)), &mut out);
        out
    }

    fn collect_applications(&self, node: &Node, out: &mut BTreeSet<i64>) {
        for parent in self.parents(node) {
            match parent.level {
                Level::Application => {
                    out.extend(parent.key.parse::<i64>().ok().filter(|id| self.applications.contains_key(id)));
                }
                _ => self.collect_applications(&parent, out),
            }
        }
    }

    /// Name of an application, or « l'application <id> ».
    pub fn application_name(&self, id: i64) -> String {
        self.applications.get(&id).map_or_else(|| format!("l'application {id}"), |a| a.name.clone())
    }

    /// « héritée de Portail client », « renseignée sur l'image portal/front »…
    pub fn origin_text(&self, source: &Source, application: Option<i64>) -> String {
        match source {
            Source::Override => "surcharge".to_owned(),
            Source::Own => "valeur propre".to_owned(),
            Source::Element { level, key } => {
                format!("renseignée sur {} {}", level.label().to_lowercase(), self.label(*level, key))
            }
            Source::Application { id } => format!("héritée de {}", self.application_name(*id)),
            Source::Default => match application {
                Some(id) => format!("défaut de l'organisation (via {})", self.application_name(id)),
                None => "défaut de l'organisation".to_owned(),
            },
            Source::Capped { machine } => {
                format!(
                    "plafonnée par la machine {}",
                    self.label(Level::Machine, &Key::SshMachine(*machine).to_string())
                )
            }
        }
    }

    /// `importance 9 · Internet` and where both come from, as the screens show them.
    pub fn describe(&self, e: &Effective) -> (String, String) {
        let values = format!("importance {} · {}", e.importance.value, e.exposure.value.label());
        let (i, x) = (
            self.origin_text(&e.importance.source, e.importance.application),
            self.origin_text(&e.exposure.source, e.exposure.application),
        );
        let origin = if i == x { i } else { format!("importance : {i} ; exposition : {x}") };
        let origin = if e.to_classify { format!("{origin} — à classer") } else { origin };
        (values, origin)
    }

    /// Readable name of an element: `srv-12 › web-1` for an SSH container, the machine's
    /// name for a machine, the key otherwise.
    pub fn label(&self, level: Level, key: &str) -> String {
        match (level, Key::parse(key)) {
            (Level::Container, Some(Key::SshContainer { machine, name })) => {
                match self.machines.get(&Key::SshMachine(machine).to_string()) {
                    Some(m) if !m.name.is_empty() => format!("{} › {name}", m.name),
                    _ => key.to_owned(),
                }
            }
            (Level::Machine, Some(Key::SshMachine(_) | Key::Defender(_))) => match self.machine(key) {
                Some(m) if !m.name.is_empty() => m.name.clone(),
                _ => key.to_owned(),
            },
            _ => key.to_owned(),
        }
    }

    /// Compare parents with the organisation's coefficients (023) instead of the rank.
    pub fn set_coefficients(&mut self, coefficients: Coefficients) {
        self.coefficients = coefficients;
    }

    /// Effective values of an element, exposures compared by the graph's coefficients
    /// (the rank unless `set_coefficients` was called).
    pub fn resolve(&self, level: Level, key: &str) -> Effective {
        self.resolve_with(level, key, &self.coefficients)
    }

    /// Effective values of an element (model, section 5), exposures compared
    /// by `coefficients` when choosing the riskiest parent.
    pub fn resolve_with(&self, level: Level, key: &str, coefficients: &Coefficients) -> Effective {
        self.effective(&Node::new(level, self.canonical(level, key)), coefficients)
    }

    fn effective(&self, node: &Node, coefficients: &Coefficients) -> Effective {
        let defaults = self.defaults;
        if node.level == Level::Application {
            let Some(app) = node.key.parse::<i64>().ok().and_then(|id| self.applications.get(&id)) else {
                return Effective::fallback(defaults, None);
            };
            let mut values = Effective::fallback(defaults, Some(app.id));
            if let Some(importance) = app.importance {
                values.importance = Field::new(importance, Source::Application { id: app.id }, Some(app.id));
            }
            if let Some(exposure) = app.exposure {
                values.exposure = Field::new(exposure, Source::Application { id: app.id }, Some(app.id));
            }
            return values;
        }

        // Parents that carry a classification: reached by an application, or holding an
        // entered value somewhere above. A parent at the bare default does not compete.
        let mut candidates: Vec<(Option<Node>, Effective)> = Vec::new();
        for parent in self.parents(node) {
            let mut values = self.effective(&parent, coefficients);
            if !values.attached && values.importance.defaulted() && values.exposure.defaulted() {
                continue;
            }
            // An orphan container's own values do not climb to its machine (model 6: a
            // machine without an attached container is an orphan, no inheritance).
            if node.level == Level::Machine && parent.level == Level::Container && !values.attached {
                continue;
            }
            for source in [&mut values.importance.source, &mut values.exposure.source] {
                if matches!(source, Source::Override | Source::Own) {
                    *source = Source::Element { level: parent.level, key: parent.key.clone() };
                }
            }
            candidates.push((Some(parent), values));
        }
        let attached = candidates.iter().any(|(_, values)| values.attached);
        // An attached parent outranks any orphan's entered values: the couple retained is
        // always an application's (model 6, « l'application la plus à risque »).
        if attached {
            candidates.retain(|(_, values)| values.attached);
        }
        if candidates.is_empty() {
            // Orphan: its own values below, else the default (which the machine still caps).
            candidates.push((None, Effective::fallback(defaults, None)));
        }
        // FR-032: the exposure entered on the hosting machine caps every candidate.
        if let Some((machine, cap)) = self.cap(node) {
            for (_, values) in &mut candidates {
                if cap.rank() < values.exposure.value.rank() {
                    let application = values.exposure.application;
                    values.exposure = Field::new(cap, Source::Capped { machine }, application);
                }
            }
        }

        let entered = self.entered.get(node).copied().unwrap_or_default();
        let weigh = |values: &Effective| {
            let importance = entered.importance.unwrap_or(values.importance.value);
            let coefficient = coefficients.of(entered.exposure.unwrap_or(values.exposure.value));
            (f64::from(importance) * coefficient, importance, coefficient)
        };
        // The riskiest couple of one parent, the element's entered values applied; ties:
        // larger importance, larger coefficient, smaller application id, smaller node.
        let best = candidates
            .into_iter()
            .max_by(|(node_a, a), (node_b, b)| {
                let (risk_a, importance_a, coefficient_a) = weigh(a);
                let (risk_b, importance_b, coefficient_b) = weigh(b);
                let app = |values: &Effective| values.importance.application.unwrap_or(i64::MAX);
                risk_a
                    .total_cmp(&risk_b)
                    .then(importance_a.cmp(&importance_b))
                    .then(coefficient_a.total_cmp(&coefficient_b))
                    .then_with(|| app(b).cmp(&app(a)))
                    .then_with(|| node_b.cmp(node_a))
            })
            .map(|(_, values)| values)
            .unwrap_or_else(|| Effective::fallback(defaults, None));

        let own = if attached { Source::Override } else { Source::Own };
        let importance = match entered.importance {
            Some(value) => Field::new(value, own.clone(), best.importance.application),
            None => best.importance,
        };
        let exposure = match entered.exposure {
            Some(value) => Field::new(value, own, best.exposure.application),
            None => best.exposure,
        };
        let to_classify = !attached && (importance.defaulted() || exposure.defaulted());
        Effective { importance, exposure, attached, to_classify }
    }

    /// The SSH machine hosting a container and the exposure entered on it.
    fn cap(&self, node: &Node) -> Option<(i64, Exposure)> {
        if node.level != Level::Container {
            return None;
        }
        let machine = Key::parse(&node.key)?.machine_id()?;
        let exposure = self.entered.get(&Node::new(Level::Machine, Key::SshMachine(machine).to_string()))?.exposure?;
        Some((machine, exposure))
    }

    /// Stored links and active derived links towards `node` (model, section 3).
    fn parents(&self, node: &Node) -> BTreeSet<Node> {
        let group = match node.level {
            Level::Machine => self.machines.get(&node.key).and_then(|m| m.group.as_deref()),
            _ => None,
        };
        let mut parents: BTreeSet<Node> = self
            .links
            .iter()
            .filter(|link| link.covers(node.level, &node.key, group))
            .map(|link| Node::application(link.application))
            .collect();
        match node.level {
            Level::Application => {}
            // The SonarQube project is the child of the Git repositories aliased to it.
            Level::Code => parents.extend(
                self.aliases
                    .iter()
                    .filter(|(_, sonar)| **sonar == node.key)
                    .map(|(forge, _)| Node::new(Level::Code, forge)),
            ),
            Level::Image => parents.extend(
                self.sonar_links
                    .iter()
                    .filter(|(repository, _)| *repository == node.key)
                    .map(|(_, project)| Node::new(Level::Code, project)),
            ),
            Level::Container => {
                if let Some(container) = self.containers.get(&node.key) {
                    parents.extend(container.images.iter().map(|image| Node::new(Level::Image, image)));
                }
            }
            Level::Machine => {
                if let Some(machine) = self.machines.get(&node.key) {
                    parents.extend(machine.containers.iter().map(|key| Node::new(Level::Container, key)));
                }
            }
        }
        parents
    }

    /// Tree of an application: its stored links (rules expanded over the
    /// current data), then what the code links and the scans derive below.
    pub fn application_members(&self, id: i64) -> Members {
        let mut members = Members::default();
        let links: Vec<&Link> = self.links.iter().filter(|link| link.application == id).collect();
        for level in [Level::Code, Level::Image, Level::Container, Level::Machine] {
            for link in links.iter().filter(|link| link.level == level.as_str()) {
                let keys: Vec<String> = match link.rule {
                    Rule::Exact => vec![link.key.clone()],
                    Rule::Prefix => {
                        // Code: also the keys still known by an alias or a code link once out
                        // of the catalogue, which `resolve` keeps attached (member() marks
                        // them « absent »).
                        let pool: BTreeSet<&String> = if level == Level::Code {
                            self.codes
                                .iter()
                                .chain(self.aliases.iter().flat_map(|(forge, sonar)| [forge, sonar]))
                                .chain(self.sonar_links.iter().map(|(_, project)| project))
                                .collect()
                        } else {
                            self.images.iter().collect()
                        };
                        pool.into_iter().filter(|key| link.covers(level, key, None)).cloned().collect()
                    }
                    Rule::Group => self
                        .machines
                        .iter()
                        .filter(|(key, machine)| link.covers(level, key, machine.group.as_deref()))
                        .map(|(key, _)| key.clone())
                        .collect(),
                };
                let rule = (link.rule != Rule::Exact).then(|| link.key.clone());
                if keys.is_empty() {
                    let placeholder = Member {
                        level,
                        key: link.key.clone(),
                        direct: true,
                        present: false,
                        rule,
                        children: Vec::new(),
                    };
                    members.roots.push(placeholder);
                    continue;
                }
                for key in keys {
                    let mut member = self.member(level, &key, true);
                    member.rule = rule.clone();
                    members.roots.push(member);
                }
            }
        }

        // SBOMs: linked by name (`sbom` links) or the same name as the application, then
        // those of the code and images of the tree.
        let mut sboms: BTreeMap<(String, String), AttachedSbom> = BTreeMap::new();
        let kind = "application".to_owned();
        for link in links.iter().filter(|link| link.level == "sbom") {
            let id = (kind.clone(), link.key.clone());
            let present = self.sboms.contains(&id);
            sboms.insert(id, AttachedSbom { kind: kind.clone(), asset: link.key.clone(), direct: true, present });
        }
        if let Some(app) = self.applications.get(&id) {
            let id = (kind.clone(), app.name.clone());
            if self.sboms.contains(&id) && !sboms.contains_key(&id) {
                sboms.insert(id, AttachedSbom { kind, asset: app.name.clone(), direct: false, present: true });
            }
        }
        let (mut codes, mut images) = (BTreeSet::new(), BTreeSet::new());
        walk(&members.roots, &mut |member| match member.level {
            Level::Code => {
                codes.insert(member.key.clone());
            }
            Level::Image => {
                images.insert(member.key.clone());
            }
            _ => {}
        });
        for (kind, asset) in &self.sboms {
            let belongs = match kind.as_str() {
                "code" => codes.contains(asset),
                "image" => images.contains(&normalize_image(asset, &self.images)),
                _ => false,
            };
            if belongs {
                let sbom = AttachedSbom { kind: kind.clone(), asset: asset.clone(), direct: false, present: true };
                sboms.entry((kind.clone(), asset.clone())).or_insert(sbom);
            }
        }
        members.sboms = sboms.into_values().collect();
        members
    }

    fn member(&self, level: Level, key: &str, direct: bool) -> Member {
        let mut children = Vec::new();
        let present = match level {
            Level::Application => key.parse().is_ok_and(|id| self.applications.contains_key(&id)),
            Level::Code => {
                if let Some(sonar) = self.aliases.get(key) {
                    children.push(self.member(Level::Code, sonar, false));
                }
                for (repository, _) in self.sonar_links.iter().filter(|(_, project)| project == key) {
                    children.push(self.member(Level::Image, repository, false));
                }
                self.codes.contains(key)
            }
            Level::Image => {
                for (container, _) in self.containers.iter().filter(|(_, c)| c.images.contains(key)) {
                    children.push(self.member(Level::Container, container, false));
                }
                self.images.contains(key)
            }
            Level::Container => match self.containers.get(key) {
                Some(container) => {
                    if let Some(machine) = container.machine {
                        children.push(self.member(Level::Machine, &Key::SshMachine(machine).to_string(), false));
                    }
                    true
                }
                None => false,
            },
            Level::Machine => self.machines.contains_key(key),
        };
        Member { level, key: key.to_owned(), direct, present, rule: None, children }
    }

    /// Occurrences of the vulnerability list (`repository_name`, `machine:<Defender id>`)
    /// that belong to the application: images of its tree and of its containers, Defender
    /// devices of its machines.
    pub fn occurrences(&self, id: i64) -> BTreeSet<String> {
        let members = self.application_members(id);
        let mut out = BTreeSet::new();
        walk(&members.roots, &mut |member| {
            if member.rule.as_deref() == Some(member.key.as_str()) {
                return; // a rule that covers nothing yet
            }
            match member.level {
                Level::Image => {
                    out.insert(member.key.clone());
                }
                Level::Container => {
                    if let Some(container) = self.containers.get(&member.key) {
                        out.extend(container.images.iter().cloned());
                    }
                }
                Level::Machine => {
                    let device = member
                        .key
                        .strip_prefix("defender:")
                        .map(str::to_owned)
                        .or_else(|| self.machines.get(&member.key).and_then(|m| m.defender.clone()));
                    if let Some(device) = device {
                        out.insert(format!("machine:{device}"));
                    }
                }
                Level::Application | Level::Code => {}
            }
        });
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn levels_and_exposures_round_trip() {
        for level in Level::ALL {
            assert_eq!(Level::parse(level.as_str()), Some(level));
        }
        assert_eq!(Level::ALL.map(Level::rank), [0, 1, 2, 3, 4]);
        assert_eq!(Level::Container.label(), "Conteneur");
        assert_eq!(Level::parse("Machine"), None);
        assert_eq!(Level::parse("sbom"), None);
        let stored: Vec<&str> = Exposure::ALL.iter().map(|e| e.as_str()).collect();
        assert_eq!(stored, ["internet", "internet_restreint", "intranet", "reseau_restreint", "air_gap"]);
        for exposure in Exposure::ALL {
            assert_eq!(Exposure::parse(exposure.as_str()), Some(exposure));
            // Serde writes the stored value.
            assert_eq!(serde_json::to_string(&exposure).unwrap(), format!("\"{}\"", exposure.as_str()));
        }
        assert_eq!(Exposure::ALL.map(Exposure::rank), [5, 4, 3, 2, 1]);
        assert_eq!(Exposure::ReseauRestreint.label(), "Réseau restreint");
        assert_eq!(Exposure::parse("Internet"), None);
        assert_eq!(Exposure::parse("air gap"), None);
        assert_eq!(Exposure::parse(""), None);
    }

    #[test]
    fn element_keys_round_trip() {
        let keys = [
            ("ssh:12", Key::SshMachine(12), Level::Machine, Some(12)),
            ("ssh:12/web-1", Key::SshContainer { machine: 12, name: "web-1".into() }, Level::Container, Some(12)),
            (
                "ecs:prod/service:portal-front/front",
                Key::Ecs {
                    cluster: "prod".into(),
                    group: Some("service:portal-front".into()),
                    container: "front".into(),
                },
                Level::Container,
                None,
            ),
            (
                "ecs:prod/-/batch",
                Key::Ecs { cluster: "prod".into(), group: None, container: "batch".into() },
                Level::Container,
                None,
            ),
            ("lambda:report", Key::Lambda("report".into()), Level::Container, None),
            ("defender:4f2a9c", Key::Defender("4f2a9c".into()), Level::Machine, None),
            (
                "defender-group:Production-Portail",
                Key::DefenderGroup("Production-Portail".into()),
                Level::Machine,
                None,
            ),
        ];
        for (text, key, level, machine) in keys {
            assert_eq!(Key::parse(text).as_ref(), Some(&key), "{text}");
            assert_eq!(key.to_string(), text);
            assert_eq!(key.level(), level, "{text}");
            assert_eq!(key.machine_id(), machine, "{text}");
            check_key(level, text).unwrap();
        }
        assert_eq!(
            Key::lambda("arn:aws:lambda:eu-west-1:123456789012:function:report:live"),
            Key::Lambda("report".into())
        );
        assert_eq!(Key::lambda("report:3"), Key::Lambda("report".into()));
        assert_eq!(Key::lambda("report"), Key::Lambda("report".into()));
    }

    #[test]
    fn malformed_keys_are_refused() {
        for bad in [
            "",
            "ssh:",
            "ssh:0",
            "ssh:-3",
            "ssh:+3",
            "ssh:03",
            "ssh:abc",
            "ssh:3/",
            "ssh:3/a/b",
            "ssh:/web",
            "ecs:prod",
            "ecs:prod/front",
            "ecs:/-/front",
            "ecs:prod//front",
            "ecs:prod/-/",
            "lambda:",
            "lambda:report:live",
            "defender:",
            "defender-group:",
            "machine:4f2a9c",
            "portal/front",
            "ssh:3/web\n",
        ] {
            assert_eq!(Key::parse(bad), None, "{bad:?}");
        }
        assert!(Key::parse(&format!("defender:{}", "x".repeat(MAX_KEY))).is_none(), "trop longue");
        // The level must match the key.
        assert!(check_key(Level::Machine, "ssh:3/web").is_err());
        assert!(check_key(Level::Container, "ssh:3").is_err());
        assert!(check_key(Level::Container, "defender-group:prod").is_err());
        assert!(check_key(Level::Machine, "portal/front").is_err());
        assert!(check_key(Level::Application, "Portail").is_err());
        check_key(Level::Application, "3").unwrap();
        check_key(Level::Image, "portal/front").unwrap();
        check_key(Level::Code, "gitlab:12").unwrap();
        assert!(check_key(Level::Code, "").is_err());
        assert!(check_key(Level::Image, &"a".repeat(MAX_KEY + 1)).is_err());
        assert!(check_key(Level::Image, "portal/\tfront").is_err());
    }

    #[test]
    fn image_references_are_normalised() {
        assert_eq!(repository("registry.local:5000/acme/api:1.2@sha256:ab"), "registry.local:5000/acme/api");
        assert_eq!(repository("nginx"), "nginx");
        assert_eq!(repository("nginx:1.25"), "nginx");

        let known: BTreeSet<String> = ["team-b/api", "portal/front"].map(str::to_owned).into();
        let ecr = "123456789012.dkr.ecr.eu-west-1.amazonaws.com/team-a/api:1.4";
        assert_eq!(normalize_image(ecr, &known), "team-a/api", "jamais team-b/api");
        assert_eq!(
            normalize_image("123456789012.dkr.ecr.eu-west-1.amazonaws.com/portal/front:1.4", &known),
            "portal/front"
        );
        assert_eq!(normalize_image("registry.local:5000/acme/api@sha256:0123abcd", &known), "acme/api");
        assert_eq!(normalize_image("nginx:1.25", &known), "nginx");
        assert_eq!(normalize_image("localhost/x:1", &known), "x");
        assert_eq!(normalize_image("acme/api", &BTreeSet::new()), "acme/api", "pas de registre");
        // A known repository equal to the whole path wins over the registry rule.
        let odd: BTreeSet<String> = ["registry.local/acme".to_owned()].into();
        assert_eq!(normalize_image("registry.local/acme:2", &odd), "registry.local/acme");
    }

    #[test]
    fn defaults_fall_back_field_by_field() {
        assert_eq!(Defaults::default(), Defaults { importance: 5, exposure: Exposure::Internet });
        assert_eq!(
            Defaults::parse(r#"{"importance": 7, "exposure": "intranet"}"#),
            Defaults { importance: 7, exposure: Exposure::Intranet }
        );
        assert_eq!(Defaults::parse("pas du JSON"), Defaults::default());
        assert_eq!(Defaults::parse(r#"{"importance": 42, "exposure": "intranet"}"#).importance, 5);
        assert_eq!(
            Defaults::parse(r#"{"importance": 3, "exposure": "dehors"}"#),
            Defaults { importance: 3, exposure: Exposure::Internet }
        );
        assert_eq!(Defaults::parse("{}"), Defaults::default());
        assert!(Defaults::validate(0, "internet").unwrap_err().to_string().contains("importance"));
        assert!(Defaults::validate(11, "internet").is_err());
        assert!(Defaults::validate(5, "Internet").unwrap_err().to_string().contains("exposition"));
        assert_eq!(Defaults::validate(10, "air_gap").unwrap(), Defaults { importance: 10, exposure: Exposure::AirGap });
    }

    #[test]
    fn defaults_live_in_meta() {
        let pool = db::test_pool();
        let conn = pool.get().unwrap();
        assert_eq!(defaults(&conn).unwrap(), Defaults::default(), "clé absente");
        db::meta_set(&conn, DEFAULTS_KEY, "illisible").unwrap();
        assert_eq!(defaults(&conn).unwrap(), Defaults::default(), "clé illisible");
        set_defaults(&conn, Defaults { importance: 8, exposure: Exposure::ReseauRestreint }).unwrap();
        assert_eq!(defaults(&conn).unwrap(), Defaults { importance: 8, exposure: Exposure::ReseauRestreint });
        let stored = db::meta_get(&conn, DEFAULTS_KEY).unwrap().unwrap();
        assert_eq!(stored, r#"{"importance":8,"exposure":"reseau_restreint"}"#);
        assert!(set_defaults(&conn, Defaults { importance: 0, exposure: Exposure::Internet }).is_err());
        // Per organisation.
        conn.execute("INSERT INTO organisations (id, slug, name, created_at) VALUES (2, 'autre', 'Autre', 'x')", [])
            .unwrap();
        db::set_org(&conn, Some(2)).unwrap();
        assert_eq!(defaults(&conn).unwrap(), Defaults::default());
    }

    /// Migration 0010: constraints, cascades and isolation of the new tables.
    #[test]
    fn classification_tables_hold_their_rules() {
        let pool = db::test_pool();
        let conn = pool.get().unwrap();
        let app = |name: &str| -> i64 {
            conn.query_row(
                "INSERT INTO applications (name, importance, exposure, created_by, created_at, changed_by, changed_at)
                 VALUES (?1, 9, 'internet', 'alice', 'x', 'alice', 'x') RETURNING id",
                [name],
                |r| r.get(0),
            )
            .unwrap()
        };
        let portal = app("Portail client");
        let link = |app: i64, level: &str, key: &str, machine: Option<i64>, rule: Option<&str>| {
            conn.execute(
                "INSERT INTO application_links (application_id, level, link_key, machine_id, rule, added_by, added_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, 'alice', 'x')",
                crate::db::sql::params![app, level, key, machine, rule],
            )
        };
        let machine = crate::machines::add(&conn, "srv-12", "10.0.0.12", "").unwrap();
        let ssh = format!("ssh:{machine}");
        let web = format!("ssh:{machine}/web-1");
        link(portal, "image", "portal/*", None, Some("prefix")).unwrap();
        link(portal, "machine", "defender-group:Production-Portail", None, Some("group")).unwrap();
        link(portal, "container", &web, Some(machine), None).unwrap();
        link(portal, "sbom", "Portail client", None, None).unwrap();
        // Rules, levels and machine ids must agree with the key.
        assert!(link(portal, "image", "portal/api", None, Some("prefix")).is_err());
        assert!(link(portal, "container", "portal/*", None, Some("prefix")).is_err());
        assert!(link(portal, "image", "portal/*x", None, None).is_ok());
        assert!(link(portal, "code", "gitlab:*", None, None).is_err(), "préfixe sans règle");
        assert!(link(portal, "machine", "defender-group:x", None, None).is_err(), "groupe sans règle");
        assert!(link(portal, "machine", &ssh, None, None).is_err(), "clé ssh: sans machine");
        assert!(link(portal, "machine", "defender:4f2a", Some(machine), None).is_err(), "machine sans clé ssh:");
        assert!(link(portal, "machine", "ssh:999999", Some(machine), None).is_err(), "autre machine");
        assert!(link(portal, "application", "3", None, None).is_err(), "niveau inconnu");
        assert!(link(portal, "image", "", None, None).is_err());

        let set = |level: &str, key: &str, machine: Option<i64>, importance: Option<i64>, exposure: Option<&str>| {
            conn.execute(
                "INSERT INTO context_overrides (level, entity_key, machine_id, importance, exposure, changed_by, changed_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, 'alice', 'x')",
                crate::db::sql::params![level, key, machine, importance, exposure],
            )
        };
        set("container", &web, Some(machine), None, Some("internet_restreint")).unwrap();
        set("machine", &ssh, Some(machine), None, Some("air_gap")).unwrap();
        set("image", "portal/front", None, Some(4), None).unwrap();
        assert!(set("image", "portal/api", None, None, None).is_err(), "ligne vide");
        assert!(set("image", "portal/api", None, Some(11), None).is_err());
        assert!(set("image", "portal/api", None, None, Some("dehors")).is_err());
        assert!(
            set("application", "1", None, Some(3), None).is_err(),
            "les valeurs d'une application vivent dans applications"
        );
        assert!(app_dup(&conn, "Portail client"), "nom unique par organisation");
        assert!(
            conn.execute(
                "INSERT INTO applications (name, importance, created_by, created_at, changed_by, changed_at)
                 VALUES ('Trop', 0, 'a', 'x', 'a', 'x')",
                [],
            )
            .is_err()
        );

        // SBOMs from Git (024) are allowed.
        conn.execute(
            "INSERT INTO sboms (asset, kind, spec_version, received_at, received_by, components, without_purl)
             VALUES ('gitlab:12', 'code', '1.5', 'x', 'ci', 0, 0)",
            [],
        )
        .unwrap();
        conn.execute("UPDATE machines SET defender_id = '4f2a' WHERE id = ?1", [machine]).unwrap();
        let other = crate::machines::add(&conn, "srv-13", "10.0.0.13", "").unwrap();
        assert!(conn.execute("UPDATE machines SET defender_id = '4f2a' WHERE id = ?1", [other]).is_err());

        // Another organisation sees nothing and cannot link to these rows.
        conn.execute("INSERT INTO organisations (id, slug, name, created_at) VALUES (2, 'autre', 'Autre', 'x')", [])
            .unwrap();
        db::set_org(&conn, Some(2)).unwrap();
        for table in ["applications", "application_links", "context_overrides"] {
            let n: i64 = conn.query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r.get(0)).unwrap();
            assert_eq!(n, 0, "{table}");
        }
        assert!(link(portal, "image", "x/y", None, None).is_err(), "application d'une autre organisation");
        let theirs = app("Portail client");
        assert!(link(theirs, "container", &web, Some(machine), None).is_err(), "machine d'une autre organisation");
        assert!(set("machine", &ssh, Some(machine), Some(2), None).is_err(), "machine d'une autre organisation");
        conn.execute(
            "INSERT INTO application_suggestion_decisions (signature, state, decided_by, decided_at)
             VALUES ('prefix:portal', 'rejected', 'bob', 'x')",
            [],
        )
        .unwrap();
        db::set_org(&conn, Some(1)).unwrap();
        let n: i64 = conn.query_row("SELECT COUNT(*) FROM application_suggestion_decisions", [], |r| r.get(0)).unwrap();
        assert_eq!(n, 0);

        // Deleting the application takes its links, not the overrides; deleting the machine
        // takes the links and overrides of its keys.
        let count = |sql: &str| -> i64 { conn.query_row(sql, [], |r| r.get(0)).unwrap() };
        let second = app("Batch");
        link(second, "container", &web, Some(machine), None).unwrap();
        conn.execute("DELETE FROM applications WHERE id = ?1", [portal]).unwrap();
        assert_eq!(count("SELECT COUNT(*) FROM application_links"), 1);
        assert_eq!(count("SELECT COUNT(*) FROM context_overrides"), 3);
        conn.execute("DELETE FROM machines WHERE id = ?1", [machine]).unwrap();
        assert_eq!(count("SELECT COUNT(*) FROM application_links"), 0);
        assert_eq!(count("SELECT COUNT(*) FROM context_overrides"), 1);
    }

    // ── Graph::resolve, pure (T006) ──────────────────────────────────────

    use Exposure::{AirGap, Internet, InternetRestreint, Intranet, ReseauRestreint};

    fn add_app(g: &mut Graph, id: i64, importance: Option<u8>, exposure: Option<Exposure>) {
        g.applications.insert(id, Application { id, name: format!("app{id}"), importance, exposure });
    }

    fn add_link(g: &mut Graph, application: i64, level: Level, key: &str) {
        let rule = if key.ends_with('*') {
            Rule::Prefix
        } else if key.starts_with("defender-group:") {
            Rule::Group
        } else {
            Rule::Exact
        };
        g.links.push(Link { application, level: level.as_str().into(), key: key.into(), rule });
    }

    fn enter(g: &mut Graph, level: Level, key: &str, importance: Option<u8>, exposure: Option<Exposure>) {
        g.entered.insert(Node::new(level, key), Entered { importance, exposure });
    }

    /// Container `ssh:<machine>/<name>` running `image` on an SSH machine.
    fn run(g: &mut Graph, machine: i64, name: &str, image: &str) -> String {
        let key = format!("ssh:{machine}/{name}");
        g.images.insert(image.into());
        let container = g.containers.entry(key.clone()).or_default();
        container.images.insert(image.into());
        container.machine = Some(machine);
        g.machines.entry(format!("ssh:{machine}")).or_default().containers.insert(key.clone());
        key
    }

    fn code_of(g: &mut Graph, code: &str, repository: &str) {
        g.codes.insert(code.into());
        g.images.insert(repository.into());
        g.sonar_links.insert((repository.into(), code.into()));
    }

    fn pair(e: &Effective) -> (u8, Exposure) {
        (e.importance.value, e.exposure.value)
    }

    #[test]
    fn single_path_takes_the_closest_value() {
        let mut g = Graph::default();
        add_app(&mut g, 1, Some(9), Some(Internet));
        add_link(&mut g, 1, Level::Code, "gitlab:12");
        code_of(&mut g, "gitlab:12", "portal/front");
        let web = run(&mut g, 3, "web-1", "portal/front");
        enter(&mut g, Level::Image, "portal/front", Some(4), None);

        let code = g.resolve(Level::Code, "gitlab:12");
        assert_eq!(pair(&code), (9, Internet));
        assert_eq!(code.importance.source, Source::Application { id: 1 });
        assert!(code.attached && !code.to_classify);

        let image = g.resolve(Level::Image, "portal/front");
        assert_eq!(pair(&image), (4, Internet));
        assert_eq!(image.importance.source, Source::Override);
        assert_eq!(image.importance.application, Some(1));

        for (level, key) in [(Level::Container, web.as_str()), (Level::Machine, "ssh:3")] {
            let e = g.resolve(level, key);
            assert_eq!(pair(&e), (4, Internet), "{key}");
            assert_eq!(e.importance.source, Source::Element { level: Level::Image, key: "portal/front".into() });
            assert_eq!(e.exposure.source, Source::Application { id: 1 }, "origine nommée");
            assert_eq!(e.exposure.application, Some(1));
        }

        // An application without values gives the defaults, flagged, but nothing to classify.
        add_app(&mut g, 2, None, Some(Intranet));
        add_link(&mut g, 2, Level::Image, "batch/reporting");
        let batch = g.resolve(Level::Image, "batch/reporting");
        assert_eq!(pair(&batch), (5, Intranet));
        assert!(batch.importance.defaulted() && !batch.exposure.defaulted());
        assert!(batch.attached && !batch.to_classify);
    }

    #[test]
    fn nothing_attached_takes_the_default() {
        let mut g = Graph::default();
        let lone = g.resolve(Level::Image, "nginx");
        assert_eq!(pair(&lone), (5, Internet));
        assert!(lone.importance.defaulted() && lone.exposure.defaulted());
        assert!(!lone.attached && lone.to_classify);
        assert_eq!(lone.importance.application, None);

        // The organisation's defaults are the only source.
        g.defaults = Defaults { importance: 7, exposure: ReseauRestreint };
        assert_eq!(pair(&g.resolve(Level::Machine, "defender:x")), (7, ReseauRestreint));
        // A parent at the bare default does not compete with an application.
        add_app(&mut g, 1, Some(3), Some(AirGap));
        let web = run(&mut g, 1, "web", "infra/unclassified");
        add_link(&mut g, 1, Level::Container, &web);
        let e = g.resolve(Level::Container, &web);
        assert_eq!(pair(&e), (3, AirGap));
        assert_eq!(e.importance.source, Source::Application { id: 1 });
    }

    #[test]
    fn several_parents_give_one_couple() {
        let mut g = Graph::default();
        add_app(&mut g, 1, Some(9), Some(Intranet));
        add_app(&mut g, 2, Some(4), Some(Internet));
        add_link(&mut g, 1, Level::Image, "infra/fluent-bit");
        add_link(&mut g, 2, Level::Image, "infra/*");
        g.images.insert("infra/fluent-bit".into());
        // 9 × 3 = 27 against 4 × 5 = 20, never (9, Internet).
        let e = g.resolve(Level::Image, "infra/fluent-bit");
        assert_eq!(pair(&e), (9, Intranet));
        assert_eq!(e.importance.application, Some(1));
        assert_eq!(e.exposure.source, Source::Application { id: 1 });

        // The element's entered values count when the parents are compared: with Internet
        // entered, application 1 gives 9 × 5 = 45 > 4 × 5 = 20 — and without, application 2
        // wins (4 × 3 = 12 > 9 × 1 = 9).
        let mut g = Graph::default();
        add_app(&mut g, 1, Some(9), Some(AirGap));
        add_app(&mut g, 2, Some(4), Some(Intranet));
        add_link(&mut g, 1, Level::Image, "portal/front");
        add_link(&mut g, 2, Level::Image, "portal/front");
        assert_eq!(pair(&g.resolve(Level::Image, "portal/front")), (4, Intranet));
        enter(&mut g, Level::Image, "portal/front", None, Some(Internet));
        let e = g.resolve(Level::Image, "portal/front");
        assert_eq!(pair(&e), (9, Internet));
        assert_eq!(e.importance.source, Source::Application { id: 1 });
        assert_eq!(e.exposure.source, Source::Override);

        // The coefficients of 023 replace the rank.
        let mut coefficients = Coefficients::default();
        coefficients.0[2] = 10.0; // Intranet
        enter(&mut g, Level::Image, "portal/front", Some(1), None);
        let e = g.resolve_with(Level::Image, "portal/front", &coefficients);
        assert_eq!(e.importance.application, Some(2), "1 × 10 contre 1 × 1");
    }

    #[test]
    fn a_machine_takes_the_riskiest_hosted_application() {
        let mut g = Graph::default();
        add_app(&mut g, 1, Some(3), Some(Internet));
        add_app(&mut g, 2, Some(9), Some(Intranet));
        add_link(&mut g, 1, Level::Image, "batch/a");
        add_link(&mut g, 2, Level::Image, "portal/b");
        run(&mut g, 4, "a", "batch/a");
        run(&mut g, 4, "b", "portal/b");
        let e = g.resolve(Level::Machine, "ssh:4");
        assert_eq!(pair(&e), (9, Intranet));
        assert_eq!(e.importance.application, Some(2));
        // Each container keeps its own path.
        assert_eq!(pair(&g.resolve(Level::Container, "ssh:4/a")), (3, Internet));

        // An orphan container with riskier own values does not compete with the
        // applications hosted: the machine still takes B.
        let lone = run(&mut g, 4, "lone", "infra/lone");
        enter(&mut g, Level::Container, &lone, Some(10), Some(Internet));
        let e = g.resolve(Level::Machine, "ssh:4");
        assert_eq!((pair(&e), e.importance.application), ((9, Intranet), Some(2)));
        assert!(e.attached);
        // A container of an application whose image is an orphan with own values: the
        // application wins, the image's values do not.
        add_app(&mut g, 3, Some(2), Some(AirGap));
        let side = run(&mut g, 5, "side", "infra/side");
        add_link(&mut g, 3, Level::Container, &side);
        enter(&mut g, Level::Image, "infra/side", Some(10), Some(Internet));
        let e = g.resolve(Level::Container, &side);
        assert_eq!((pair(&e), e.importance.application), ((2, AirGap), Some(3)));
        assert_eq!(e.importance.source, Source::Application { id: 3 });
    }

    #[test]
    fn ties_are_stable() {
        for order in [[1, 2, 3], [3, 2, 1]] {
            let mut g = Graph::default();
            add_app(&mut g, 1, Some(6), Some(Intranet)); // 18
            add_app(&mut g, 2, Some(9), Some(ReseauRestreint)); // 18, larger importance
            add_app(&mut g, 3, Some(6), Some(Intranet)); // 18, same as 1, larger id
            for id in order {
                add_link(&mut g, id, Level::Image, "shared");
                add_link(&mut g, id, Level::Code, "gitlab:1");
            }
            add_link(&mut g, 2, Level::Code, "gitlab:2");
            let e = g.resolve(Level::Image, "shared");
            assert_eq!((pair(&e), e.importance.application), ((9, ReseauRestreint), Some(2)));
            // Same risk, same importance, same coefficient: the smaller id.
            g.links.retain(|l| l.application != 2 || l.key != "gitlab:1");
            let e = g.resolve(Level::Code, "gitlab:1");
            assert_eq!((pair(&e), e.importance.application), ((6, Intranet), Some(1)));
        }
    }

    #[test]
    fn a_container_belongs_to_several_applications() {
        let mut g = Graph::default();
        add_app(&mut g, 1, Some(4), Some(Intranet));
        add_app(&mut g, 2, Some(9), Some(Internet));
        add_link(&mut g, 1, Level::Image, "portal/front");
        let front = run(&mut g, 2, "front", "portal/front");
        add_link(&mut g, 2, Level::Container, &front);
        let e = g.resolve(Level::Container, &front);
        assert_eq!(pair(&e), (9, Internet));
        assert_eq!(e.importance.source, Source::Application { id: 2 });
        assert_eq!(g.application_members(2).roots[0].mark(), "direct");

        enter(&mut g, Level::Container, &front, None, Some(AirGap));
        let e = g.resolve(Level::Container, &front);
        assert_eq!(pair(&e), (9, AirGap));
        assert_eq!(e.exposure.source, Source::Override);
        // An override on the image does not reach a container linked to a riskier application.
        let mut g2 = g.clone();
        g2.entered.clear();
        enter(&mut g2, Level::Image, "portal/front", None, Some(AirGap));
        assert_eq!(pair(&g2.resolve(Level::Container, &front)), (9, Internet));
    }

    #[test]
    fn orphans_use_their_own_values() {
        let mut g = Graph::default();
        g.machines.insert("ssh:7".into(), Machine { name: "db-1".into(), ..Machine::default() });
        let bare = g.resolve(Level::Machine, "ssh:7");
        assert_eq!(pair(&bare), (5, Internet));
        assert!(bare.to_classify && !bare.attached);

        enter(&mut g, Level::Machine, "ssh:7", Some(7), Some(AirGap));
        let own = g.resolve(Level::Machine, "ssh:7");
        assert_eq!(pair(&own), (7, AirGap));
        assert_eq!(own.importance.source, Source::Own);
        assert_eq!(own.exposure.source, Source::Own);
        assert!(!own.to_classify && !own.attached);

        // Half entered: still to classify.
        enter(&mut g, Level::Machine, "ssh:7", Some(7), None);
        let half = g.resolve(Level::Machine, "ssh:7");
        assert!(half.to_classify && half.exposure.defaulted());

        // Own values of an image are inherited by its containers, still orphans.
        enter(&mut g, Level::Image, "infra/db", Some(6), Some(ReseauRestreint));
        let db = run(&mut g, 8, "db", "infra/db");
        let e = g.resolve(Level::Container, &db);
        assert_eq!(pair(&e), (6, ReseauRestreint));
        assert_eq!(e.importance.source, Source::Element { level: Level::Image, key: "infra/db".into() });
        assert!(!e.attached && !e.to_classify);
        // ...but not by their machine: without an attached container it is an orphan.
        let m = g.resolve(Level::Machine, "ssh:8");
        assert_eq!(pair(&m), (5, Internet));
        assert!(m.to_classify && !m.attached);
        // With a container of A on the same machine, the machine takes A.
        add_app(&mut g, 1, Some(3), Some(AirGap));
        add_link(&mut g, 1, Level::Image, "portal/a");
        run(&mut g, 8, "a", "portal/a");
        let m = g.resolve(Level::Machine, "ssh:8");
        assert_eq!((pair(&m), m.importance.application), ((3, AirGap), Some(1)));
        assert!(m.attached && !m.to_classify);
    }

    #[test]
    fn an_alias_is_a_child_of_each_repository() {
        let mut g = Graph::default();
        add_app(&mut g, 1, Some(9), Some(Intranet));
        add_app(&mut g, 2, Some(4), Some(Internet));
        add_link(&mut g, 1, Level::Code, "gitlab:1");
        add_link(&mut g, 2, Level::Code, "gitlab:2");
        g.aliases.insert("gitlab:1".into(), "api".into());
        g.aliases.insert("gitlab:2".into(), "api".into());
        let e = g.resolve(Level::Code, "api");
        assert_eq!(pair(&e), (9, Intranet));
        assert_eq!(e.importance.application, Some(1));
        // No override shared between the two repositories.
        enter(&mut g, Level::Code, "gitlab:1", None, Some(AirGap));
        assert_eq!(pair(&g.resolve(Level::Code, "gitlab:2")), (4, Internet));
        let e = g.resolve(Level::Code, "api");
        assert_eq!(pair(&e), (4, Internet), "9 × 1 contre 4 × 5");
        // The alias only goes Git → SonarQube.
        assert_eq!(pair(&g.resolve(Level::Code, "gitlab:2")), (4, Internet));
    }

    #[test]
    fn the_machine_caps_its_containers() {
        let mut g = Graph::default();
        add_app(&mut g, 1, Some(9), Some(Internet));
        add_link(&mut g, 1, Level::Image, "portal/*");
        let front = run(&mut g, 5, "front", "portal/front");
        let web = run(&mut g, 5, "web-1", "portal/web");
        enter(&mut g, Level::Container, &web, None, Some(InternetRestreint));
        enter(&mut g, Level::Machine, "ssh:5", None, Some(AirGap));

        let e = g.resolve(Level::Container, &front);
        assert_eq!(pair(&e), (9, AirGap), "importance inchangée");
        assert_eq!(e.exposure.source, Source::Capped { machine: 5 });
        assert_eq!(e.importance.source, Source::Application { id: 1 });
        let e = g.resolve(Level::Container, &web);
        assert_eq!(pair(&e), (9, InternetRestreint));
        assert_eq!(e.exposure.source, Source::Override);
        // No loop: the machine still inherits from its containers, its own value wins.
        let m = g.resolve(Level::Machine, "ssh:5");
        assert_eq!(pair(&m), (9, AirGap));
        assert_eq!(m.exposure.source, Source::Override);
        assert_eq!(m.importance.application, Some(1));
        // The image itself is not capped.
        assert_eq!(pair(&g.resolve(Level::Image, "portal/front")), (9, Internet));

        // The cap only lowers.
        let mut g = Graph::default();
        add_app(&mut g, 1, Some(9), Some(Intranet));
        add_link(&mut g, 1, Level::Image, "portal/front");
        let front = run(&mut g, 6, "front", "portal/front");
        enter(&mut g, Level::Machine, "ssh:6", None, Some(Internet));
        let e = g.resolve(Level::Container, &front);
        assert_eq!(pair(&e), (9, Intranet));
        assert_eq!(e.exposure.source, Source::Application { id: 1 });

        // An orphan container: the default goes through the cap.
        let lone = run(&mut g, 6, "lone", "infra/none");
        enter(&mut g, Level::Machine, "ssh:6", None, Some(ReseauRestreint));
        let e = g.resolve(Level::Container, &lone);
        assert_eq!(pair(&e), (5, ReseauRestreint));
        assert_eq!(e.exposure.source, Source::Capped { machine: 6 });
        assert!(e.to_classify, "importance toujours au défaut");

        // The cap enters the choice of the riskiest parent: A (5, Internet) = 25 beats
        // B (8, Réseau restreint) = 16; capped at Réseau restreint, A gives 10 and B wins.
        let mut g = Graph::default();
        add_app(&mut g, 1, Some(5), Some(Internet));
        add_app(&mut g, 2, Some(8), Some(ReseauRestreint));
        add_link(&mut g, 1, Level::Image, "portal/front");
        let front = run(&mut g, 9, "front", "portal/front");
        add_link(&mut g, 2, Level::Container, &front);
        assert_eq!(g.resolve(Level::Container, &front).importance.application, Some(1));
        enter(&mut g, Level::Machine, "ssh:9", None, Some(ReseauRestreint));
        let e = g.resolve(Level::Container, &front);
        assert_eq!((pair(&e), e.importance.application), ((8, ReseauRestreint), Some(2)));
        // ECS and Lambda containers have no machine, no cap.
        assert_eq!(g.cap(&Node::new(Level::Container, "ecs:prod/-/front")), None);
    }

    // ── Graph::load, application_members, occurrences (T009) ─────────────

    fn db_scan(conn: &Connection) -> i64 {
        conn.query_row(
            "INSERT INTO scans (status, started_at, finished_at, scope) VALUES ('success', ?1, ?1, 'in_use') RETURNING id",
            [db::now()],
            |r| r.get(0),
        )
        .unwrap()
    }

    fn db_finding(conn: &Connection, scan: i64, repository: &str, hash: &str, lambdas: Option<&str>) {
        conn.execute(
            "INSERT INTO findings (scan_id, cve, severity, status, repository_name, image_hash, resource_arn, lambda_functions)
             VALUES (?1, 'CVE-2026-0001', 'HIGH', 'ACTIVE', ?2, ?3, ?4, ?5)",
            crate::db::sql::params![scan, repository, hash, format!("arn:{repository}@{hash}"), lambdas],
        )
        .unwrap();
    }

    fn db_app(conn: &Connection, name: &str, importance: Option<i64>, exposure: Option<&str>) -> i64 {
        conn.query_row(
            "INSERT INTO applications (name, importance, exposure, created_by, created_at, changed_by, changed_at)
             VALUES (?1, ?2, ?3, 'alice', 'x', 'alice', 'x') RETURNING id",
            crate::db::sql::params![name, importance, exposure],
            |r| r.get(0),
        )
        .unwrap()
    }

    fn db_link(conn: &Connection, app: i64, level: &str, key: &str) {
        let rule = if key.ends_with('*') {
            Some("prefix")
        } else if key.starts_with("defender-group:") {
            Some("group")
        } else {
            None
        };
        let machine =
            matches!(level, "container" | "machine").then(|| Key::parse(key).and_then(|k| k.machine_id())).flatten();
        conn.execute(
            "INSERT INTO application_links (application_id, level, link_key, machine_id, rule, added_by, added_at)
             VALUES (?1, ?2, ?3, ?4, ?5, 'alice', 'x')",
            crate::db::sql::params![app, level, key, machine, rule],
        )
        .unwrap();
    }

    fn db_enter(conn: &Connection, level: &str, key: &str, importance: Option<i64>, exposure: Option<&str>) {
        let machine =
            matches!(level, "container" | "machine").then(|| Key::parse(key).and_then(|k| k.machine_id())).flatten();
        conn.execute(
            "INSERT INTO context_overrides (level, entity_key, machine_id, importance, exposure, changed_by, changed_at)
             VALUES (?1, ?2, ?3, ?4, ?5, 'alice', 'x')",
            crate::db::sql::params![level, key, machine, importance, exposure],
        )
        .unwrap();
    }

    fn find<'a>(members: &'a [Member], level: Level, key: &str) -> Option<&'a Member> {
        let mut found = None;
        walk(members, &mut |m| {
            if found.is_none() && m.level == level && m.key == key {
                found = Some(m);
            }
        });
        found
    }

    #[test]
    fn the_graph_loads_in_a_fixed_number_of_queries() {
        let pool = db::test_pool();
        let conn = pool.get().unwrap();
        let scan = db_scan(&conn);
        db_finding(&conn, scan, "portal/front", "sha256:f1", Some(r#"["front-edge:live"]"#));
        let machine = crate::machines::add(&conn, "srv-12", "10.0.0.12", "").unwrap();
        conn.execute(
            "INSERT INTO machine_containers (machine_id, container_id, name, image, state) VALUES (?1, 'c1', 'web', 'nginx:1.25', 'running')",
            [machine],
        )
        .unwrap();
        let first = db_app(&conn, "Portail client", Some(9), Some("internet"));
        db_link(&conn, first, "image", "portal/front");
        let before = conn.queries();
        let graph = Graph::load(&conn).unwrap();
        assert_eq!(conn.queries() - before, GRAPH_QUERIES, "1 application");
        assert_eq!(graph.application(first).unwrap().name, "Portail client");

        for n in 2..=200 {
            let app = db_app(&conn, &format!("Application {n}"), Some(n % 10 + 1), None);
            db_link(&conn, app, "image", &format!("team-{n}/*"));
            db_link(&conn, app, "container", &format!("ssh:{machine}/web"));
        }
        let before = conn.queries();
        let graph = Graph::load(&conn).unwrap();
        assert_eq!(conn.queries() - before, GRAPH_QUERIES, "200 applications");
        assert_eq!(graph.applications.len(), 200);
        assert!(graph.resolve(Level::Container, &format!("ssh:{machine}/web")).attached);
    }

    #[test]
    fn the_graph_derives_containers_from_the_scans() {
        let pool = db::test_pool();
        let conn = pool.get().unwrap();
        // An older scan's containers are not current.
        let old = db_scan(&conn);
        db_finding(&conn, old, "portal/front", "sha256:f0", None);
        conn.execute(
            "INSERT INTO running_containers (scan_id, image_hash, cluster, task_group, task, container)
             VALUES (?1, 'sha256:f0', 'prod', 'service:old', 't0', 'front')",
            [old],
        )
        .unwrap();
        let scan = db_scan(&conn);
        db_finding(&conn, scan, "portal/front", "sha256:f1", None);
        db_finding(&conn, scan, "portal/api", "sha256:a1", None);
        db_finding(&conn, scan, "team-b/api", "sha256:b1", None);
        db_finding(
            &conn,
            scan,
            "batch/reporting",
            "sha256:r1",
            Some(r#"["report:live", "arn:aws:lambda:eu-west-1:1:function:export"]"#),
        );
        conn.execute(
            "INSERT INTO running_containers (scan_id, image_hash, cluster, task_group, task, container)
             VALUES (?1, 'sha256:f1', 'prod', 'service:portal-front', 't1', 'front'),
                    (?1, 'sha256:unknown', 'prod', NULL, 't2', 'sidecar')",
            [scan],
        )
        .unwrap();
        let machine = crate::machines::add(&conn, "srv-12", "10.0.0.12", "").unwrap();
        conn.execute(
            "INSERT INTO machine_containers (machine_id, container_id, name, image, state)
             VALUES (?1, 'c1', 'api-1', '123456789012.dkr.ecr.eu-west-1.amazonaws.com/portal/api:1.4', 'running'),
                    (?1, 'c2', 'other-1', '123456789012.dkr.ecr.eu-west-1.amazonaws.com/team-a/api:2', 'running')",
            [machine],
        )
        .unwrap();
        let portal = db_app(&conn, "Portail client", Some(9), Some("intranet"));
        db_link(&conn, portal, "image", "portal/*");
        let batch = db_app(&conn, "Batch", Some(3), Some("air_gap"));
        db_link(&conn, batch, "image", "batch/reporting");

        let graph = Graph::load(&conn).unwrap();
        // ECS container derived from its image, in the current scan only.
        let ecs = "ecs:prod/service:portal-front/front";
        let e = graph.resolve(Level::Container, ecs);
        assert_eq!((e.importance.value, e.exposure.value, e.importance.application), (9, Intranet, Some(portal)));
        assert!(!graph.containers.contains_key("ecs:prod/service:old/front"));
        assert!(graph.containers.contains_key("ecs:prod/-/sidecar"), "conteneur sans dépôt connu");
        assert!(graph.resolve(Level::Container, "ecs:prod/-/sidecar").to_classify);
        // Lambda containers derived from the findings, alias and ARN removed.
        for lambda in ["lambda:report", "lambda:export"] {
            let e = graph.resolve(Level::Container, lambda);
            assert_eq!(e.importance.application, Some(batch), "{lambda}");
        }
        // SSH container of an ECR image: tied to its repository, never to team-b/api.
        let api = format!("ssh:{machine}/api-1");
        let other = format!("ssh:{machine}/other-1");
        assert_eq!(graph.resolve(Level::Container, &api).importance.application, Some(portal));
        assert!(!graph.resolve(Level::Container, &other).attached);
        assert!(graph.images.contains("team-a/api") && !graph.containers[&other].images.contains("team-b/api"));
        assert_eq!(graph.resolve(Level::Machine, &format!("ssh:{machine}")).importance.application, Some(portal));

        // The tree: rule expanded, containers and machine found by the scans.
        let members = graph.application_members(portal);
        let front = find(&members.roots, Level::Image, "portal/front").unwrap();
        assert_eq!((front.mark(), front.rule.as_deref()), ("direct", Some("portal/*")));
        assert_eq!(find(&members.roots, Level::Container, ecs).unwrap().mark(), "relevé");
        let ssh = find(&members.roots, Level::Container, &api).unwrap();
        assert_eq!(ssh.children[0].key, format!("ssh:{machine}"));
        assert_eq!(ssh.children[0].mark(), "relevé");
        assert!(find(&members.roots, Level::Image, "team-b/api").is_none());
        assert_eq!(
            graph.occurrences(portal),
            ["portal/api", "portal/front"].map(str::to_owned).into_iter().collect::<BTreeSet<_>>()
        );

        // A container linked directly, then stopped: the link stays, « absent ».
        db_link(&conn, batch, "container", &format!("ssh:{machine}/gone"));
        let graph = Graph::load(&conn).unwrap();
        let gone = find(&graph.application_members(batch).roots, Level::Container, &format!("ssh:{machine}/gone"))
            .unwrap()
            .clone();
        assert_eq!((gone.mark(), gone.direct), ("absent", true));
    }

    #[test]
    fn aliases_come_from_stored_decisions_only() {
        let pool = db::test_pool();
        let conn = pool.get().unwrap();
        conn.execute(
            "INSERT INTO code_catalog (project_key, name) VALUES
                 ('gitlab:12', 'acme/portal'), ('acme_portal', 'Acme Portal'),
                 ('gitlab:1', 'acme/api'), ('gitlab:2', 'beta/api'), ('api', 'api')",
            [],
        )
        .unwrap();
        crate::quality_gate::set_override(&conn, "gitlab:12", "acme_portal", "alice").unwrap();
        conn.execute(
            "INSERT INTO sonar_links (repository_name, project_key, project_name, created_at, created_by)
             VALUES ('portal/web', 'acme_portal', 'Acme Portal', 'x', 'alice')",
            [],
        )
        .unwrap();
        let portal = db_app(&conn, "Portail client", Some(8), Some("intranet"));
        db_link(&conn, portal, "code", "gitlab:12");
        db_link(&conn, portal, "code", "gitlab:1");
        db_link(&conn, portal, "code", "disparu");
        db_enter(&conn, "code", "acme_portal", Some(3), None);
        db_enter(&conn, "code", "gitlab:12", None, Some("reseau_restreint"));

        let check = |graph: &Graph| {
            // The SonarQube project inherits from the Git repository, keeps its own override.
            let sonar = graph.resolve(Level::Code, "acme_portal");
            assert_eq!((sonar.importance.value, sonar.exposure.value), (3, ReseauRestreint));
            assert_eq!(sonar.importance.source, Source::Override);
            assert_eq!(sonar.exposure.source, Source::Element { level: Level::Code, key: "gitlab:12".into() });
            assert_eq!(sonar.importance.application, Some(portal));
            // Its images follow.
            let web = graph.resolve(Level::Image, "portal/web");
            assert_eq!(web.importance.source, Source::Element { level: Level::Code, key: "acme_portal".into() });
            // Two Git repositories, one SonarQube project of the same name, no stored alias.
            let api = graph.resolve(Level::Code, "api");
            assert!(!api.attached && api.to_classify);
            let members = graph.application_members(portal);
            assert!(find(&members.roots, Level::Code, "gitlab:1").unwrap().children.is_empty());
            assert_eq!(find(&members.roots, Level::Code, "disparu").unwrap().mark(), "absent");
            members
        };
        let members = check(&Graph::load(&conn).unwrap());
        assert_eq!(find(&members.roots, Level::Code, "acme_portal").unwrap().mark(), "relevé");

        // A refresh of the catalogue drops the SonarQube project: alias, links and overrides
        // stay, the project is « absent » and still inherits.
        conn.execute("DELETE FROM code_catalog WHERE project_key = 'acme_portal'", []).unwrap();
        let graph = Graph::load(&conn).unwrap();
        let members = check(&graph);
        let sonar = find(&members.roots, Level::Code, "acme_portal").unwrap();
        assert_eq!((sonar.mark(), sonar.direct), ("absent", false));
        let count = |sql: &str| -> i64 { conn.query_row(sql, [], |r| r.get(0)).unwrap() };
        assert_eq!(count("SELECT COUNT(*) FROM quality_gate_keys"), 1);
        assert_eq!(count("SELECT COUNT(*) FROM context_overrides"), 2);
        assert_eq!(count("SELECT COUNT(*) FROM application_links"), 3);
        // The connector turned off: the whole catalogue goes, nothing else changes.
        conn.execute("DELETE FROM code_catalog", []).unwrap();
        let members = check(&Graph::load(&conn).unwrap());
        assert_eq!(find(&members.roots, Level::Code, "gitlab:12").unwrap().mark(), "absent");
        // An alias to a forge key is ignored.
        conn.execute(
            "INSERT INTO quality_gate_keys (project_key, sonar_key, set_at, set_by) VALUES ('gitea:3', 'gitlab:1', 'x', 'a')",
            [],
        )
        .unwrap();
        assert!(!Graph::load(&conn).unwrap().aliases.contains_key("gitea:3"));
    }

    #[test]
    fn a_code_rule_keeps_codes_out_of_the_catalogue() {
        let pool = db::test_pool();
        let conn = pool.get().unwrap();
        conn.execute("INSERT INTO code_catalog (project_key, name) VALUES ('portal-api', 'Portal API')", []).unwrap();
        conn.execute(
            "INSERT INTO sonar_links (repository_name, project_key, project_name, created_at, created_by)
             VALUES ('portal/api', 'portal-api', 'Portal API', 'x', 'alice')",
            [],
        )
        .unwrap();
        let portal = db_app(&conn, "Portail client", Some(8), Some("intranet"));
        db_link(&conn, portal, "code", "portal-*");
        let expected = ["portal/api".to_owned()].into_iter().collect::<BTreeSet<_>>();
        let graph = Graph::load(&conn).unwrap();
        assert_eq!(graph.occurrences(portal), expected);
        assert_eq!(find(&graph.application_members(portal).roots, Level::Code, "portal-api").unwrap().mark(), "direct");

        // Out of the catalogue: still attached by `resolve`, so still in the tree (« absent »)
        // and its image still in the occurrences.
        conn.execute("DELETE FROM code_catalog", []).unwrap();
        let graph = Graph::load(&conn).unwrap();
        assert_eq!(graph.resolve(Level::Image, "portal/api").importance.application, Some(portal));
        let members = graph.application_members(portal);
        let code = find(&members.roots, Level::Code, "portal-api").unwrap();
        assert_eq!((code.mark(), code.rule.as_deref()), ("absent", Some("portal-*")));
        assert_eq!(graph.occurrences(portal), expected);
    }

    #[test]
    fn defender_rules_and_matching() {
        let pool = db::test_pool();
        let conn = pool.get().unwrap();
        let device = |id: &str, group: &str| {
            conn.execute(
                "INSERT INTO defender_machines (id, name, rbac_group, in_scope) VALUES (?1, ?2, ?3, 1)",
                [id, &format!("{id}.corp"), group],
            )
            .unwrap();
        };
        device("d1", "Production-Portail");
        device("d9", "Autre");
        let portal = db_app(&conn, "Portail client", Some(9), Some("internet"));
        db_link(&conn, portal, "machine", "defender-group:Production-Portail");
        let graph = Graph::load(&conn).unwrap();
        assert!(graph.resolve(Level::Machine, "defender:d1").attached);
        assert!(!graph.resolve(Level::Machine, "defender:d9").attached);

        // A machine that enters the group later is covered without any new link.
        device("d2", "Production-Portail");
        let graph = Graph::load(&conn).unwrap();
        assert_eq!(graph.resolve(Level::Machine, "defender:d2").importance.application, Some(portal));
        assert_eq!(
            graph.occurrences(portal),
            ["machine:d1", "machine:d2"].map(str::to_owned).into_iter().collect::<BTreeSet<_>>()
        );

        // Matched to an SSH machine: one node `ssh:<id>`, the group still applies, the values
        // entered on either key follow it.
        let machine = crate::machines::add(&conn, "d9", "10.0.0.9", "").unwrap();
        conn.execute("UPDATE machines SET defender_id = 'd9' WHERE id = ?1", [machine]).unwrap();
        db_enter(&conn, "machine", "defender:d9", Some(2), Some("intranet"));
        db_enter(&conn, "machine", &format!("ssh:{machine}"), None, Some("air_gap"));
        let other = db_app(&conn, "Autre", Some(6), None);
        db_link(&conn, other, "machine", "defender:d9");
        let graph = Graph::load(&conn).unwrap();
        let ssh = format!("ssh:{machine}");
        assert!(!graph.machines.contains_key("defender:d9"));
        let e = graph.resolve(Level::Machine, "defender:d9");
        assert_eq!(e, graph.resolve(Level::Machine, &ssh));
        assert_eq!((e.importance.value, e.exposure.value), (2, AirGap));
        assert_eq!(e.importance.application, Some(other));
        assert_eq!(graph.occurrences(other), ["machine:d9".to_owned()].into_iter().collect::<BTreeSet<_>>());
        let members = graph.application_members(other);
        assert_eq!((members.roots[0].key.as_str(), members.roots[0].mark()), (ssh.as_str(), "direct"));
    }

    #[test]
    fn sboms_attach_by_name_and_level() {
        let pool = db::test_pool();
        let conn = pool.get().unwrap();
        let sbom = |asset: &str, kind: &str| {
            conn.execute(
                "INSERT INTO sboms (asset, kind, spec_version, received_at, received_by, components, without_purl)
                 VALUES (?1, ?2, '1.5', 'x', 'ci', 0, 0)",
                [asset, kind],
            )
            .unwrap();
        };
        sbom("Portail client", "application");
        sbom("portail-mobile", "application");
        sbom("registry.local:5000/portal/front:1.4", "image");
        sbom("gitlab:12", "code");
        sbom("Autre", "application");
        let portal = db_app(&conn, "Portail client", None, None);
        db_link(&conn, portal, "sbom", "portail-mobile");
        db_link(&conn, portal, "sbom", "jamais-envoyé");
        db_link(&conn, portal, "image", "portal/front");
        db_link(&conn, portal, "code", "gitlab:12");
        let graph = Graph::load(&conn).unwrap();
        let members = graph.application_members(portal);
        let sboms: Vec<(&str, &str, bool, bool)> =
            members.sboms.iter().map(|s| (s.kind.as_str(), s.asset.as_str(), s.direct, s.present)).collect();
        assert_eq!(
            sboms,
            [
                ("application", "Portail client", false, true),
                ("application", "jamais-envoyé", true, false),
                ("application", "portail-mobile", true, true),
                ("code", "gitlab:12", false, true),
                ("image", "registry.local:5000/portal/front:1.4", false, true),
            ]
        );
        // The image of an SBOM is an element of the graph.
        assert!(find(&graph.application_members(portal).roots, Level::Image, "portal/front").unwrap().present);
    }

    fn app_dup(conn: &Connection, name: &str) -> bool {
        conn.execute(
            "INSERT INTO applications (name, created_by, created_at, changed_by, changed_at) VALUES (?1, 'a', 'x', 'a', 'x')",
            [name],
        )
        .is_err()
    }

    // ── Values entered on an element (T018, T021, T036) ───────────────────

    fn stored(conn: &Connection, level: &str, key: &str) -> Option<(Option<i64>, Option<String>, Option<i64>)> {
        use crate::db::sql::OptionalExtension;
        conn.query_row(
            "SELECT importance, exposure, machine_id FROM context_overrides WHERE level = ?1 AND entity_key = ?2",
            [level, key],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()
        .unwrap()
    }

    fn overrides(conn: &Connection) -> i64 {
        conn.query_row("SELECT COUNT(*) FROM context_overrides", [], |r| r.get(0)).unwrap()
    }

    #[test]
    fn overrides_are_entered_and_removed() {
        let pool = db::test_pool();
        let conn = pool.get().unwrap();
        let change = set_override(&conn, Level::Image, "portal/front", None, Some("air_gap"), "alice").unwrap();
        assert_eq!(change.before, Entered::default());
        assert_eq!(change.after, Entered { importance: None, exposure: Some(AirGap) });
        assert_eq!(change.text(), "image portal/front : exposition héritée → air_gap");
        assert_eq!(stored(&conn, "image", "portal/front"), Some((None, Some("air_gap".into()), None)));
        let change = set_override(&conn, Level::Image, "portal/front", Some(7), Some("air_gap"), "bob").unwrap();
        assert_eq!(change.text(), "image portal/front : importance héritée → 7");
        // Both back to inherited: the row goes.
        let change = set_override(&conn, Level::Image, "portal/front", None, Some(""), "bob").unwrap();
        assert_eq!(change.text(), "image portal/front : importance 7 → héritée ; exposition air_gap → héritée");
        assert_eq!(stored(&conn, "image", "portal/front"), None);
        let change = set_override(&conn, Level::Image, "portal/front", None, None, "bob").unwrap();
        assert_eq!(change.text(), "image portal/front : aucun changement");

        let refused = |level: Level, key: &str, importance: Option<i64>, exposure: Option<&str>| {
            format!("{:#}", set_override(&conn, level, key, importance, exposure, "alice").unwrap_err())
        };
        assert!(refused(Level::Application, "1", Some(3), None).starts_with("niveau"));
        assert!(refused(Level::Image, "portal/*", Some(3), None).starts_with("clé"));
        assert!(refused(Level::Machine, "defender-group:Prod", Some(3), None).starts_with("clé"));
        assert!(refused(Level::Container, "portal/front", Some(3), None).starts_with("conteneur"));
        assert!(refused(Level::Image, "portal/front", Some(11), None).starts_with("importance"));
        assert!(refused(Level::Image, "portal/front", None, Some("dmz")).starts_with("exposition"));
        assert!(refused(Level::Machine, "ssh:999", Some(3), None).starts_with("machine"));
        assert_eq!(overrides(&conn), 0, "aucun refus n'écrit");

        // SSH keys carry their machine (cascade); a matched Defender device is that machine:
        // the values go under ssh:<id> and the old defender:<id> row is folded into it.
        let machine = crate::machines::add(&conn, "srv-12", "10.0.0.12", "").unwrap();
        let web = format!("ssh:{machine}/web-1");
        set_override(&conn, Level::Container, &web, None, Some("internet_restreint"), "alice").unwrap();
        assert_eq!(stored(&conn, "container", &web), Some((None, Some("internet_restreint".into()), Some(machine))));
        db_enter(&conn, "machine", "defender:d12", Some(4), Some("intranet"));
        conn.execute("UPDATE machines SET defender_id = 'd12' WHERE id = ?1", [machine]).unwrap();
        let change = set_override(&conn, Level::Machine, "defender:d12", Some(4), Some("air_gap"), "alice").unwrap();
        let ssh = format!("ssh:{machine}");
        assert_eq!(change.key, ssh);
        assert_eq!(change.before, Entered { importance: Some(4), exposure: Some(Intranet) });
        assert_eq!(change.text(), format!("machine {ssh} : exposition intranet → air_gap"));
        assert_eq!(stored(&conn, "machine", "defender:d12"), None);
        assert_eq!(stored(&conn, "machine", &ssh), Some((Some(4), Some("air_gap".into()), Some(machine))));
        let graph = Graph::load(&conn).unwrap();
        assert_eq!(
            graph.entered(Level::Machine, "defender:d12"),
            Entered { importance: Some(4), exposure: Some(AirGap) }
        );
        // Deleting the SSH machine takes its values (cascade).
        crate::machines::remove(&conn, machine).unwrap();
        assert_eq!(overrides(&conn), 0);
    }

    /// One `docker ps` of an SSH scan: the machine's containers deleted and inserted again,
    /// with new container ids, as `machines::scan` does.
    fn rescan(conn: &Connection, machine: i64, round: usize) {
        conn.execute("DELETE FROM machine_containers WHERE machine_id = ?1", [machine]).unwrap();
        for name in ["web-1", "web-2"] {
            conn.execute(
                "INSERT INTO machine_containers (machine_id, container_id, name, image, state)
                 VALUES (?1, ?2, ?3, ?4, 'running')",
                crate::db::sql::params![
                    machine,
                    format!("{name}-{round}"),
                    name,
                    format!("111122223333.dkr.ecr.eu-west-3.amazonaws.com/portal/front:1.{round}")
                ],
            )
            .unwrap();
        }
    }

    #[test]
    fn overrides_survive_scans_and_the_machine_caps_its_containers() {
        let pool = db::test_pool();
        let conn = pool.get().unwrap();
        let scan = db_scan(&conn);
        db_finding(&conn, scan, "portal/front", "sha256:1", None);
        let portal = db_app(&conn, "Portail client", Some(9), Some("internet"));
        db_link(&conn, portal, "image", "portal/front");
        let machine = crate::machines::add(&conn, "srv-12", "10.0.0.12", "").unwrap();
        rescan(&conn, machine, 0);
        let web1 = format!("ssh:{machine}/web-1");
        let web2 = format!("ssh:{machine}/web-2");
        let ssh = format!("ssh:{machine}");
        set_override(&conn, Level::Container, &web1, None, Some("internet_restreint"), "alice").unwrap();

        // SC-004: the override of web-1 stays through three scans of its machine.
        for round in 1..=3 {
            rescan(&conn, machine, round);
            let graph = Graph::load(&conn).unwrap();
            let e = graph.resolve(Level::Container, &web1);
            assert_eq!((pair(&e), &e.exposure.source), ((9, InternetRestreint), &Source::Override), "scan {round}");
            assert_eq!(e.importance.source, Source::Application { id: portal });
            assert_eq!(pair(&graph.resolve(Level::Container, &web2)), (9, Internet));
        }

        // FR-032: the machine in air gap caps web-2 (nothing entered), not web-1 (entered),
        // and keeps capping after a new scan; the importance does not move.
        set_override(&conn, Level::Machine, &ssh, None, Some("air_gap"), "alice").unwrap();
        rescan(&conn, machine, 4);
        let graph = Graph::load(&conn).unwrap();
        let e = graph.resolve(Level::Container, &web2);
        assert_eq!((pair(&e), &e.exposure.source), ((9, AirGap), &Source::Capped { machine }));
        assert_eq!(
            graph.describe(&e).1,
            "importance : héritée de Portail client ; exposition : plafonnée par la machine srv-12"
        );
        assert_eq!(pair(&graph.resolve(Level::Container, &web1)), (9, InternetRestreint));
        assert_eq!(graph.applications_of(Level::Container, &web2), BTreeSet::from([portal]));
        assert_eq!(graph.applications_of(Level::Machine, &ssh), BTreeSet::from([portal]));
        assert_eq!(graph.containers_running("portal/front").len(), 2);

        // Its removal gives them back their inherited value.
        set_override(&conn, Level::Machine, &ssh, None, None, "alice").unwrap();
        let graph = Graph::load(&conn).unwrap();
        let e = graph.resolve(Level::Container, &web2);
        assert_eq!((pair(&e), &e.exposure.source), ((9, Internet), &Source::Application { id: portal }));
        // Back to inherited on web-1: the row goes, web-1 inherits again.
        set_override(&conn, Level::Container, &web1, None, None, "alice").unwrap();
        assert_eq!(stored(&conn, "container", &web1), None);
        assert_eq!(pair(&Graph::load(&conn).unwrap().resolve(Level::Container, &web1)), (9, Internet));
    }

    #[test]
    fn the_defaults_reach_what_nothing_classifies() {
        let pool = db::test_pool();
        let conn = pool.get().unwrap();
        let scan = db_scan(&conn);
        db_finding(&conn, scan, "batch/reporting", "sha256:2", None);
        let e = Graph::load(&conn).unwrap().resolve(Level::Image, "batch/reporting");
        assert_eq!((pair(&e), e.to_classify), ((5, Internet), true));
        // FR-029: changing the default changes the orphan's value, nothing else written.
        let before = defaults(&conn).unwrap();
        let after = Defaults::validate(7, "intranet").unwrap();
        set_defaults(&conn, after).unwrap();
        assert_eq!(
            defaults_change_text(before, after),
            "classification par défaut : importance 5 → 7 ; exposition internet → intranet"
        );
        assert_eq!(defaults_change_text(after, after), "classification par défaut : aucun changement");
        let e = Graph::load(&conn).unwrap().resolve(Level::Image, "batch/reporting");
        assert_eq!((pair(&e), e.to_classify, e.importance.defaulted()), ((7, Intranet), true, true));
        assert_eq!(overrides(&conn), 0);
    }
}
