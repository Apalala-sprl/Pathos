//! Applications (spec 027, `specs/modele-entites.md`): the root of the inherited
//! classification. Creation, change and deletion (FR-010), stored links
//! Application → code, image, container, machine or application SBOM, with
//! the prefix rule `portal/*` and the Defender group rule (FR-010), the
//! candidates of the « Rattacher » selector (FR-012), and the counts of the
//! list: elements of the tree and open vulnerabilities by severity.
//! Every list is the organisation's (FR-027); the vulnerabilities follow the
//! user's entity scope, like the vulnerability list.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};

use crate::context::{self, Exposure, Graph, Key, Level, Members};
use crate::db::sql::{Connection, OptionalExtension, params};

pub const MAX_NAME: usize = 120;
pub const MAX_DESCRIPTION: usize = 2000;
/// Most candidates the selector shows (FR-012).
pub const MAX_CANDIDATES: usize = 50;

/// Levels an application links to: the four element levels and the application SBOMs.
pub const LINK_LEVELS: [&str; 5] = ["code", "image", "container", "machine", "sbom"];

/// Label of a link level, as the screens show it.
pub fn level_label(level: &str) -> &'static str {
    match level {
        "sbom" => "SBOM applicatif",
        other => Level::parse(other).map_or("?", Level::label),
    }
}

/// An application and its own values (`None` = the organisation's default).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Row {
    pub id: i64,
    pub name: String,
    pub description: String,
    pub importance: Option<u8>,
    pub exposure: Option<Exposure>,
    pub created_by: String,
    pub created_at: String,
    pub changed_by: String,
    pub changed_at: String,
}

/// What a user enters to create or change an application.
#[derive(Clone, Debug, Default, Deserialize)]
pub struct Input {
    pub name: String,
    #[serde(default)]
    pub description: String,
    /// `null` = the organisation's default.
    #[serde(default)]
    pub importance: Option<i64>,
    /// `null` or `""` = the organisation's default.
    #[serde(default)]
    pub exposure: Option<String>,
}

struct Valid {
    name: String,
    description: String,
    importance: Option<i64>,
    exposure: Option<Exposure>,
}

fn validate(input: &Input) -> Result<Valid> {
    let name = input.name.trim();
    if name.is_empty() || name.chars().count() > MAX_NAME || name.chars().any(char::is_control) {
        bail!("nom : 1 à {MAX_NAME} caractères, sans caractère de contrôle");
    }
    let description = input.description.trim();
    if description.chars().count() > MAX_DESCRIPTION {
        bail!("description : {MAX_DESCRIPTION} caractères au plus");
    }
    if let Some(importance) = input.importance
        && !(1..=10).contains(&importance)
    {
        bail!("importance : un entier de 1 à 10, ou vide pour le défaut de l'organisation");
    }
    let exposure = match input.exposure.as_deref().map(str::trim).filter(|e| !e.is_empty()) {
        None => None,
        Some(text) => match Exposure::parse(text) {
            Some(e) => Some(e),
            None => bail!(
                "exposition : une valeur parmi {}, ou vide pour le défaut de l'organisation",
                Exposure::ALL.iter().map(|e| e.as_str()).collect::<Vec<_>>().join(", ")
            ),
        },
    };
    Ok(Valid { name: name.to_owned(), description: description.to_owned(), importance: input.importance, exposure })
}

const SELECT: &str = "SELECT id, name, description, importance, exposure, created_by, created_at, changed_by, changed_at FROM applications";

fn row(r: &crate::db::sql::Row<'_>) -> crate::db::sql::Result<Row> {
    let importance: Option<i64> = r.get(3)?;
    let exposure: Option<String> = r.get(4)?;
    Ok(Row {
        id: r.get(0)?,
        name: r.get(1)?,
        description: r.get(2)?,
        importance: importance.and_then(|i| u8::try_from(i).ok()),
        exposure: exposure.as_deref().and_then(Exposure::parse),
        created_by: r.get(5)?,
        created_at: r.get(6)?,
        changed_by: r.get(7)?,
        changed_at: r.get(8)?,
    })
}

pub fn get(conn: &Connection, id: i64) -> Result<Option<Row>> {
    Ok(conn.query_row(&format!("{SELECT} WHERE id = ?1"), [id], row).optional()?)
}

/// The organisation's applications, by name.
pub fn list(conn: &Connection) -> Result<Vec<Row>> {
    let mut stmt = conn.prepare(&format!("{SELECT} ORDER BY name, id"))?;
    Ok(stmt.query_map([], row)?.collect::<Result<Vec<_>, _>>()?)
}

fn name_taken(conn: &Connection, name: &str, except: i64) -> Result<bool> {
    Ok(conn.query_row(
        "SELECT EXISTS (SELECT FROM applications WHERE name = ?1 AND id <> ?2)",
        params![name, except],
        |r| r.get(0),
    )?)
}

pub fn create(conn: &Connection, input: &Input, actor: &str) -> Result<Row> {
    let v = validate(input)?;
    if name_taken(conn, &v.name, 0)? {
        bail!("nom : une application porte déjà le nom « {} »", v.name);
    }
    let now = crate::db::now();
    let id: i64 = conn.query_row(
        "INSERT INTO applications (name, description, importance, exposure, created_by, created_at, changed_by, changed_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?5, ?6) RETURNING id",
        params![v.name, v.description, v.importance, v.exposure.map(Exposure::as_str), actor, now],
        |r| r.get(0),
    )?;
    get(conn, id)?.ok_or_else(|| anyhow::anyhow!("application introuvable après sa création"))
}

/// Change an application; `None` when it does not exist (any more). Returns the values
/// before and after, for the audit line: the row is locked between the two, so a
/// concurrent change cannot slip in and falsify the « ancien → nouveau » (FR-026).
pub fn update(conn: &Connection, id: i64, input: &Input, actor: &str) -> Result<Option<(Row, Row)>> {
    let tx = conn.transaction()?;
    let Some(before) = tx.query_row(&format!("{SELECT} WHERE id = ?1 FOR UPDATE"), [id], row).optional()? else {
        return Ok(None);
    };
    let v = validate(input)?;
    if name_taken(&tx, &v.name, id)? {
        bail!("nom : une application porte déjà le nom « {} »", v.name);
    }
    let after = tx.query_row(
        "UPDATE applications SET name = ?2, description = ?3, importance = ?4, exposure = ?5, changed_by = ?6, changed_at = ?7
          WHERE id = ?1
         RETURNING id, name, description, importance, exposure, created_by, created_at, changed_by, changed_at",
        params![id, v.name, v.description, v.importance, v.exposure.map(Exposure::as_str), actor, crate::db::now()],
        row,
    )?;
    tx.commit()?;
    Ok(Some((before, after)))
}

/// Delete an application and, by cascade, its links; the values entered on its elements
/// stay (they belong to the elements). Returns it and the number of links it had, counted
/// with the application locked so that a link added meanwhile cannot go uncounted.
pub fn delete(conn: &Connection, id: i64) -> Result<Option<(Row, i64)>> {
    let tx = conn.transaction()?;
    let Some(before) = tx.query_row(&format!("{SELECT} WHERE id = ?1 FOR UPDATE"), [id], row).optional()? else {
        return Ok(None);
    };
    let links: i64 =
        tx.query_row("SELECT COUNT(*) FROM application_links WHERE application_id = ?1", [id], |r| r.get(0))?;
    tx.execute("DELETE FROM applications WHERE id = ?1", [id])?;
    tx.commit()?;
    Ok(Some((before, links)))
}

// ── Audit details (FR-026) ───────────────────────────────────────────────

fn importance_text(value: Option<u8>) -> String {
    value.map_or_else(|| "défaut".to_owned(), |i| i.to_string())
}

fn exposure_text(value: Option<Exposure>) -> String {
    value.map_or_else(|| "défaut".to_owned(), |e| e.as_str().to_owned())
}

/// `importance 9, exposition internet` (`défaut` for the organisation's).
pub fn values_text(row: &Row) -> String {
    format!("importance {}, exposition {}", importance_text(row.importance), exposure_text(row.exposure))
}

/// What changed, old → new, field by field.
pub fn change_text(before: &Row, after: &Row) -> String {
    let mut parts = Vec::new();
    if before.name != after.name {
        parts.push(format!("nom {} → {}", before.name, after.name));
    }
    if before.description != after.description {
        parts.push("description modifiée".to_owned());
    }
    if before.importance != after.importance {
        parts.push(format!(
            "importance {} → {}",
            importance_text(before.importance),
            importance_text(after.importance)
        ));
    }
    if before.exposure != after.exposure {
        parts.push(format!("exposition {} → {}", exposure_text(before.exposure), exposure_text(after.exposure)));
    }
    let what = if parts.is_empty() { "aucun changement".to_owned() } else { parts.join(" ; ") };
    format!("application {} : {what}", before.name)
}

// ── Links ────────────────────────────────────────────────────────────────

/// A stored link Application → element.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Link {
    pub application_id: i64,
    pub level: String,
    pub key: String,
    /// `prefix` (`portal/*`) or `group` (`defender-group:<groupe>`).
    pub rule: Option<String>,
    /// `manuel` or `suggestion`.
    pub source: String,
    pub added_by: String,
    pub added_at: String,
}

impl Link {
    /// `lien image portal/* (règle de préfixe)`, for the audit line.
    pub fn text(&self) -> String {
        let rule = match self.rule.as_deref() {
            Some("prefix") => " (règle de préfixe)",
            Some("group") => " (règle de groupe Defender)",
            _ => "",
        };
        format!("lien {} {}{rule}", self.level, self.key)
    }
}

/// A link just added, and what the user should know about it.
#[derive(Clone, Debug, Serialize)]
pub struct Linked {
    pub link: Link,
    /// The element was an orphan carrying its own values: they stay, as overrides (model 4).
    pub warning: Option<String>,
}

struct Checked {
    level: String,
    key: String,
    rule: Option<&'static str>,
    machine: Option<i64>,
}

/// Level, key form, rule and SSH machine of a link (FR-010).
fn check_link(conn: &Connection, level: &str, key: &str) -> Result<Checked> {
    let key = key.trim();
    if level == "sbom" {
        if key.is_empty() || key.len() > context::MAX_KEY || key.chars().any(char::is_control) {
            bail!("SBOM : nom de l'actif du SBOM, 1 à {} caractères", context::MAX_KEY);
        }
        return Ok(Checked { level: level.to_owned(), key: key.to_owned(), rule: None, machine: None });
    }
    let Some(parsed) = Level::parse(level).filter(|l| *l != Level::Application) else {
        bail!("niveau : {}", LINK_LEVELS.join(", "));
    };
    context::check_key(parsed, key)?;
    let mut checked = Checked { level: level.to_owned(), key: key.to_owned(), rule: None, machine: None };
    match parsed {
        Level::Code | Level::Image => {
            if let Some(prefix) = key.strip_suffix('*') {
                if prefix.is_empty() || prefix.contains('*') {
                    bail!("règle de préfixe : un début de clé suivi d'un seul *, comme portal/*");
                }
                checked.rule = Some("prefix");
            } else if key.contains('*') {
                bail!("règle de préfixe : le * se place à la fin, comme portal/*");
            }
        }
        Level::Container | Level::Machine => {
            match Key::parse(key) {
                Some(Key::DefenderGroup(_)) => checked.rule = Some("group"),
                // A Defender device matched to an SSH machine is that machine (model C12).
                Some(Key::Defender(device)) => {
                    let matched: Option<i64> = conn
                        .query_row("SELECT id FROM machines WHERE defender_id = ?1", [&device], |r| r.get(0))
                        .optional()?;
                    if let Some(id) = matched {
                        checked.key = Key::SshMachine(id).to_string();
                        checked.machine = Some(id);
                    }
                }
                Some(k) => checked.machine = k.machine_id(),
                None => {}
            }
            if let Some(id) = checked.machine {
                let known: bool =
                    conn.query_row("SELECT EXISTS (SELECT FROM machines WHERE id = ?1)", [id], |r| r.get(0))?;
                if !known {
                    bail!("machine : aucune machine {id} dans l'organisation");
                }
            }
        }
        Level::Application => unreachable!("refusé plus haut"),
    }
    Ok(checked)
}

/// Link an element to an application (`source` = `manuel` or `suggestion`).
pub fn link(conn: &Connection, application: i64, level: &str, key: &str, source: &str, actor: &str) -> Result<Linked> {
    let Some(app) = get(conn, application)? else { bail!("application inconnue") };
    let c = check_link(conn, level, key)?;
    let tx = conn.transaction()?;
    // Prefix and group rules carry no warning (Clarifications); neither does an SBOM.
    let before = if c.rule.is_none() && c.level != "sbom" { Some(Graph::load(&tx)?) } else { None };
    let added = tx
        .query_row(
            "INSERT INTO application_links (application_id, level, link_key, machine_id, rule, source, added_by, added_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT DO NOTHING RETURNING added_at",
            params![application, c.level, c.key, c.machine, c.rule, source, actor, crate::db::now()],
            |r| r.get::<_, String>(0),
        )
        .optional()?;
    let Some(added_at) = added else { bail!("ce lien existe déjà") };
    let warning = match before {
        Some(before) => own_values_warning(&before, &Graph::load(&tx)?, application, &app.name, (&c.level, &c.key)),
        None => None,
    };
    tx.commit()?;
    Ok(Linked {
        link: Link {
            application_id: application,
            level: c.level,
            key: c.key,
            rule: c.rule.map(str::to_owned),
            source: source.to_owned(),
            added_by: actor.to_owned(),
            added_at,
        },
        warning,
    })
}

/// The orphans that carried their own values and that the new link attaches, the linked
/// element and whatever it brings along by scan (an image's containers, a container's
/// machine): their values stay and become overrides (model 4). Read from the graphs before
/// and after the link, so a value entered under `defender:<id>` of a matched machine counts.
fn own_values_warning(
    before: &Graph,
    after: &Graph,
    application: i64,
    name: &str,
    linked: (&str, &str),
) -> Option<String> {
    let linked = Level::parse(linked.0).map(|level| before.label(level, linked.1));
    let mut seen = BTreeSet::new();
    let mut found = Vec::new();
    let members = after.application_members(application);
    context::walk(&members.roots, &mut |m| {
        let e = before.resolve(m.level, &m.key);
        if e.attached || !after.resolve(m.level, &m.key).attached {
            return;
        }
        let mut values = Vec::new();
        if e.importance.source == context::Source::Own {
            values.push(format!("importance {}", e.importance.value));
        }
        if e.exposure.source == context::Source::Own {
            values.push(format!("exposition {}", e.exposure.value.label()));
        }
        let label = before.label(m.level, &m.key);
        if !values.is_empty() && seen.insert((m.level, m.key.as_str())) {
            found.push((label, values.join(", ")));
        }
    });
    let list = match found.as_slice() {
        [] => return None,
        [(label, values)] if linked.as_ref() == Some(label) => format!("ses valeurs propres ({values}) restent"),
        _ => {
            let each: Vec<String> = found.iter().map(|(label, values)| format!("{label} : {values}")).collect();
            format!("les valeurs propres de ces éléments ({}) restent", each.join(" ; "))
        }
    };
    Some(format!("{list} et deviennent des surcharges : les retirer pour hériter de {name} ?"))
}

/// Remove a stored link. A machine link stored under `defender:<id>` before the device
/// was matched shows as `ssh:<id>` in the tree: both keys are tried.
pub fn unlink(conn: &Connection, application: i64, level: &str, key: &str) -> Result<Link> {
    if get(conn, application)?.is_none() {
        bail!("application inconnue");
    }
    let mut keys = vec![key.to_owned()];
    if level == "machine"
        && let Some(Key::SshMachine(id)) = Key::parse(key)
    {
        let device: Option<String> =
            conn.query_row("SELECT defender_id FROM machines WHERE id = ?1", [id], |r| r.get(0)).optional()?.flatten();
        keys.extend(device.map(|d| Key::Defender(d).to_string()));
    }
    for key in keys {
        let removed = conn
            .query_row(
                "DELETE FROM application_links WHERE application_id = ?1 AND level = ?2 AND link_key = ?3
                 RETURNING rule, source, added_by, added_at",
                params![application, level, key],
                |r| {
                    Ok(Link {
                        application_id: application,
                        level: level.to_owned(),
                        key: key.clone(),
                        rule: r.get(0)?,
                        source: r.get(1)?,
                        added_by: r.get(2)?,
                        added_at: r.get(3)?,
                    })
                },
            )
            .optional()?;
        if let Some(link) = removed {
            return Ok(link);
        }
    }
    bail!("lien inconnu")
}

/// Stored links of an application.
pub fn links(conn: &Connection, application: i64) -> Result<Vec<Link>> {
    let mut stmt = conn.prepare(
        "SELECT level, link_key, rule, source, added_by, added_at FROM application_links
          WHERE application_id = ?1 ORDER BY level, link_key",
    )?;
    let rows = stmt.query_map([application], |r| {
        Ok(Link {
            application_id: application,
            level: r.get(0)?,
            key: r.get(1)?,
            rule: r.get(2)?,
            source: r.get(3)?,
            added_by: r.get(4)?,
            added_at: r.get(5)?,
        })
    })?;
    Ok(rows.collect::<Result<Vec<_>, _>>()?)
}

// ── Candidates of the selector (FR-012) ──────────────────────────────────

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Candidate {
    pub key: String,
    pub label: String,
}

/// Elements of `level` whose key or name contains `q` (case ignored), 50 at most:
/// catalogue projects, images of the scans and of the SSH containers, present
/// containers, SSH and Defender machines and their Defender groups, current
/// application SBOMs.
pub fn candidates(conn: &Connection, level: &str, q: &str) -> Result<Vec<Candidate>> {
    let needle = q.trim().to_lowercase();
    let mut all: Vec<Candidate> = Vec::new();
    match level {
        "code" => {
            let mut stmt = conn.prepare("SELECT project_key, name FROM code_catalog ORDER BY project_key")?;
            for row in stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))? {
                let (key, name) = row?;
                let label = if name.is_empty() || name == key { key.clone() } else { format!("{name} ({key})") };
                all.push(Candidate { key, label });
            }
        }
        "sbom" => {
            let mut stmt = conn.prepare(
                "SELECT DISTINCT asset FROM sboms WHERE current = 1 AND kind = 'application' ORDER BY asset",
            )?;
            for asset in stmt.query_map([], |r| r.get::<_, String>(0))? {
                let asset = asset?;
                all.push(Candidate { label: asset.clone(), key: asset });
            }
        }
        "image" | "container" | "machine" => {
            let graph = Graph::load(conn)?;
            match level {
                "image" => all.extend(graph.images().iter().map(|i| Candidate { key: i.clone(), label: i.clone() })),
                "container" => all.extend(
                    graph.containers().map(|c| Candidate { key: c.clone(), label: graph.label(Level::Container, c) }),
                ),
                _ => {
                    let mut groups = BTreeSet::new();
                    for (key, machine) in graph.machines() {
                        all.push(Candidate { key: key.clone(), label: graph.label(Level::Machine, key) });
                        groups.extend(machine.group.clone());
                    }
                    all.extend(groups.into_iter().map(|g| Candidate {
                        key: Key::DefenderGroup(g.clone()).to_string(),
                        label: format!("toutes les machines Defender du groupe {g}"),
                    }));
                }
            }
        }
        _ => bail!("niveau : {}", LINK_LEVELS.join(", ")),
    }
    Ok(all
        .into_iter()
        .filter(|c| {
            needle.is_empty() || c.key.to_lowercase().contains(&needle) || c.label.to_lowercase().contains(&needle)
        })
        .take(MAX_CANDIDATES)
        .collect())
}

// ── Counts of the list ───────────────────────────────────────────────────

/// Elements of an application's tree, by level (a rule that covers nothing yet is not
/// counted; a linked element that vanished is).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Counts {
    pub code: usize,
    pub image: usize,
    pub container: usize,
    pub machine: usize,
    pub sbom: usize,
}

pub fn counts(members: &Members) -> Counts {
    let mut seen: BTreeMap<Level, BTreeSet<&str>> = BTreeMap::new();
    context::walk(&members.roots, &mut |m| {
        if m.rule.as_deref() != Some(m.key.as_str()) {
            seen.entry(m.level).or_default().insert(m.key.as_str());
        }
    });
    let n = |level: Level| seen.get(&level).map_or(0, BTreeSet::len);
    Counts {
        code: n(Level::Code),
        image: n(Level::Image),
        container: n(Level::Container),
        machine: n(Level::Machine),
        sbom: members.sboms.len(),
    }
}

/// Distinct open CVEs by highest severity.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Severities {
    pub critical: usize,
    pub high: usize,
    pub medium: usize,
    pub low: usize,
    pub other: usize,
}

impl Severities {
    pub fn total(&self) -> usize {
        self.critical + self.high + self.medium + self.low + self.other
    }
}

/// Open CVEs of the current scan by occurrence (`repository_name`, `machine:<id>`), with
/// their severity rank: those whose effective decision is none or « à mitiger », as the
/// debt counts them (occurrence decision, else the CVE's).
pub fn open_cves(conn: &Connection) -> Result<HashMap<String, Vec<(String, u8)>>> {
    let (Some(scan), _) = crate::queries::current_scans(conn)? else { return Ok(HashMap::new()) };
    let mut stmt = conn.prepare(
        "SELECT COALESCE(f.repository_name, 'machine:' || f.machine_id), f.cve,
                MAX(CASE f.severity WHEN 'CRITICAL' THEN 4 WHEN 'HIGH' THEN 3 WHEN 'MEDIUM' THEN 2 WHEN 'LOW' THEN 1 ELSE 0 END)
           FROM findings f
           LEFT JOIN occurrence_triage o ON o.cve = f.cve AND o.repository_name = COALESCE(f.repository_name, 'machine:' || f.machine_id)
           LEFT JOIN triage t ON t.cve = f.cve
          WHERE f.scan_id = ?1 AND f.status = 'ACTIVE' AND f.cve IS NOT NULL
            AND COALESCE(f.repository_name, f.machine_id) IS NOT NULL
            AND COALESCE(o.status, t.status, 'none') IN ('none', 'to_mitigate')
          GROUP BY 1, 2",
    )?;
    let mut out: HashMap<String, Vec<(String, u8)>> = HashMap::new();
    let rows = stmt.query_map([scan], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, i64>(2)?)))?;
    for row in rows {
        let (occurrence, cve, rank) = row?;
        out.entry(occurrence).or_default().push((cve, u8::try_from(rank).unwrap_or(0)));
    }
    Ok(out)
}

/// Open CVEs of these occurrences, the user's entity scope applied.
pub fn severities(
    open: &HashMap<String, Vec<(String, u8)>>,
    occurrences: &BTreeSet<String>,
    scope: Option<&crate::entities::Scope>,
) -> Severities {
    let mut highest: HashMap<&str, u8> = HashMap::new();
    for occurrence in occurrences {
        if scope.is_some_and(|s| !s.allows(occurrence)) {
            continue;
        }
        for (cve, rank) in open.get(occurrence).map(Vec::as_slice).unwrap_or_default() {
            let slot = highest.entry(cve.as_str()).or_default();
            *slot = (*slot).max(*rank);
        }
    }
    let mut out = Severities::default();
    for rank in highest.values() {
        match rank {
            4 => out.critical += 1,
            3 => out.high += 1,
            2 => out.medium += 1,
            1 => out.low += 1,
            _ => out.other += 1,
        }
    }
    out
}

/// An open CVE of an application and the occurrences it is found on.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct TopCve {
    pub cve: String,
    /// Highest severity rank: 4 critical … 1 low, 0 none.
    pub rank: u8,
    pub occurrences: Vec<String>,
}

/// The most severe open CVEs of these occurrences (severity, then CVE), the user's entity
/// scope applied, `limit` at most.
pub fn top_cves(
    open: &HashMap<String, Vec<(String, u8)>>,
    occurrences: &BTreeSet<String>,
    scope: Option<&crate::entities::Scope>,
    limit: usize,
) -> Vec<TopCve> {
    let mut by_cve: BTreeMap<&str, (u8, Vec<String>)> = BTreeMap::new();
    for occurrence in occurrences {
        if scope.is_some_and(|s| !s.allows(occurrence)) {
            continue;
        }
        for (cve, rank) in open.get(occurrence).map(Vec::as_slice).unwrap_or_default() {
            let slot = by_cve.entry(cve.as_str()).or_default();
            slot.0 = slot.0.max(*rank);
            slot.1.push(occurrence.clone());
        }
    }
    let mut out: Vec<TopCve> = by_cve
        .into_iter()
        .map(|(cve, (rank, occurrences))| TopCve { cve: cve.to_owned(), rank, occurrences })
        .collect();
    out.sort_by(|a, b| b.rank.cmp(&a.rank).then_with(|| a.cve.cmp(&b.cve)));
    out.truncate(limit);
    out
}

/// A line of the list of applications.
#[derive(Clone, Debug, Serialize)]
pub struct Summary {
    #[serde(flatten)]
    pub application: Row,
    pub counts: Counts,
    pub open: Severities,
}

/// The organisation's applications with their counts, the graph loaded once.
pub fn summaries(conn: &Connection, scope: Option<&crate::entities::Scope>) -> Result<Vec<Summary>> {
    let rows = list(conn)?;
    if rows.is_empty() {
        return Ok(Vec::new());
    }
    let graph = Graph::load(conn)?;
    let open = open_cves(conn)?;
    Ok(rows
        .into_iter()
        .map(|application| {
            let members = graph.application_members(application.id);
            Summary {
                counts: counts(&members),
                open: severities(&open, &graph.occurrences(application.id), scope),
                application,
            }
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db;

    fn input(name: &str, importance: Option<i64>, exposure: Option<&str>) -> Input {
        Input { name: name.into(), description: String::new(), importance, exposure: exposure.map(str::to_owned) }
    }

    fn machine(conn: &Connection, name: &str, address: &str) -> i64 {
        crate::machines::add(conn, name, address, "").unwrap()
    }

    fn enter(conn: &Connection, level: &str, key: &str, machine: Option<i64>, exposure: &str) {
        conn.execute(
            "INSERT INTO context_overrides (level, entity_key, machine_id, exposure, changed_by, changed_at)
             VALUES (?1, ?2, ?3, ?4, 'alice', 'x')",
            params![level, key, machine, exposure],
        )
        .unwrap();
    }

    fn count(conn: &Connection, sql: &str) -> i64 {
        conn.query_row(sql, [], |r| r.get(0)).unwrap()
    }

    #[test]
    fn applications_are_created_changed_and_deleted() {
        let pool = db::test_pool();
        let conn = pool.get().unwrap();
        let app = create(&conn, &input(" Portail client ", Some(9), Some("internet")), "alice").unwrap();
        assert_eq!(
            (app.name.as_str(), app.importance, app.exposure),
            ("Portail client", Some(9), Some(Exposure::Internet))
        );
        assert_eq!(app.created_by, "alice");
        assert_eq!(values_text(&app), "importance 9, exposition internet");

        // Faulty field named, nothing written.
        let err = |i: Input| format!("{:#}", create(&conn, &i, "alice").unwrap_err());
        assert!(err(input("Portail client", None, None)).starts_with("nom : une application porte déjà"));
        assert!(err(input("", None, None)).starts_with("nom :"));
        assert!(err(input(&"x".repeat(121), None, None)).starts_with("nom :"));
        assert!(err(input("B", Some(0), None)).starts_with("importance :"));
        assert!(err(input("B", Some(11), None)).starts_with("importance :"));
        assert!(err(input("B", None, Some("lan"))).starts_with("exposition :"));
        let long = Input { description: "d".repeat(2001), ..input("B", None, None) };
        assert!(err(long).starts_with("description :"));
        assert_eq!(count(&conn, "SELECT COUNT(*) FROM applications"), 1);

        // Back to the organisation's default; renamed.
        let (before, after) =
            update(&conn, app.id, &input("Portail", None, Some("")), "bob").unwrap().expect("application");
        assert_eq!((after.importance, after.exposure, after.changed_by.as_str()), (None, None, "bob"));
        assert_eq!(
            change_text(&before, &after),
            "application Portail client : nom Portail client → Portail ; importance 9 → défaut ; exposition internet → défaut"
        );
        assert_eq!(change_text(&after, &after), "application Portail : aucun changement");
        let other = create(&conn, &input("Batch", Some(2), Some("air_gap")), "alice").unwrap();
        assert!(update(&conn, other.id, &input("Portail", None, None), "bob").is_err(), "nom déjà pris");
        assert!(update(&conn, 999, &input("X", None, None), "bob").unwrap().is_none());
        let names: Vec<String> = list(&conn).unwrap().into_iter().map(|a| a.name).collect();
        assert_eq!(names, ["Batch", "Portail"]);

        let (gone, links) = delete(&conn, other.id).unwrap().expect("application");
        assert_eq!((gone.name.as_str(), links), ("Batch", 0));
        assert!(delete(&conn, other.id).unwrap().is_none());
        assert!(get(&conn, other.id).unwrap().is_none());
    }

    #[test]
    fn links_check_their_level_key_and_rule() {
        let pool = db::test_pool();
        let conn = pool.get().unwrap();
        let app = create(&conn, &input("Portail", Some(9), None), "alice").unwrap();
        let srv = machine(&conn, "srv-12", "10.0.0.12");
        let ok = |level: &str, key: &str| link(&conn, app.id, level, key, "manuel", "alice").unwrap().link;
        let err =
            |level: &str, key: &str| format!("{:#}", link(&conn, app.id, level, key, "manuel", "alice").unwrap_err());

        assert_eq!(ok("image", "portal/*").rule.as_deref(), Some("prefix"));
        assert_eq!(ok("image", "auth/keycloak").rule, None);
        assert_eq!(ok("code", "gitlab:12").source, "manuel");
        assert_eq!(ok("machine", "defender-group:Production-Portail").rule.as_deref(), Some("group"));
        assert_eq!(ok("machine", &format!("ssh:{srv}")).key, format!("ssh:{srv}"));
        assert_eq!(ok("container", &format!("ssh:{srv}/web-1")).text(), format!("lien container ssh:{srv}/web-1"));
        assert_eq!(ok("container", "ecs:prod/service:portal-front/web").rule, None);
        assert_eq!(ok("sbom", "Portail client").level, "sbom");
        let machine_id: Option<i64> = conn
            .query_row(
                "SELECT machine_id FROM application_links WHERE link_key = ?1",
                [format!("ssh:{srv}/web-1")],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(machine_id, Some(srv));

        assert!(err("image", "portal/*").contains("existe déjà"));
        assert!(err("container", "portal/*").starts_with("conteneur :"));
        assert!(err("image", "*").starts_with("règle de préfixe"));
        assert!(err("image", "por*tal").starts_with("règle de préfixe"));
        assert!(err("machine", "srv-12").starts_with("machine :"));
        assert!(err("machine", "ssh:999").contains("aucune machine 999"));
        assert!(err("application", "1").starts_with("niveau :"));
        assert!(err("cluster", "x").starts_with("niveau :"));
        assert!(err("image", "").starts_with("clé :"));
        assert!(err("sbom", "").starts_with("SBOM :"));
        assert!(
            format!("{:#}", link(&conn, 999, "image", "x", "manuel", "a").unwrap_err())
                .contains("application inconnue")
        );

        // A Defender device matched to an SSH machine is linked as that machine.
        conn.execute("UPDATE machines SET defender_id = 'dev-1' WHERE id = ?1", [srv]).unwrap();
        let other = create(&conn, &input("Autre", None, None), "alice").unwrap();
        let l = link(&conn, other.id, "machine", "defender:dev-1", "manuel", "a").unwrap().link;
        assert_eq!(l.key, format!("ssh:{srv}"));

        assert_eq!(unlink(&conn, app.id, "image", "portal/*").unwrap().rule.as_deref(), Some("prefix"));
        assert!(format!("{:#}", unlink(&conn, app.id, "image", "portal/*").unwrap_err()).contains("lien inconnu"));
        let left: Vec<String> = links(&conn, app.id).unwrap().into_iter().map(|l| l.key).collect();
        assert_eq!(left.len(), 7);
        assert!(!left.contains(&"portal/*".to_owned()));
        // A link stored under defender:<id> before the matching is removed through ssh:<id>.
        conn.execute(
            "INSERT INTO application_links (application_id, level, link_key, added_by, added_at)
             VALUES (?1, 'machine', 'defender:dev-2', 'a', 'x')",
            [other.id],
        )
        .unwrap();
        let srv2 = machine(&conn, "srv-13", "10.0.0.13");
        conn.execute("UPDATE machines SET defender_id = 'dev-2' WHERE id = ?1", [srv2]).unwrap();
        assert_eq!(unlink(&conn, other.id, "machine", &format!("ssh:{srv2}")).unwrap().key, "defender:dev-2");
    }

    #[test]
    fn linking_an_orphan_with_its_own_values_warns() {
        let pool = db::test_pool();
        let conn = pool.get().unwrap();
        let app = create(&conn, &input("Portail", Some(9), None), "alice").unwrap();
        let srv = machine(&conn, "srv-12", "10.0.0.12");
        enter(&conn, "machine", &format!("ssh:{srv}"), Some(srv), "air_gap");
        let linked = link(&conn, app.id, "machine", &format!("ssh:{srv}"), "manuel", "a").unwrap();
        let warning = linked.warning.expect("avertissement");
        assert!(warning.contains("exposition Air gap") && warning.contains("Portail"), "{warning}");
        // Already attached: no warning on a second application.
        let other = create(&conn, &input("Autre", None, None), "alice").unwrap();
        assert!(link(&conn, other.id, "machine", &format!("ssh:{srv}"), "manuel", "a").unwrap().warning.is_none());
        assert!(link(&conn, app.id, "image", "portal/front", "manuel", "a").unwrap().warning.is_none());

        // Values entered on `defender:dev-1` before the matching count for the SSH machine,
        // whether the link names `ssh:<id>` or the device.
        for (n, linked_key) in [(1, None), (2, Some("defender:dev-2"))] {
            let id = machine(&conn, &format!("srv-2{n}"), &format!("10.0.1.{n}"));
            conn.execute("UPDATE machines SET defender_id = ?2 WHERE id = ?1", params![id, format!("dev-{n}")])
                .unwrap();
            enter(&conn, "machine", &format!("defender:dev-{n}"), None, "intranet");
            let key = linked_key.map_or_else(|| format!("ssh:{id}"), str::to_owned);
            let warning = link(&conn, app.id, "machine", &key, "manuel", "a").unwrap().warning;
            assert!(warning.is_some_and(|w| w.contains("exposition Intranet")), "{key}");
        }

        // Linking an image attaches its orphan containers by scan: their own values are named too.
        let host = machine(&conn, "srv-30", "10.0.2.30");
        conn.execute(
            "INSERT INTO machine_containers (machine_id, container_id, name, image, state)
             VALUES (?1, 'c1', 'web-1', 'registry.local:5000/shop/front:1.0', 'running')",
            [host],
        )
        .unwrap();
        enter(&conn, "container", &format!("ssh:{host}/web-1"), Some(host), "air_gap");
        let shop = create(&conn, &input("Boutique", None, None), "alice").unwrap();
        let warning =
            link(&conn, shop.id, "image", "shop/front", "manuel", "a").unwrap().warning.expect("avertissement");
        assert!(warning.contains("srv-30 › web-1 : exposition Air gap") && warning.contains("Boutique"), "{warning}");
        // A prefix rule carries no warning.
        enter(&conn, "image", "lab/api", None, "intranet");
        assert!(link(&conn, shop.id, "image", "lab/*", "manuel", "a").unwrap().warning.is_none());
    }

    #[test]
    fn deletions_cascade_as_the_model_says() {
        let pool = db::test_pool();
        let conn = pool.get().unwrap();
        let app = create(&conn, &input("Portail", Some(9), None), "alice").unwrap();
        let srv = machine(&conn, "srv-12", "10.0.0.12");
        link(&conn, app.id, "image", "portal/front", "manuel", "a").unwrap();
        link(&conn, app.id, "container", &format!("ssh:{srv}/web-1"), "manuel", "a").unwrap();
        enter(&conn, "image", "portal/front", None, "intranet");

        // The application goes with its links; the values entered on its elements stay.
        let (_, links) = delete(&conn, app.id).unwrap().unwrap();
        assert_eq!(links, 2);
        assert_eq!(count(&conn, "SELECT COUNT(*) FROM application_links"), 0);
        assert_eq!(count(&conn, "SELECT COUNT(*) FROM context_overrides"), 1);

        // The SSH machine goes with its links and overrides.
        let app = create(&conn, &input("Portail", Some(9), None), "alice").unwrap();
        link(&conn, app.id, "container", &format!("ssh:{srv}/web-1"), "manuel", "a").unwrap();
        link(&conn, app.id, "machine", &format!("ssh:{srv}"), "manuel", "a").unwrap();
        enter(&conn, "container", &format!("ssh:{srv}/web-1"), Some(srv), "internet_restreint");
        crate::machines::remove(&conn, srv).unwrap();
        assert_eq!(count(&conn, "SELECT COUNT(*) FROM application_links"), 0);
        assert_eq!(count(&conn, "SELECT COUNT(*) FROM context_overrides"), 1, "seule la surcharge de l'image reste");
    }

    /// SC-005: two organisations neither see nor change each other's applications and links.
    #[test]
    fn applications_are_isolated() {
        let pool = db::test_pool();
        let conn = pool.get().unwrap();
        conn.execute("INSERT INTO organisations (id, slug, name, created_at) VALUES (2, 'autre', 'Autre', 'x')", [])
            .unwrap();
        let mine = create(&conn, &input("Portail", Some(9), None), "alice").unwrap();
        link(&conn, mine.id, "image", "portal/front", "manuel", "a").unwrap();

        db::set_org(&conn, Some(2)).unwrap();
        assert!(list(&conn).unwrap().is_empty());
        assert!(get(&conn, mine.id).unwrap().is_none());
        assert!(summaries(&conn, None).unwrap().is_empty());
        // The same name is free in another organisation.
        let theirs = create(&conn, &input("Portail", Some(2), None), "zoe").unwrap();
        assert!(format!("{:#}", link(&conn, mine.id, "image", "x", "manuel", "z").unwrap_err()).contains("inconnue"));
        assert!(unlink(&conn, mine.id, "image", "portal/front").is_err());
        assert!(update(&conn, mine.id, &input("Pris", None, None), "z").unwrap().is_none());
        assert!(delete(&conn, mine.id).unwrap().is_none());
        // Even written by hand, a link cannot reach another organisation's application.
        assert!(
            conn.execute(
                "INSERT INTO application_links (application_id, level, link_key, added_by, added_at)
                 VALUES (?1, 'image', 'x', 'z', 'x')",
                [mine.id],
            )
            .is_err()
        );
        assert!(links(&conn, mine.id).unwrap().is_empty());
        link(&conn, theirs.id, "image", "b/web", "manuel", "z").unwrap();

        db::set_org(&conn, Some(1)).unwrap();
        let names: Vec<(String, Option<u8>)> =
            list(&conn).unwrap().into_iter().map(|a| (a.name, a.importance)).collect();
        assert_eq!(names, [("Portail".to_owned(), Some(9))]);
        let keys: Vec<String> = links(&conn, mine.id).unwrap().into_iter().map(|l| l.key).collect();
        assert_eq!(keys, ["portal/front"]);
        assert!(get(&conn, theirs.id).unwrap().is_none());
    }

    #[test]
    fn the_list_counts_elements_and_open_vulnerabilities() {
        let pool = db::test_pool();
        let mut conn = pool.get().unwrap();
        let scan: i64 = conn
            .query_row(
                "INSERT INTO scans (status, started_at, finished_at, scope) VALUES ('success', 'a', 'a', 'in_use') RETURNING id",
                [],
                |r| r.get(0),
            )
            .unwrap();
        for (cve, severity, repository) in [
            ("CVE-1", "HIGH", "portal/front"),
            ("CVE-1", "CRITICAL", "portal/api"),
            ("CVE-2", "LOW", "portal/front"),
            ("CVE-3", "MEDIUM", "batch/reporting"),
        ] {
            conn.execute(
                "INSERT INTO findings (scan_id, cve, severity, status, repository_name, image_hash, resource_arn)
                 VALUES (?1, ?2, ?3, 'ACTIVE', ?4, 'sha256:1', ?5)",
                params![scan, cve, severity, repository, format!("arn:{repository}:{cve}")],
            )
            .unwrap();
        }
        let app = create(&conn, &input("Portail", Some(9), None), "alice").unwrap();
        link(&conn, app.id, "image", "portal/*", "manuel", "a").unwrap();
        link(&conn, app.id, "code", "gitlab:12", "manuel", "a").unwrap();
        link(&conn, app.id, "image", "gone/*", "manuel", "a").unwrap();
        create(&conn, &input("Vide", None, None), "alice").unwrap();

        let all = summaries(&conn, None).unwrap();
        assert_eq!(all.len(), 2);
        let portal = &all[0];
        assert_eq!(portal.application.name, "Portail");
        assert_eq!((portal.counts.code, portal.counts.image, portal.counts.container), (1, 2, 0));
        assert_eq!((portal.open.critical, portal.open.high, portal.open.low, portal.open.total()), (1, 0, 1, 2));
        assert_eq!(all[1].open.total(), 0);
        assert_eq!(all[1].counts, Counts::default());

        // A closed decision takes the CVE out; the entity scope too.
        crate::queries::decide(&mut conn, "CVE-2", "false_positive", "non atteignable", "alice").unwrap();
        let portal = summaries(&conn, None).unwrap().remove(0);
        assert_eq!(portal.open.total(), 1);
        crate::entities::add(&conn, 1, None, "équipe", "Front").unwrap();
        let front: i64 = conn.query_row("SELECT id FROM entities WHERE name = 'Front'", [], |r| r.get(0)).unwrap();
        crate::entities::attach(&conn, 1, front, "repository", "portal/front").unwrap();
        let scope = crate::entities::scope(&conn, &[front]).unwrap();
        let portal = summaries(&conn, Some(&scope)).unwrap().remove(0);
        assert_eq!((portal.open.high, portal.open.critical), (1, 0), "portal/api hors du périmètre");
    }

    #[test]
    fn candidates_come_from_the_current_data() {
        let pool = db::test_pool();
        let conn = pool.get().unwrap();
        conn.execute(
            "INSERT INTO code_catalog (project_key, name) VALUES ('gitlab:12', 'portal/api'), ('acme_web', 'acme_web')",
            [],
        )
        .unwrap();
        let srv = machine(&conn, "srv-12", "10.0.0.12");
        conn.execute(
            "INSERT INTO machine_containers (machine_id, container_id, name, image, state)
             VALUES (?1, 'c1', 'web-1', 'registry.local:5000/portal/front:1.0', 'running')",
            [srv],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO defender_machines (id, name, rbac_group, in_scope, seen_at) VALUES ('dev-1', 'vm-portal', 'Production-Portail', 1, 'x')",
            [],
        )
        .unwrap();
        let keys = |level: &str, q: &str| -> Vec<String> {
            candidates(&conn, level, q).unwrap().into_iter().map(|c| c.key).collect()
        };
        assert_eq!(keys("code", "PORTAL"), ["gitlab:12"]);
        assert_eq!(candidates(&conn, "code", "").unwrap()[1].label, "portal/api (gitlab:12)");
        assert_eq!(keys("image", "front"), ["portal/front"]);
        assert_eq!(keys("container", "srv-12"), [format!("ssh:{srv}/web-1")]);
        assert_eq!(keys("machine", "port"), ["defender:dev-1", "defender-group:Production-Portail"]);
        assert!(keys("sbom", "").is_empty());
        assert!(candidates(&conn, "planète", "").is_err());
    }
}
