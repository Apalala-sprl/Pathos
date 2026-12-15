//! Microsoft Defender: vulnerabilities of machines (Defender Vulnerability
//! Management) and of container images (Defender for Cloud, read through Azure
//! Resource Graph), with one Entra ID application whose client secret is sealed
//! with the instance key. Read-only.
//!
//! Findings go into the current scan, next to Inspector's: `findings.sources`
//! says who saw them, `findings.machine_id` ties a machine finding to its
//! machine. A sync replaces the findings of its source; a failed source keeps
//! (copies) its previous findings, with the date they were read.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use base64::Engine;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::crypto::SecretBox;
use crate::db::{self, sql::Connection, sql::OptionalExtension, sql::params};
use crate::state::AppState;

const SECRET_CONTEXT: &str = "defender-secret";
const LOGIN: &str = "https://login.microsoftonline.com";
const SECURITY_API: &str = "https://api.security.microsoft.com";
const MANAGEMENT: &str = "https://management.azure.com";
/// Hosts contacted, for the network checks.
pub const HOSTS: &[&str] = &[LOGIN, SECURITY_API, MANAGEMENT];
const DEFENDER_AUDIENCE: &str = "https://api.securitycenter.microsoft.com/.default";
const MANAGEMENT_AUDIENCE: &str = "https://management.azure.com/.default";
/// Application permissions the machines source needs.
pub const REQUIRED_ROLES: [&str; 2] = ["Machine.Read.All", "Vulnerability.Read.All"];

/// Values of `findings.sources`.
pub const VM: &str = "defender_vm";
pub const CLOUD: &str = "defender_cloud";
pub const MERGED: &str = "inspector,defender_cloud";

/// Bounds on what Microsoft sends back.
const MAX_BODY: usize = 64 * 1024 * 1024;
const MAX_PAGES: usize = 100;
const MAX_MACHINES: usize = 20_000;
const MAX_ROWS: usize = 1_000_000;
const EXPORT_PAGE: usize = 50_000;
const ATTEMPTS: u32 = 5;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(300);
/// Sync journal lines kept.
const KEEP_SYNCS: i64 = 200;
/// Entries per scope list, and their length.
const MAX_LIST: usize = 200;
const MAX_ENTRY: usize = 128;

/// Defender for Cloud assessments of container image vulnerabilities
/// (Microsoft Defender Vulnerability Management engine): Azure and AWS registries.
const ACR_ASSESSMENT: &str = "c0b7cfc6-3172-465a-b378-53c7ff2cc0d5";
const ECR_ASSESSMENT: &str = "c27441ae-775c-45be-8ffa-655de37362ce";

// ── Errors with a meaning ────────────────────────────────────────────────

/// Entra ID says the client secret has expired: no retry until replaced.
#[derive(Debug)]
pub struct SecretExpired;

impl std::fmt::Display for SecretExpired {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("secret expiré : créez-en un nouveau dans Entra ID et enregistrez-le ici (secret à renouveler)")
    }
}

impl std::error::Error for SecretExpired {}

/// 403 from Microsoft: the permission or role is missing.
#[derive(Debug)]
pub struct Forbidden(pub String);

impl std::fmt::Display for Forbidden {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "droit manquant : {}", self.0)
    }
}

impl std::error::Error for Forbidden {}

// ── Endpoints ────────────────────────────────────────────────────────────

/// Microsoft hosts, or one fake server for the demo and tests.
#[derive(Clone, Debug)]
pub struct Endpoints {
    pub login: String,
    pub security: String,
    pub management: String,
}

impl Endpoints {
    pub fn new(fake: Option<&str>) -> Self {
        match fake {
            Some(base) => {
                let base = base.trim_end_matches('/').to_owned();
                Self { login: base.clone(), security: base.clone(), management: base }
            }
            None => Self { login: LOGIN.into(), security: SECURITY_API.into(), management: MANAGEMENT.into() },
        }
    }
}

// ── Machine scope ────────────────────────────────────────────────────────

/// Which Defender machines enter Pathos. Criteria combine with AND, the values
/// of one criterion with OR; an explicit exclusion wins over everything, an
/// explicit inclusion over the criteria.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct Scope {
    pub groups: Vec<String>,
    pub tags: Vec<String>,
    /// `server`, `workstation`.
    pub kinds: Vec<String>,
    /// Substrings of the OS platform (`WindowsServer`, `Linux`…).
    pub os: Vec<String>,
    /// Name patterns with `*` and `?`.
    pub name_patterns: Vec<String>,
    pub include: Vec<String>,
    pub exclude: Vec<String>,
}

fn eq_ci(a: &str, b: &str) -> bool {
    a.trim().eq_ignore_ascii_case(b.trim())
}

/// `*` and `?` wildcards, case-insensitive.
pub fn glob(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.trim().to_lowercase().chars().collect();
    let t: Vec<char> = text.to_lowercase().chars().collect();
    let (mut pi, mut ti, mut star, mut mark) = (0, 0, None, 0);
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some(pi);
            mark = ti;
            pi += 1;
        } else if let Some(s) = star {
            pi = s + 1;
            mark += 1;
            ti = mark;
        } else {
            return false;
        }
    }
    p[pi..].iter().all(|c| *c == '*')
}

impl Scope {
    fn criteria_empty(&self) -> bool {
        self.groups.is_empty()
            && self.tags.is_empty()
            && self.kinds.is_empty()
            && self.os.is_empty()
            && self.name_patterns.is_empty()
    }

    /// No rule at all: the whole fleet.
    pub fn is_empty(&self) -> bool {
        self.criteria_empty() && self.include.is_empty() && self.exclude.is_empty()
    }

    fn named(list: &[String], m: &Machine) -> bool {
        list.iter().any(|n| eq_ci(n, &m.name) || eq_ci(n, &m.id) || glob(n, &m.name))
    }

    pub fn keeps(&self, m: &Machine) -> bool {
        if Self::named(&self.exclude, m) {
            return false;
        }
        if Self::named(&self.include, m) {
            return true;
        }
        if self.criteria_empty() {
            return self.include.is_empty();
        }
        let any = |list: &[String], ok: &dyn Fn(&str) -> bool| list.is_empty() || list.iter().any(|v| ok(v));
        any(&self.groups, &|g| m.rbac_group.as_deref().is_some_and(|r| eq_ci(r, g)))
            && any(&self.tags, &|t| m.tags.iter().any(|mt| eq_ci(mt, t)))
            && any(&self.kinds, &|k| eq_ci(k, &m.kind))
            && any(&self.os, &|o| {
                m.os_platform.as_deref().is_some_and(|p| p.to_lowercase().contains(&o.trim().to_lowercase()))
            })
            && any(&self.name_patterns, &|n| glob(n, &m.name))
    }

    /// Trimmed, deduplicated, bounded lists; unknown kinds refused.
    pub fn clean(self) -> Result<Self> {
        let list = |v: Vec<String>, what: &str| -> Result<Vec<String>> {
            let mut out: Vec<String> = Vec::new();
            for item in v {
                let item = item.trim().to_owned();
                if item.is_empty() || out.iter().any(|o| eq_ci(o, &item)) {
                    continue;
                }
                if item.chars().count() > MAX_ENTRY || item.chars().any(char::is_control) {
                    bail!("périmètre : valeur invalide dans {what}");
                }
                out.push(item);
            }
            if out.len() > MAX_LIST {
                bail!("périmètre : au plus {MAX_LIST} valeurs dans {what}");
            }
            Ok(out)
        };
        let kinds = list(self.kinds, "types")?;
        if let Some(k) = kinds.iter().find(|k| !matches!(k.to_lowercase().as_str(), "server" | "workstation")) {
            bail!("périmètre : type de machine inconnu « {k} » (server ou workstation)");
        }
        Ok(Self {
            groups: list(self.groups, "groupes")?,
            tags: list(self.tags, "étiquettes")?,
            kinds: kinds.into_iter().map(|k| k.to_lowercase()).collect(),
            os: list(self.os, "systèmes")?,
            name_patterns: list(self.name_patterns, "motifs de nom")?,
            include: list(self.include, "inclusions")?,
            exclude: list(self.exclude, "exclusions")?,
        })
    }
}

// ── Machines and rows read from Microsoft ────────────────────────────────

#[derive(Clone, Debug, Serialize, PartialEq)]
pub struct Machine {
    pub id: String,
    pub name: String,
    pub os_platform: Option<String>,
    pub os_version: Option<String>,
    /// `server` or `workstation`, from the OS platform.
    pub kind: String,
    pub rbac_group: Option<String>,
    pub tags: Vec<String>,
    pub last_seen: Option<String>,
}

/// Defender has no server / workstation field: Windows Server and the Linux
/// distributions are servers, client systems are workstations.
pub fn kind_of(os_platform: Option<&str>) -> &'static str {
    let p = os_platform.unwrap_or_default().to_lowercase();
    if p.contains("server") {
        "server"
    } else if ["windows", "macos", "ios", "android"].iter().any(|w| p.starts_with(w)) {
        "workstation"
    } else {
        "server"
    }
}

fn text(v: &Value, key: &str) -> Option<String> {
    v.get(key).and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()).map(str::to_owned)
}

pub fn parse_machine(v: &Value) -> Option<Machine> {
    let id = text(v, "id")?;
    let os_platform = text(v, "osPlatform");
    Some(Machine {
        name: text(v, "computerDnsName").unwrap_or_else(|| id.clone()),
        kind: kind_of(os_platform.as_deref()).to_owned(),
        os_platform,
        os_version: text(v, "osVersion").or_else(|| text(v, "version")),
        rbac_group: text(v, "rbacGroupName"),
        tags: v
            .get("machineTags")
            .and_then(Value::as_array)
            .map(|a| a.iter().filter_map(Value::as_str).map(str::to_owned).collect())
            .unwrap_or_default(),
        last_seen: text(v, "lastSeen"),
        id,
    })
}

/// One line of `SoftwareVulnerabilitiesByMachine`: machine × software × CVE.
#[derive(Clone, Debug, Default, Deserialize, PartialEq)]
#[serde(rename_all = "PascalCase", default)]
pub struct VmRow {
    pub device_id: Option<String>,
    pub device_name: Option<String>,
    pub cve_id: Option<String>,
    pub software_vendor: Option<String>,
    pub software_name: Option<String>,
    pub software_version: Option<String>,
    pub vulnerability_severity_level: Option<String>,
    pub cvss_score: Option<f64>,
    pub exploitability_level: Option<String>,
    pub recommended_security_update: Option<String>,
    pub security_update_available: Option<bool>,
    pub disk_paths: Option<Vec<String>>,
    pub last_seen_timestamp: Option<String>,
}

impl VmRow {
    fn exploit(&self) -> bool {
        self.exploitability_level.as_deref().is_some_and(|l| !l.is_empty() && !eq_ci(l, "NoExploit"))
    }
}

/// Pathos severity of a Microsoft one (`Critical`, `High`…).
pub fn severity(level: Option<&str>) -> String {
    match level.unwrap_or_default().trim().to_ascii_uppercase().as_str() {
        s @ ("CRITICAL" | "HIGH" | "MEDIUM" | "LOW") => s.to_owned(),
        _ => "UNTRIAGED".to_owned(),
    }
}

/// One vulnerable package of a container image, from Defender for Cloud.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ImageRow {
    pub registry: Option<String>,
    pub repository: String,
    pub digest: String,
    pub tags: Vec<String>,
    pub cve: String,
    pub title: Option<String>,
    pub severity: String,
    pub package: Option<String>,
    pub version: Option<String>,
    pub fixed: Option<String>,
    pub cvss: Option<f64>,
    pub exploit: bool,
    /// Image of an AWS registry (ECR), named like Inspector names it.
    pub ecr: bool,
}

impl ImageRow {
    /// Repository as shown: ECR names as Inspector has them, ACR with the registry.
    pub fn repository_name(&self) -> String {
        match (&self.registry, self.ecr) {
            (Some(host), false) => format!("{host}/{}", self.repository),
            _ => self.repository.clone(),
        }
    }
}

fn path<'a>(v: &'a Value, keys: &[&str]) -> Option<&'a Value> {
    keys.iter().try_fold(v, |v, k| v.get(*k))
}

fn path_text(v: &Value, keys: &[&str]) -> Option<String> {
    path(v, keys).and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()).map(str::to_owned)
}

/// A Resource Graph sub-assessment row (`id`, `properties`); `None` when it
/// names no image or no vulnerability.
pub fn parse_image_row(row: &Value) -> Option<ImageRow> {
    let p = row.get("properties")?;
    let data = p.get("additionalData")?;
    let artifact = data.get("artifactDetails")?;
    let cve = path_text(data, &["vulnerabilityDetails", "cveId"]).or_else(|| text(p, "id"))?;
    let digest = text(artifact, "digest")?;
    let repository = text(artifact, "repositoryName")?;
    let id = text(row, "id").unwrap_or_default();
    let exploit = path(data, &["vulnerabilityDetails", "exploitabilityAssessment"]).is_some_and(|e| {
        ["exploitStepsPublished", "exploitStepsVerified", "isInExploitKit"]
            .iter()
            .any(|k| e.get(*k).and_then(Value::as_bool) == Some(true))
    });
    let cvss = path(data, &["vulnerabilityDetails", "cvss"]).and_then(|c| {
        ["3.1", "3.0", "2.0"].iter().find_map(|v| c.get(*v).and_then(|x| x.get("base")).and_then(Value::as_f64))
    });
    Some(ImageRow {
        registry: text(artifact, "registryHost"),
        tags: artifact
            .get("tags")
            .and_then(Value::as_array)
            .map(|a| a.iter().filter_map(Value::as_str).map(str::to_owned).collect())
            .unwrap_or_default(),
        title: text(p, "displayName"),
        severity: severity(
            path_text(data, &["vulnerabilityDetails", "severity"])
                .or_else(|| path_text(p, &["status", "severity"]))
                .as_deref(),
        ),
        package: path_text(data, &["softwareDetails", "packageName"]),
        version: path_text(data, &["softwareDetails", "version"]),
        fixed: path_text(data, &["softwareDetails", "fixedVersion"]),
        cvss,
        exploit,
        ecr: id.contains(ECR_ASSESSMENT) || path_text(artifact, &["registryHost"]).is_some_and(|h| h.contains(".ecr.")),
        repository,
        digest,
        cve,
    })
}

/// Resource Graph query: unhealthy image vulnerability sub-assessments.
fn images_query() -> String {
    format!(
        "securityresources          | where type =~ 'microsoft.security/assessments/subassessments'          | where id has '{ACR_ASSESSMENT}' or id has '{ECR_ASSESSMENT}'          | where properties.status.code =~ 'Unhealthy'          | project id, properties"
    )
}

// ── Stored connection ────────────────────────────────────────────────────

/// The connection as stored (secret opened). No `Debug`: it holds the secret.
#[derive(Clone)]
pub struct Settings {
    pub tenant_id: String,
    pub client_id: String,
    pub secret: String,
    pub machines: bool,
    pub images: bool,
    pub subscriptions: Vec<String>,
    pub scope: Scope,
    pub scope_confirmed_all: bool,
    pub enabled: bool,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct SyncLine {
    pub source: String,
    pub trigger: String,
    pub started_at: Option<String>,
    pub finished_at: Option<String>,
    pub result: String,
    pub items: Option<i64>,
    pub machines: Option<String>,
    pub error: Option<String>,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct Summary {
    pub present: bool,
    pub enabled: bool,
    pub disabled_by_env: bool,
    pub tenant_id: Option<String>,
    pub client_id: Option<String>,
    pub secret_hint: Option<String>,
    pub machines: bool,
    pub images: bool,
    pub subscriptions: Vec<String>,
    pub scope: Scope,
    pub scope_confirmed_all: bool,
    pub scope_changed_at: Option<String>,
    pub scope_changed_by: Option<String>,
    pub status: Option<String>,
    pub validated_at: Option<String>,
    pub syncs: Vec<SyncLine>,
    /// Machines known from the last sync, and those in scope.
    pub machines_known: i64,
    pub machines_in_scope: i64,
}

fn json_list(text: Option<String>) -> Vec<String> {
    text.and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_default()
}

pub fn summary(conn: &Connection, disabled_by_env: bool) -> Result<Summary> {
    type Head = (String, String, Option<String>, bool, bool, Option<String>, Option<String>, bool, bool);
    type Tail = (Option<String>, Option<String>, Option<String>, Option<String>);
    let row: Option<(Head, Tail)> = conn
        .query_row(
            "SELECT tenant_id, client_id, secret_hint, machines, images, subscriptions, scope, scope_confirmed_all,
                    enabled, scope_changed_at, scope_changed_by, status, validated_at
               FROM defender_connection WHERE id = 1",
            [],
            |r| {
                Ok((
                    (r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?, r.get(7)?, r.get(8)?),
                    (r.get(9)?, r.get(10)?, r.get(11)?, r.get(12)?),
                ))
            },
        )
        .optional()?;
    let (machines_known, machines_in_scope): (i64, i64) =
        conn.query_row("SELECT COUNT(*), COALESCE(SUM(in_scope), 0) FROM defender_machines", [], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })?;
    let syncs = sync_lines(conn, 20)?;
    let Some((h, t)) = row else {
        return Ok(Summary { disabled_by_env, syncs, machines_known, machines_in_scope, ..Default::default() });
    };
    Ok(Summary {
        present: true,
        enabled: h.8,
        disabled_by_env,
        tenant_id: Some(h.0),
        client_id: Some(h.1),
        secret_hint: h.2,
        machines: h.3,
        images: h.4,
        subscriptions: json_list(h.5),
        scope: h.6.and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default(),
        scope_confirmed_all: h.7,
        scope_changed_at: t.0,
        scope_changed_by: t.1,
        status: t.2,
        validated_at: t.3,
        syncs,
        machines_known,
        machines_in_scope,
    })
}

pub fn sync_lines(conn: &Connection, limit: i64) -> Result<Vec<SyncLine>> {
    let mut stmt = conn.prepare(
        "SELECT source, trigger, started_at, finished_at, result, items, machines, error
           FROM defender_syncs ORDER BY id DESC LIMIT ?1",
    )?;
    let rows = stmt
        .query_map([limit], |r| {
            Ok(SyncLine {
                source: r.get(0)?,
                trigger: r.get(1)?,
                started_at: r.get(2)?,
                finished_at: r.get(3)?,
                result: r.get(4)?,
                items: r.get(5)?,
                machines: r.get(6)?,
                error: r.get(7)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

pub fn load(conn: &Connection, secrets: &SecretBox) -> Result<Option<Settings>> {
    type Row = (String, String, String, bool, bool, Option<String>, Option<String>, bool, bool);
    let row: Option<Row> = conn
        .query_row(
            "SELECT tenant_id, client_id, sealed, machines, images, subscriptions, scope, scope_confirmed_all, enabled
               FROM defender_connection WHERE id = 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?, r.get(7)?, r.get(8)?)),
        )
        .optional()?;
    let Some(r) = row else { return Ok(None) };
    let secret = String::from_utf8(secrets.open(SECRET_CONTEXT, &r.2)?).context("secret Microsoft illisible")?;
    Ok(Some(Settings {
        tenant_id: r.0,
        client_id: r.1,
        secret,
        machines: r.3,
        images: r.4,
        subscriptions: json_list(r.5),
        scope: r.6.and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default(),
        scope_confirmed_all: r.7,
        enabled: r.8,
    }))
}

fn hint(secret: &str) -> String {
    let tail: String = secret.chars().rev().take(4).collect::<Vec<_>>().into_iter().rev().collect();
    format!("…{tail}")
}

pub fn store(conn: &Connection, secrets: &SecretBox, s: &Settings, user: &str) -> Result<()> {
    let scope = serde_json::to_string(&s.scope)?;
    let previous: Option<String> =
        conn.query_row("SELECT scope FROM defender_connection WHERE id = 1", [], |r| r.get(0)).optional()?.flatten();
    let scope_changed = previous.as_deref() != Some(scope.as_str());
    let now = db::now();
    conn.execute(
        "INSERT INTO defender_connection (id, tenant_id, client_id, sealed, secret_hint, machines, images,
           subscriptions, scope, scope_confirmed_all, enabled, scope_changed_at, scope_changed_by, validated_at, status)
         VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?11, 'ok')
         ON CONFLICT(org_id, id) DO UPDATE SET tenant_id = excluded.tenant_id, client_id = excluded.client_id,
           sealed = excluded.sealed, secret_hint = excluded.secret_hint, machines = excluded.machines,
           images = excluded.images, subscriptions = excluded.subscriptions, scope = excluded.scope,
           scope_confirmed_all = excluded.scope_confirmed_all, enabled = excluded.enabled,
           scope_changed_at = CASE WHEN ?13 THEN excluded.scope_changed_at ELSE scope_changed_at END,
           scope_changed_by = CASE WHEN ?13 THEN excluded.scope_changed_by ELSE scope_changed_by END,
           validated_at = excluded.validated_at, status = 'ok'",
        params![
            s.tenant_id,
            s.client_id,
            secrets.seal(SECRET_CONTEXT, s.secret.as_bytes()),
            hint(&s.secret),
            s.machines,
            s.images,
            serde_json::to_string(&s.subscriptions)?,
            scope,
            s.scope_confirmed_all,
            s.enabled,
            now,
            user,
            scope_changed,
        ],
    )?;
    Ok(())
}

pub fn delete(conn: &Connection) -> Result<()> {
    conn.execute("DELETE FROM defender_connection", [])?;
    Ok(())
}

pub fn set_status(conn: &Connection, status: &str) -> Result<()> {
    conn.execute("UPDATE defender_connection SET status = ?1 WHERE id = 1", [status])?;
    Ok(())
}

/// What the administrator typed.
#[derive(Clone, Deserialize)]
pub struct Form {
    pub tenant_id: String,
    pub client_id: String,
    /// Empty: keep the stored secret.
    #[serde(default)]
    pub secret: String,
    #[serde(default)]
    pub machines: bool,
    #[serde(default)]
    pub images: bool,
    #[serde(default)]
    pub subscriptions: Vec<String>,
    #[serde(default)]
    pub scope: Scope,
    #[serde(default)]
    pub scope_confirmed_all: bool,
    #[serde(default = "yes")]
    pub enabled: bool,
}

fn yes() -> bool {
    true
}

fn is_guid(s: &str) -> bool {
    let parts: Vec<&str> = s.split('-').collect();
    parts.len() == 5
        && parts.iter().zip([8, 4, 4, 4, 12]).all(|(p, n)| p.len() == n && p.chars().all(|c| c.is_ascii_hexdigit()))
}

fn valid_tenant(s: &str) -> bool {
    is_guid(s)
        || ((4..=253).contains(&s.len())
            && s.contains('.')
            && s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-')))
}

/// Check the form; an empty secret keeps the stored one.
pub fn prepare(form: Form, stored: Option<Settings>) -> Result<Settings> {
    let tenant_id = form.tenant_id.trim().to_lowercase();
    if !valid_tenant(&tenant_id) {
        bail!("tenant invalide : identifiant (GUID) ou domaine, ex. contoso.onmicrosoft.com");
    }
    let client_id = form.client_id.trim().to_lowercase();
    if !is_guid(&client_id) {
        bail!("identifiant d'application invalide : un GUID est attendu");
    }
    let secret = match form.secret.trim() {
        "" => stored.map(|s| s.secret).context("secret client requis")?,
        s if s.len() > 1024 || s.chars().any(char::is_control) => bail!("secret client invalide"),
        s => s.to_owned(),
    };
    if !form.machines && !form.images {
        bail!("choisissez au moins une source : machines ou images");
    }
    let mut subscriptions: Vec<String> = Vec::new();
    for s in form.subscriptions {
        let s = s.trim().to_lowercase();
        if s.is_empty() || subscriptions.contains(&s) {
            continue;
        }
        if !is_guid(&s) {
            bail!("abonnement Azure invalide « {s} » : un GUID est attendu");
        }
        subscriptions.push(s);
    }
    if subscriptions.len() > MAX_LIST {
        bail!("au plus {MAX_LIST} abonnements");
    }
    if form.images && subscriptions.is_empty() {
        bail!("source images : choisissez au moins un abonnement Azure");
    }
    let scope = form.scope.clean()?;
    if form.machines && scope.is_empty() && !form.scope_confirmed_all {
        bail!("aucune règle de périmètre : confirmez l'import de tout le parc de machines");
    }
    Ok(Settings {
        tenant_id,
        client_id,
        secret,
        machines: form.machines,
        images: form.images,
        subscriptions,
        scope_confirmed_all: form.scope_confirmed_all && scope.is_empty(),
        scope,
        enabled: form.enabled,
    })
}

// ── HTTP ─────────────────────────────────────────────────────────────────

pub struct Token {
    pub access: String,
    pub roles: Vec<String>,
}

/// `roles` of an access token (JWT payload, not verified: only read to name
/// a missing permission; Microsoft enforces them anyway).
pub fn roles(access: &str) -> Vec<String> {
    let Some(payload) = access.split('.').nth(1) else { return Vec::new() };
    let Ok(bytes) = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(payload.trim_end_matches('=')) else {
        return Vec::new();
    };
    serde_json::from_slice::<Value>(&bytes)
        .ok()
        .and_then(|v| v.get("roles").and_then(Value::as_array).cloned())
        .map(|a| a.iter().filter_map(Value::as_str).map(str::to_owned).collect())
        .unwrap_or_default()
}

/// Message of an Entra ID refusal, from its `AADSTS` code.
pub fn login_error(body: &Value) -> anyhow::Error {
    let codes: Vec<i64> = body
        .get("error_codes")
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(Value::as_i64).collect())
        .unwrap_or_default();
    let has = |c: i64| codes.contains(&c);
    if has(7_000_222) {
        return anyhow::Error::new(SecretExpired);
    }
    let text = if has(7_000_215) {
        "secret refusé par Entra ID : vérifiez la valeur (pas l'identifiant) du secret".to_owned()
    } else if has(700_016) {
        "application inconnue dans ce tenant : vérifiez l'identifiant d'application et le tenant".to_owned()
    } else if has(90_002) || has(900_023) {
        "tenant inconnu d'Entra ID".to_owned()
    } else {
        let code = body.get("error").and_then(Value::as_str).unwrap_or("erreur");
        format!("Entra ID refuse la connexion ({code}, codes {codes:?})")
    };
    anyhow::anyhow!(text)
}

pub async fn token(http: &reqwest::Client, ep: &Endpoints, s: &Settings, audience: &str) -> Result<Token> {
    let url = format!("{}/{}/oauth2/v2.0/token", ep.login, s.tenant_id);
    let resp = http
        .post(&url)
        .form(&[
            ("grant_type", "client_credentials"),
            ("client_id", s.client_id.as_str()),
            ("client_secret", s.secret.as_str()),
            ("scope", audience),
        ])
        .send()
        .await
        .context("Entra ID injoignable (login.microsoftonline.com)")?;
    let status = resp.status();
    let body: Value = read_json(resp).await.unwrap_or(Value::Null);
    if !status.is_success() {
        return Err(login_error(&body));
    }
    let access = body.get("access_token").and_then(Value::as_str).context("réponse Entra ID sans jeton")?.to_owned();
    Ok(Token { roles: roles(&access), access })
}

async fn read_json(mut resp: reqwest::Response) -> Result<Value> {
    if resp.content_length().is_some_and(|n| n as usize > MAX_BODY) {
        bail!("réponse Microsoft trop volumineuse");
    }
    let mut body = Vec::new();
    while let Some(chunk) = resp.chunk().await.context("lecture de la réponse Microsoft")? {
        body.extend_from_slice(&chunk);
        if body.len() > MAX_BODY {
            bail!("réponse Microsoft trop volumineuse (plus de {} Mo)", MAX_BODY / 1024 / 1024);
        }
    }
    serde_json::from_slice(&body).context("réponse Microsoft illisible (JSON attendu)")
}

/// `Retry-After` in seconds, bounded.
fn retry_after(resp: &reqwest::Response) -> Duration {
    let secs = resp
        .headers()
        .get(reqwest::header::RETRY_AFTER)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim().parse::<u64>().ok())
        .unwrap_or(10);
    Duration::from_secs(secs.clamp(1, 60))
}

/// GET (or POST with `body`) with the bearer token; 429 and 503 waited out.
async fn call(http: &reqwest::Client, url: &str, token: &str, body: Option<&Value>, right: &str) -> Result<Value> {
    let host = url::Url::parse(url).ok().and_then(|u| u.host_str().map(str::to_owned)).unwrap_or_default();
    for attempt in 1..=ATTEMPTS {
        let request = match body {
            Some(b) => http.post(url).json(b),
            None => http.get(url),
        };
        let resp = request
            .bearer_auth(token)
            .timeout(REQUEST_TIMEOUT)
            .send()
            .await
            .with_context(|| format!("{host} injoignable"))?;
        let status = resp.status();
        if (status == reqwest::StatusCode::TOO_MANY_REQUESTS || status == reqwest::StatusCode::SERVICE_UNAVAILABLE)
            && attempt < ATTEMPTS
        {
            let wait = retry_after(&resp);
            tracing::info!(host = %host, attente_s = wait.as_secs(), "limite de débit Microsoft : nouvel essai");
            tokio::time::sleep(wait).await;
            continue;
        }
        if status == reqwest::StatusCode::FORBIDDEN {
            return Err(anyhow::Error::new(Forbidden(right.to_owned())));
        }
        if status == reqwest::StatusCode::UNAUTHORIZED {
            bail!("{host} refuse le jeton (401) : application ou consentement administrateur manquant");
        }
        if !status.is_success() {
            bail!("{host} répond {status}");
        }
        return read_json(resp).await;
    }
    bail!("{host} : limite de débit toujours atteinte après {ATTEMPTS} essais")
}

/// Every page of an OData list; `@odata.nextLink` must stay on `base`
/// (the token is never sent elsewhere).
async fn odata(
    http: &reqwest::Client,
    base: &str,
    first: String,
    token: &str,
    right: &str,
    max: usize,
) -> Result<Vec<Value>> {
    let mut url = first;
    let mut out = Vec::new();
    for _ in 0..MAX_PAGES {
        let page = call(http, &url, token, None, right).await?;
        if let Some(items) = page.get("value").and_then(Value::as_array) {
            out.extend(items.iter().cloned());
        }
        if out.len() > max {
            bail!("plus de {max} éléments : import arrêté, réduisez le périmètre");
        }
        match page.get("@odata.nextLink").and_then(Value::as_str) {
            Some(next) if next.starts_with(&format!("{base}/")) => url = next.to_owned(),
            Some(_) => bail!("lien de page suivante hors de {base} : refusé"),
            None => return Ok(out),
        }
    }
    bail!("plus de {MAX_PAGES} pages : import arrêté")
}

pub async fn machines(http: &reqwest::Client, ep: &Endpoints, token: &str) -> Result<Vec<Machine>> {
    let first = format!("{}/api/machines?$top=10000", ep.security);
    let values = odata(http, &ep.security, first, token, "Machine.Read.All", MAX_MACHINES).await?;
    Ok(values.iter().filter_map(parse_machine).collect())
}

pub async fn vm_rows(http: &reqwest::Client, ep: &Endpoints, token: &str) -> Result<Vec<VmRow>> {
    let first = format!("{}/api/machines/SoftwareVulnerabilitiesByMachine?pageSize={EXPORT_PAGE}", ep.security);
    let values = odata(http, &ep.security, first, token, "Vulnerability.Read.All", MAX_ROWS).await?;
    Ok(values.into_iter().filter_map(|v| serde_json::from_value(v).ok()).collect())
}

#[derive(Clone, Debug, Serialize)]
pub struct Subscription {
    pub id: String,
    pub name: String,
}

pub async fn subscriptions(http: &reqwest::Client, ep: &Endpoints, token: &str) -> Result<Vec<Subscription>> {
    let first = format!("{}/subscriptions?api-version=2022-12-01", ep.management);
    let values = odata(http, &ep.management, first, token, "Reader sur les abonnements", 10_000).await?;
    Ok(values
        .iter()
        .filter_map(|v| {
            Some(Subscription {
                id: text(v, "subscriptionId")?.to_lowercase(),
                name: text(v, "displayName").unwrap_or_default(),
            })
        })
        .collect())
}

pub async fn image_rows(http: &reqwest::Client, ep: &Endpoints, token: &str, subs: &[String]) -> Result<Vec<ImageRow>> {
    let url = format!("{}/providers/Microsoft.ResourceGraph/resources?api-version=2022-10-01", ep.management);
    let mut skip: Option<String> = None;
    let mut out = Vec::new();
    for _ in 0..MAX_PAGES * 10 {
        let mut options = json!({ "$top": 1000, "resultFormat": "objectArray" });
        if let Some(s) = &skip {
            options["$skipToken"] = json!(s);
        }
        let body = json!({ "subscriptions": subs, "query": images_query(), "options": options });
        let page = call(http, &url, token, Some(&body), "Reader sur les abonnements").await?;
        if let Some(rows) = page.get("data").and_then(Value::as_array) {
            out.extend(rows.iter().filter_map(parse_image_row));
        }
        if out.len() > MAX_ROWS {
            bail!("plus de {MAX_ROWS} vulnérabilités d'images : import arrêté");
        }
        match page.get("$skipToken").and_then(Value::as_str) {
            Some(s) if !s.is_empty() => skip = Some(s.to_owned()),
            _ => return Ok(out),
        }
    }
    bail!("Resource Graph : trop de pages, import arrêté")
}

// ── Test ─────────────────────────────────────────────────────────────────

#[derive(Clone, Debug, Default, Serialize)]
pub struct SourceTest {
    pub ok: bool,
    pub count: usize,
    pub missing: Vec<String>,
    pub error: Option<String>,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct TestReport {
    pub tenant: String,
    pub machines: Option<SourceTest>,
    pub images: Option<SourceTest>,
    pub subscriptions: Vec<Subscription>,
    /// Defender machines, for the scope preview.
    #[serde(skip)]
    pub fleet: Vec<Machine>,
}

fn failed(err: &anyhow::Error) -> SourceTest {
    let missing = err.downcast_ref::<Forbidden>().map(|f| vec![f.0.clone()]).unwrap_or_default();
    SourceTest { ok: false, count: 0, missing, error: Some(format!("{err:#}")) }
}

/// Entra ID accepts the application (a token for the first enabled source).
pub async fn check_login(http: &reqwest::Client, ep: &Endpoints, s: &Settings) -> Result<()> {
    let audience = if s.machines { DEFENDER_AUDIENCE } else { MANAGEMENT_AUDIENCE };
    token(http, ep, s, audience).await.map(|_| ())
}

/// Each enabled source on its own; `Err` only when Entra ID refuses the application.
pub async fn test(http: &reqwest::Client, ep: &Endpoints, s: &Settings) -> Result<TestReport> {
    let mut report = TestReport { tenant: s.tenant_id.clone(), ..Default::default() };
    if s.machines {
        let t = token(http, ep, s, DEFENDER_AUDIENCE).await?;
        let mut missing: Vec<String> =
            REQUIRED_ROLES.iter().filter(|r| !t.roles.iter().any(|x| x == *r)).map(|r| (*r).to_owned()).collect();
        let result = match machines(http, ep, &t.access).await {
            Ok(list) => {
                let count = list.len();
                report.fleet = list;
                // One row proves the vulnerability export is readable.
                let probe = format!("{}/api/machines/SoftwareVulnerabilitiesByMachine?pageSize=1", ep.security);
                match call(http, &probe, &t.access, None, "Vulnerability.Read.All").await {
                    Ok(_) => SourceTest { ok: true, count, ..Default::default() },
                    Err(err) => SourceTest { count, ..failed(&err) },
                }
            }
            Err(err) => failed(&err),
        };
        for m in result.missing.iter() {
            if !missing.contains(m) {
                missing.push(m.clone());
            }
        }
        report.machines = Some(SourceTest { ok: result.ok && missing.is_empty(), missing, ..result });
    }
    if s.images {
        let t = token(http, ep, s, MANAGEMENT_AUDIENCE).await?;
        report.images = Some(match subscriptions(http, ep, &t.access).await {
            Ok(list) => {
                let missing: Vec<String> = s
                    .subscriptions
                    .iter()
                    .filter(|id| !list.iter().any(|l| &l.id == *id))
                    .map(|id| format!("Reader sur l'abonnement {id}"))
                    .collect();
                let count = list.len();
                report.subscriptions = list;
                if count == 0 {
                    SourceTest { missing: vec!["Reader sur au moins un abonnement".into()], ..Default::default() }
                } else {
                    SourceTest { ok: missing.is_empty(), count, missing, error: None }
                }
            }
            Err(err) => failed(&err),
        });
    }
    Ok(report)
}

// ── Scope preview ────────────────────────────────────────────────────────

#[derive(Clone, Debug, Default, Serialize)]
pub struct Preview {
    pub total: usize,
    pub kept: usize,
    pub sample: Vec<String>,
    /// Values seen in the fleet, to help writing rules.
    pub groups: Vec<String>,
    pub tags: Vec<String>,
    pub os: Vec<String>,
}

pub fn preview(fleet: &[Machine], scope: &Scope) -> Preview {
    let kept: Vec<&Machine> = fleet.iter().filter(|m| scope.keeps(m)).collect();
    let set = |f: &dyn Fn(&Machine) -> Vec<String>| -> Vec<String> {
        fleet.iter().flat_map(f).collect::<BTreeSet<_>>().into_iter().take(MAX_LIST).collect()
    };
    Preview {
        total: fleet.len(),
        kept: kept.len(),
        sample: kept.iter().take(15).map(|m| m.name.clone()).collect(),
        groups: set(&|m| m.rbac_group.clone().into_iter().collect()),
        tags: set(&|m| m.tags.clone()),
        os: set(&|m| m.os_platform.clone().into_iter().collect()),
    }
}

/// The fleet as last read, for a preview without calling Microsoft.
pub fn known_machines(conn: &Connection) -> Result<Vec<Machine>> {
    let mut stmt = conn.prepare(
        "SELECT id, name, os_platform, os_version, kind, rbac_group, tags, last_seen FROM defender_machines ORDER BY name",
    )?;
    let rows = stmt
        .query_map([], |r| {
            Ok(Machine {
                id: r.get(0)?,
                name: r.get(1)?,
                os_platform: r.get(2)?,
                os_version: r.get(3)?,
                kind: r.get(4)?,
                rbac_group: r.get(5)?,
                tags: json_list(r.get(6)?),
                last_seen: r.get(7)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

// ── Storage of a sync ────────────────────────────────────────────────────

/// What one source brought back.
pub enum Fetched {
    Machines { fleet: Vec<Machine>, rows: Vec<VmRow> },
    Images(Vec<ImageRow>),
}

impl Fetched {
    pub fn source(&self) -> &'static str {
        match self {
            Fetched::Machines { .. } => VM,
            Fetched::Images(_) => CLOUD,
        }
    }
}

fn source_name(source: &str) -> &'static str {
    if source == VM { "machines" } else { "images" }
}

/// Scan the findings go to: the latest success scan, unless it is a
/// Defender-only one (or there is none): then a new `defender` scan, so the
/// differential compares two syncs.
pub fn target_scan(conn: &Connection) -> Result<i64> {
    let current: Option<(i64, Option<String>)> = conn
        .query_row(
            "SELECT id, scope FROM scans WHERE status = 'success' ORDER BY started_at DESC, id DESC LIMIT 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    match current {
        Some((id, scope)) if scope.as_deref() != Some("defender") => Ok(id),
        _ => {
            let now = db::now();
            conn.execute(
                "INSERT INTO scans (status, started_at, finished_at, credentials, scope, findings_count, cve_count)
                 VALUES ('success', ?1, ?1, 'defender', 'defender', 0, 0)",
                [now],
            )?;
            Ok(conn.last_insert_rowid()?)
        }
    }
}

/// Store the fleet as read, with whether each machine is in the review scope.
pub fn remember_fleet(conn: &Connection, fleet: &[Machine], scope: &Scope) -> Result<()> {
    let now = db::now();
    for m in fleet {
        conn.execute(
            "INSERT INTO defender_machines (id, name, os_platform, os_version, kind, rbac_group, tags,
               last_seen, in_scope, seen_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
             ON CONFLICT(org_id, id) DO UPDATE SET name = excluded.name, os_platform = excluded.os_platform,
               os_version = excluded.os_version, kind = excluded.kind, rbac_group = excluded.rbac_group,
               tags = excluded.tags, last_seen = excluded.last_seen, in_scope = excluded.in_scope,
               seen_at = excluded.seen_at",
            params![
                m.id,
                m.name,
                m.os_platform,
                m.os_version,
                m.kind,
                m.rbac_group,
                serde_json::to_string(&m.tags)?,
                m.last_seen,
                scope.keeps(m),
                now,
            ],
        )?;
    }
    Ok(())
}

/// Remove the findings of `source` from a scan (merged Inspector rows lose the mark).
fn clear_source(conn: &Connection, scan_id: i64, source: &str) -> Result<()> {
    conn.execute("DELETE FROM findings WHERE scan_id = ?1 AND sources = ?2", params![scan_id, source])?;
    if source == CLOUD {
        conn.execute(
            "UPDATE findings SET sources = NULL, read_at = NULL WHERE scan_id = ?1 AND sources = ?2",
            params![scan_id, MERGED],
        )?;
    }
    Ok(())
}

struct NewFinding<'a> {
    cve: &'a str,
    severity: &'a str,
    title: Option<String>,
    exploit: bool,
    fix: bool,
    repository: Option<String>,
    hash: Option<&'a str>,
    tags: Option<String>,
    resource: String,
    finding: String,
    source: &'a str,
    machine: Option<&'a str>,
}

fn insert_finding(conn: &Connection, scan_id: i64, f: &NewFinding, read_at: &str) -> Result<i64> {
    conn.execute(
        "INSERT INTO findings (scan_id, cve, severity, status, title, exploit_available, fix_available,
           repository_name, image_hash, image_tags, resource_arn, finding_arn, sources, machine_id, read_at)
         VALUES (?1, ?2, ?3, 'ACTIVE', ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)
         ON CONFLICT(scan_id, resource_arn, cve) DO NOTHING",
        params![
            scan_id,
            f.cve,
            f.severity,
            f.title,
            if f.exploit { "YES" } else { "NO" },
            if f.fix { "YES" } else { "NO" },
            f.repository,
            f.hash,
            f.tags,
            f.resource,
            f.finding,
            f.source,
            f.machine,
            read_at,
        ],
    )?;
    Ok(conn.query_row(
        "SELECT id FROM findings WHERE scan_id = ?1 AND resource_arn = ?2 AND cve = ?3",
        params![scan_id, f.resource, f.cve],
        |r| r.get(0),
    )?)
}

fn insert_package(
    conn: &Connection,
    finding: i64,
    name: Option<&str>,
    version: Option<&str>,
    manager: &str,
    path: Option<&str>,
    fixed: Option<&str>,
) -> Result<()> {
    conn.execute(
        "INSERT INTO finding_packages (finding_id, name, version, package_manager, file_path, fixed_in_version)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![finding, name, version, manager, path, fixed],
    )?;
    Ok(())
}

/// Defender's CVSS of each CVE, as a score source (worst seen).
fn store_scores(conn: &Connection, scores: &BTreeMap<String, f64>, now: &str) -> Result<()> {
    for (cve, cvss) in scores {
        conn.execute(
            "INSERT INTO cve_scores (cve, source, cvss, cvss_version, fetched_at) VALUES (?1, ?2, ?3, '3', ?4)
             ON CONFLICT(cve, source) DO UPDATE SET cvss = excluded.cvss, fetched_at = excluded.fetched_at",
            params![cve, crate::scores::DEFENDER, cvss, now],
        )?;
    }
    Ok(())
}

fn keep_worst(scores: &mut BTreeMap<String, f64>, cve: &str, cvss: Option<f64>) {
    if let Some(v) = cvss.filter(|v| v.is_finite() && (0.0..=10.0).contains(v)) {
        let e = scores.entry(cve.to_owned()).or_insert(v);
        if v > *e {
            *e = v;
        }
    }
}

/// Write what a source brought into the scan; returns (findings, "kept/total").
pub fn apply(conn: &mut Connection, scan_id: i64, fetched: &Fetched, scope: &Scope) -> Result<(i64, Option<String>)> {
    let now = db::now();
    let tx = conn.transaction()?;
    clear_source(&tx, scan_id, fetched.source())?;
    let mut scores = BTreeMap::new();
    let mut count = 0i64;
    let machines_label = match fetched {
        Fetched::Machines { fleet, rows } => {
            let kept: HashMap<&str, &Machine> =
                fleet.iter().filter(|m| scope.keeps(m)).map(|m| (m.id.as_str(), m)).collect();
            remember_fleet(&tx, fleet, scope)?;
            // One finding per (machine, CVE), one package per software.
            let mut groups: BTreeMap<(&str, &str), Vec<&VmRow>> = BTreeMap::new();
            for r in rows {
                if let (Some(device), Some(cve)) = (r.device_id.as_deref(), r.cve_id.as_deref())
                    && kept.contains_key(device)
                {
                    groups.entry((device, cve)).or_default().push(r);
                }
            }
            for ((device, cve), list) in groups {
                let worst = list
                    .iter()
                    .map(|r| severity(r.vulnerability_severity_level.as_deref()))
                    .max_by_key(|s| crate::queries::sev_rank(s))
                    .unwrap_or_else(|| "UNTRIAGED".into());
                let software = list[0].software_name.clone().unwrap_or_default();
                let id = insert_finding(
                    &tx,
                    scan_id,
                    &NewFinding {
                        cve,
                        severity: &worst,
                        title: Some(format!("{cve} - {software}")),
                        exploit: list.iter().any(|r| r.exploit()),
                        fix: list.iter().any(|r| {
                            r.security_update_available == Some(true) || r.recommended_security_update.is_some()
                        }),
                        repository: None,
                        hash: None,
                        tags: None,
                        resource: format!("defender:machine:{device}"),
                        finding: format!("defender:{device}:{cve}"),
                        source: VM,
                        machine: Some(device),
                    },
                    &now,
                )?;
                for r in &list {
                    keep_worst(&mut scores, cve, r.cvss_score);
                    let name = match (&r.software_vendor, &r.software_name) {
                        (Some(v), Some(n)) if !n.starts_with(v.as_str()) => Some(format!("{v} {n}")),
                        (_, n) => n.clone(),
                    };
                    insert_package(
                        &tx,
                        id,
                        name.as_deref(),
                        r.software_version.as_deref(),
                        "DEFENDER",
                        r.disk_paths.as_ref().and_then(|p| p.first()).map(String::as_str),
                        r.recommended_security_update.as_deref(),
                    )?;
                }
                count += 1;
            }
            Some(format!("{}/{}", kept.len(), fleet.len()))
        }
        Fetched::Images(rows) => {
            let mut groups: BTreeMap<(&str, &str), Vec<&ImageRow>> = BTreeMap::new();
            for r in rows {
                groups.entry((r.digest.as_str(), r.cve.as_str())).or_default().push(r);
            }
            for ((digest, cve), list) in groups {
                for r in &list {
                    keep_worst(&mut scores, cve, r.cvss);
                }
                // Already seen by Inspector on the same image: one line, two sources.
                let merged = tx.execute(
                    "UPDATE findings SET sources = ?1, read_at = ?2
                      WHERE scan_id = ?3 AND image_hash = ?4 AND cve = ?5 AND sources IS NULL",
                    params![MERGED, now, scan_id, digest, cve],
                )?;
                if merged > 0 {
                    count += 1;
                    continue;
                }
                let first = list[0];
                let worst = list.iter().map(|r| r.severity.clone()).max_by_key(|s| crate::queries::sev_rank(s));
                let repository = first.repository_name();
                let id = insert_finding(
                    &tx,
                    scan_id,
                    &NewFinding {
                        cve,
                        severity: worst.as_deref().unwrap_or("UNTRIAGED"),
                        title: first
                            .title
                            .clone()
                            .or_else(|| Some(format!("{cve} - {}", first.package.clone().unwrap_or_default()))),
                        exploit: list.iter().any(|r| r.exploit),
                        fix: list.iter().any(|r| r.fixed.is_some()),
                        resource: format!("defender:image:{repository}@{digest}"),
                        finding: format!("defender:{repository}@{digest}:{cve}"),
                        repository: Some(repository),
                        hash: Some(digest),
                        tags: Some(serde_json::to_string(&first.tags)?),
                        source: CLOUD,
                        machine: None,
                    },
                    &now,
                )?;
                let mut seen = BTreeSet::new();
                for r in &list {
                    if seen.insert((r.package.clone(), r.version.clone())) {
                        insert_package(
                            &tx,
                            id,
                            r.package.as_deref(),
                            r.version.as_deref(),
                            "DEFENDER",
                            None,
                            r.fixed.as_deref(),
                        )?;
                    }
                }
                count += 1;
            }
            None
        }
    };
    store_scores(&tx, &scores, &now)?;
    recount(&tx, scan_id)?;
    tx.commit()?;
    Ok((count, machines_label))
}

/// A failed source keeps its previous findings: copy them from the latest
/// other scan that has some, unless the scan already holds them.
pub fn carry_over(conn: &mut Connection, scan_id: i64, source: &str) -> Result<i64> {
    let tx = conn.transaction()?;
    let present: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM findings WHERE scan_id = ?1 AND sources IN (?2, ?3))",
        params![scan_id, source, if source == CLOUD { MERGED } else { source }],
        |r| r.get(0),
    )?;
    if present {
        return Ok(0);
    }
    let previous: Option<i64> = tx.query_row(
        "SELECT MAX(scan_id) FROM findings WHERE scan_id <> ?1 AND sources IN (?2, ?3)",
        params![scan_id, source, if source == CLOUD { MERGED } else { source }],
        |r| r.get(0),
    )?;
    let Some(previous) = previous else { return Ok(0) };
    let ids: Vec<i64> = {
        let mut stmt = tx.prepare("SELECT id FROM findings WHERE scan_id = ?1 AND sources = ?2")?;
        stmt.query_map(params![previous, source], |r| r.get(0))?.collect::<Result<_, _>>()?
    };
    for old in &ids {
        let new: Option<i64> = tx
            .query_row(
                "INSERT INTO findings (scan_id, cve, severity, status, title, description, exploit_available,
               fix_available, inspector_score, epss_score, repository_name, image_hash, image_tags, in_use_count,
               last_in_use_at, resource_arn, finding_arn, lambda_functions, sources, machine_id, read_at)
             SELECT ?1, cve, severity, status, title, description, exploit_available, fix_available,
               inspector_score, epss_score, repository_name, image_hash, image_tags, in_use_count, last_in_use_at,
               resource_arn, finding_arn, lambda_functions, sources, machine_id, read_at
               FROM findings WHERE id = ?2
             ON CONFLICT DO NOTHING RETURNING id",
                params![scan_id, old],
                |r| r.get(0),
            )
            .optional()?;
        let Some(new) = new else { continue };
        tx.execute(
            "INSERT INTO finding_packages (finding_id, name, version, package_manager, file_path, fixed_in_version,
               source_layer_hash, remediation)
             SELECT ?1, name, version, package_manager, file_path, fixed_in_version, source_layer_hash, remediation
               FROM finding_packages WHERE finding_id = ?2",
            params![new, old],
        )?;
    }
    if source == CLOUD {
        // Inspector rows Defender had also seen keep the mark and its date.
        tx.execute(
            "UPDATE findings SET sources = ?1,
                    read_at = (SELECT p.read_at FROM findings p WHERE p.scan_id = ?2 AND p.sources = ?1
                                AND p.image_hash = findings.image_hash AND p.cve = findings.cve)
              WHERE scan_id = ?3 AND sources IS NULL AND EXISTS (
                    SELECT 1 FROM findings p WHERE p.scan_id = ?2 AND p.sources = ?1
                       AND p.image_hash = findings.image_hash AND p.cve = findings.cve)",
            params![MERGED, previous, scan_id],
        )?;
    }
    recount(&tx, scan_id)?;
    tx.commit()?;
    Ok(ids.len() as i64)
}

fn recount(conn: &Connection, scan_id: i64) -> Result<()> {
    conn.execute(
        "UPDATE scans SET findings_count = (SELECT COUNT(*) FROM findings WHERE scan_id = ?1),
                          cve_count = (SELECT COUNT(DISTINCT cve) FROM findings WHERE scan_id = ?1)
          WHERE id = ?1",
        [scan_id],
    )?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn journal(
    conn: &Connection,
    source: &str,
    scan_id: i64,
    trigger: &str,
    started: &str,
    result: &str,
    items: i64,
    machines: Option<&str>,
    error: Option<&str>,
) -> Result<()> {
    conn.execute(
        "INSERT INTO defender_syncs (source, scan_id, trigger, started_at, finished_at, result, items, machines, error)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        params![source_name(source), scan_id, trigger, started, db::now(), result, items, machines, error],
    )?;
    conn.execute(
        "DELETE FROM defender_syncs WHERE id NOT IN (SELECT id FROM defender_syncs ORDER BY id DESC LIMIT ?1)",
        [KEEP_SYNCS],
    )?;
    Ok(())
}

// ── Sync ─────────────────────────────────────────────────────────────────

static SYNC_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[derive(Debug, PartialEq, Eq)]
pub enum Start {
    Started,
    Busy,
    Disabled,
    Missing,
}

/// Start a sync in the background (`trigger`: `manual` or `scan`).
pub async fn start(state: &AppState, trigger: &'static str) -> Result<Start> {
    if !state.config.defender {
        return Ok(Start::Disabled);
    }
    let secrets = state.secrets.clone();
    let Some(settings) = db::run(&state.pool, move |conn| load(conn, &secrets)).await? else {
        return Ok(Start::Missing);
    };
    if !settings.enabled {
        return Ok(Start::Disabled);
    }
    let Ok(guard) = SYNC_LOCK.try_lock() else { return Ok(Start::Busy) };
    drop(guard);
    let state = state.clone();
    crate::tenant::spawn(async move {
        if let Err(err) = sync(&state, &settings, trigger).await {
            tracing::warn!(error = %format!("{err:#}"), "synchronisation Microsoft Defender en échec");
        }
    });
    Ok(Start::Started)
}

pub async fn sync(state: &AppState, s: &Settings, trigger: &'static str) -> Result<()> {
    let Ok(_guard) = SYNC_LOCK.try_lock() else {
        tracing::info!("synchronisation Defender déjà en cours");
        return Ok(());
    };
    let ep = Endpoints::new(state.config.defender_endpoint.as_deref());
    let scan_id = db::run(&state.pool, |conn| target_scan(conn)).await?;
    tracing::info!(scan_id, trigger, "synchronisation Microsoft Defender démarrée");
    let mut expired = false;
    let mut sources: Vec<&'static str> = Vec::new();
    if s.machines {
        sources.push(VM);
    }
    if s.images {
        sources.push(CLOUD);
    }
    for source in sources {
        let started = db::now();
        let fetched: Result<Fetched> = async {
            if source == VM {
                let t = token(&state.http, &ep, s, DEFENDER_AUDIENCE).await?;
                let fleet = machines(&state.http, &ep, &t.access).await?;
                let rows = vm_rows(&state.http, &ep, &t.access).await?;
                Ok(Fetched::Machines { fleet, rows })
            } else {
                let t = token(&state.http, &ep, s, MANAGEMENT_AUDIENCE).await?;
                Ok(Fetched::Images(image_rows(&state.http, &ep, &t.access, &s.subscriptions).await?))
            }
        }
        .await;
        let scope = s.scope.clone();
        match fetched {
            Ok(fetched) => {
                let at = started.clone();
                let done = db::run(&state.pool, move |conn| {
                    let (items, machines) = apply(conn, scan_id, &fetched, &scope)?;
                    journal(conn, source, scan_id, trigger, &at, "success", items, machines.as_deref(), None)?;
                    Ok((items, machines))
                })
                .await;
                match done {
                    Ok((items, machines)) => {
                        tracing::info!(scan_id, source, constats = items, machines = ?machines, "source Defender importée")
                    }
                    Err(err) => {
                        let message = format!("écriture impossible : {err:#}");
                        tracing::warn!(scan_id, source, error = %message, "source Defender non écrite");
                        db::run(&state.pool, move |conn| {
                            let kept = carry_over(conn, scan_id, source)?;
                            journal(conn, source, scan_id, trigger, &started, "failed", kept, None, Some(&message))
                        })
                        .await?;
                    }
                }
            }
            Err(err) => {
                expired |= err.downcast_ref::<SecretExpired>().is_some();
                let message: String = format!("{err:#}").chars().take(500).collect();
                tracing::warn!(scan_id, source, error = %message, "source Defender en échec");
                db::run(&state.pool, move |conn| {
                    let kept = carry_over(conn, scan_id, source)?;
                    journal(conn, source, scan_id, trigger, &started, "failed", kept, None, Some(&message))
                })
                .await?;
                if expired {
                    break;
                }
            }
        }
    }
    let status = if expired { "secret_expired" } else { "ok" };
    db::run(&state.pool, move |conn| set_status(conn, status)).await?;
    Ok(())
}

/// Called when a scan ends: sync unless disabled, unconfigured or waiting for a new secret.
pub async fn after_scan(state: &AppState) {
    if !state.config.defender {
        return;
    }
    let secrets = state.secrets.clone();
    let loaded = db::run(&state.pool, move |conn| {
        let status: Option<String> = conn
            .query_row("SELECT status FROM defender_connection WHERE id = 1", [], |r| r.get(0))
            .optional()?
            .flatten();
        Ok((load(conn, &secrets)?, status))
    })
    .await;
    match loaded {
        Ok((Some(settings), status)) if settings.enabled && status.as_deref() != Some("secret_expired") => {
            if let Err(err) = sync(state, &settings, "scan").await {
                tracing::warn!(error = %format!("{err:#}"), "synchronisation Defender après scan en échec");
            }
        }
        Ok((Some(_), Some(status))) if status == "secret_expired" => {
            tracing::warn!("synchronisation Defender suspendue : secret à renouveler");
        }
        Ok(_) => {}
        Err(err) => tracing::warn!(error = %format!("{err:#}"), "configuration Defender illisible"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn machine(id: &str, name: &str, os: &str, group: &str, tags: &[&str]) -> Machine {
        Machine {
            id: id.into(),
            name: name.into(),
            os_platform: Some(os.into()),
            os_version: None,
            kind: kind_of(Some(os)).into(),
            rbac_group: Some(group.into()),
            tags: tags.iter().map(|t| (*t).into()).collect(),
            last_seen: None,
        }
    }

    fn fleet() -> Vec<Machine> {
        let mut out = Vec::new();
        for i in 0..4 {
            out.push(machine(
                &format!("p{i}"),
                &format!("srv-prod-0{i}"),
                "WindowsServer2022",
                "Serveurs-Prod",
                &["prod"],
            ));
        }
        out.push(machine("t1", "srv-test-01", "Ubuntu", "Serveurs-Prod", &["test"]));
        out.push(machine("t2", "srv-test-02", "Linux", "Serveurs-Test", &[]));
        for i in 0..4 {
            out.push(machine(&format!("w{i}"), &format!("pc-{i}"), "Windows11", "Postes", &["prod"]));
        }
        out
    }

    #[test]
    fn globs() {
        assert!(glob("srv-*", "SRV-prod-01"));
        assert!(glob("pc-?", "pc-3"));
        assert!(!glob("pc-?", "pc-33"));
        assert!(glob("*", "x"));
        assert!(!glob("srv", "srv-1"));
    }

    #[test]
    fn kinds_follow_the_platform() {
        assert_eq!(kind_of(Some("WindowsServer2019")), "server");
        assert_eq!(kind_of(Some("Windows11")), "workstation");
        assert_eq!(kind_of(Some("macOS")), "workstation");
        assert_eq!(kind_of(Some("RedHatEnterpriseLinux")), "server");
    }

    #[test]
    fn scope_combines_and_or_with_exclusions() {
        let fleet = fleet();
        let servers_prod = Scope { kinds: vec!["server".into()], tags: vec!["prod".into()], ..Default::default() };
        assert_eq!(preview(&fleet, &servers_prod).kept, 4);
        assert_eq!(preview(&fleet, &servers_prod).total, 10);
        let group =
            Scope { groups: vec!["serveurs-prod".into()], exclude: vec!["srv-test-01".into()], ..Default::default() };
        let kept: Vec<_> = fleet.iter().filter(|m| group.keeps(m)).map(|m| m.name.as_str()).collect();
        assert_eq!(kept, ["srv-prod-00", "srv-prod-01", "srv-prod-02", "srv-prod-03"]);
        // OR inside a criterion; inclusion over the criteria.
        let two = Scope {
            groups: vec!["Serveurs-Prod".into(), "Serveurs-Test".into()],
            include: vec!["pc-2".into()],
            ..Default::default()
        };
        assert_eq!(preview(&fleet, &two).kept, 7);
        // Inclusions only: just them.
        let only = Scope { include: vec!["pc-*".into()], ..Default::default() };
        assert_eq!(preview(&fleet, &only).kept, 4);
        // No rule: everything.
        assert_eq!(preview(&fleet, &Scope::default()).kept, 10);
        let os = Scope { os: vec!["linux".into(), "ubuntu".into()], ..Default::default() };
        assert_eq!(preview(&fleet, &os).kept, 2);
    }

    #[test]
    fn scope_is_cleaned() {
        let s = Scope { kinds: vec![" Server ".into(), "server".into()], tags: vec!["".into()], ..Default::default() }
            .clean()
            .unwrap();
        assert_eq!(s.kinds, ["server"]);
        assert!(s.tags.is_empty());
        assert!(Scope { kinds: vec!["laptop".into()], ..Default::default() }.clean().is_err());
    }

    fn form() -> Form {
        Form {
            tenant_id: "Contoso.onmicrosoft.com".into(),
            client_id: "11111111-2222-3333-4444-555555555555".into(),
            secret: "s3cr3t~value".into(),
            machines: true,
            images: false,
            subscriptions: vec![],
            scope: Scope::default(),
            scope_confirmed_all: false,
            enabled: true,
        }
    }

    #[test]
    fn prepare_checks_the_form() {
        let err = prepare(form(), None).err().unwrap().to_string();
        assert!(err.contains("tout le parc"), "{err}");
        let ok = prepare(Form { scope_confirmed_all: true, ..form() }, None).unwrap();
        assert_eq!(ok.tenant_id, "contoso.onmicrosoft.com");
        assert!(prepare(Form { client_id: "nope".into(), ..form() }, None).is_err());
        assert!(prepare(Form { images: true, scope_confirmed_all: true, ..form() }, None).is_err());
        // Empty secret keeps the stored one.
        let kept = prepare(Form { secret: String::new(), scope_confirmed_all: true, ..form() }, Some(ok)).unwrap();
        assert_eq!(kept.secret, "s3cr3t~value");
        assert_eq!(hint(&kept.secret), "…alue");
    }

    #[test]
    fn roles_are_read_from_the_token() {
        let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(r#"{"roles":["Machine.Read.All"]}"#);
        assert_eq!(roles(&format!("h.{payload}.s")), ["Machine.Read.All"]);
        assert!(roles("garbage").is_empty());
    }

    #[test]
    fn entra_errors_are_named() {
        let expired = login_error(&json!({ "error": "invalid_client", "error_codes": [7000222] }));
        assert!(expired.downcast_ref::<SecretExpired>().is_some());
        let wrong = login_error(&json!({ "error": "invalid_client", "error_codes": [7000215] }));
        assert!(wrong.to_string().contains("secret refusé"));
    }

    #[test]
    fn export_and_graph_rows_parse() {
        let vm: VmRow = serde_json::from_value(json!({
            "DeviceId": "abc", "DeviceName": "srv-01", "CveId": "CVE-2024-1", "SoftwareVendor": "openssl",
            "SoftwareName": "openssl", "SoftwareVersion": "3.0.2", "VulnerabilitySeverityLevel": "High",
            "CvssScore": 7.5, "ExploitabilityLevel": "ExploitIsPublic", "RecommendedSecurityUpdate": "3.0.14",
            "DiskPaths": ["/usr/lib/libssl.so.3"], "Unknown": 1
        }))
        .unwrap();
        assert!(vm.exploit());
        assert_eq!(severity(vm.vulnerability_severity_level.as_deref()), "HIGH");
        let row = parse_image_row(&json!({
            "id": "/subscriptions/x/providers/Microsoft.Security/assessments/c0b7cfc6-3172-465a-b378-53c7ff2cc0d5/subAssessments/y",
            "properties": {
                "id": "CVE-2024-2", "displayName": "CVE-2024-2", "status": { "code": "Unhealthy", "severity": "Medium" },
                "additionalData": {
                    "artifactDetails": { "registryHost": "acme.azurecr.io", "repositoryName": "shop/api",
                                         "digest": "sha256:aa", "tags": ["1.0"] },
                    "softwareDetails": { "packageName": "zlib", "version": "1.2.11", "fixedVersion": "1.2.13" },
                    "vulnerabilityDetails": { "cveId": "CVE-2024-2", "severity": "High",
                        "cvss": { "3.0": { "base": 8.1 } },
                        "exploitabilityAssessment": { "exploitStepsPublished": true } }
                }
            }
        }))
        .unwrap();
        assert_eq!(row.repository_name(), "acme.azurecr.io/shop/api");
        assert_eq!((row.severity.as_str(), row.cvss, row.exploit), ("HIGH", Some(8.1), true));
        assert!(parse_image_row(&json!({ "properties": {} })).is_none());
    }

    fn seed_inspector(conn: &Connection) -> i64 {
        conn.execute(
            "INSERT INTO scans (status, started_at, finished_at, scope) VALUES ('success', '2026-10-01T00:00:00Z', '2026-10-01T00:00:00Z', 'in_use')",
            [],
        )
        .unwrap();
        let scan = conn.last_insert_rowid().unwrap();
        conn.execute(
            "INSERT INTO findings (scan_id, cve, severity, status, repository_name, image_hash, resource_arn)
             VALUES (?1, 'CVE-2024-2', 'MEDIUM', 'ACTIVE', 'shop/api', 'sha256:aa', 'arn:img')",
            [scan],
        )
        .unwrap();
        scan
    }

    fn image(cve: &str, digest: &str) -> ImageRow {
        ImageRow {
            registry: Some("123.dkr.ecr.eu-west-3.amazonaws.com".into()),
            repository: "shop/api".into(),
            digest: digest.into(),
            cve: cve.into(),
            severity: "HIGH".into(),
            package: Some("zlib".into()),
            ecr: true,
            ..Default::default()
        }
    }

    #[test]
    fn syncs_merge_with_inspector_and_survive_a_failure() {
        let pool = db::test_pool();
        let mut conn = pool.get().unwrap();
        let scan = seed_inspector(&conn);
        assert_eq!(target_scan(&conn).unwrap(), scan);
        let fleet = fleet();
        let rows = vec![
            VmRow {
                device_id: Some("p0".into()),
                cve_id: Some("CVE-2024-1".into()),
                software_name: Some("openssl".into()),
                vulnerability_severity_level: Some("Critical".into()),
                cvss_score: Some(9.1),
                ..Default::default()
            },
            VmRow {
                device_id: Some("p0".into()),
                cve_id: Some("CVE-2024-1".into()),
                software_name: Some("libssl".into()),
                ..Default::default()
            },
            // Out of scope: a workstation.
            VmRow { device_id: Some("w0".into()), cve_id: Some("CVE-2024-9".into()), ..Default::default() },
        ];
        let scope = Scope { kinds: vec!["server".into()], ..Default::default() };
        let (n, label) = apply(&mut conn, scan, &Fetched::Machines { fleet, rows }, &scope).unwrap();
        assert_eq!((n, label.as_deref()), (1, Some("6/10")));
        let packages: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM finding_packages p JOIN findings f ON f.id = p.finding_id WHERE f.machine_id = 'p0'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(packages, 2);
        let cvss: f64 = conn
            .query_row("SELECT cvss FROM cve_scores WHERE cve = 'CVE-2024-1' AND source = 'defender'", [], |r| r.get(0))
            .unwrap();
        assert_eq!(cvss, 9.1);

        // Same image and CVE as Inspector: merged; another CVE: a Defender line.
        let images = Fetched::Images(vec![image("CVE-2024-2", "sha256:aa"), image("CVE-2024-3", "sha256:aa")]);
        assert_eq!(apply(&mut conn, scan, &images, &scope).unwrap().0, 2);
        let lines: Vec<(String, Option<String>)> = {
            let mut stmt =
                conn.prepare("SELECT cve, sources FROM findings WHERE image_hash = 'sha256:aa' ORDER BY cve").unwrap();
            stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?))).unwrap().map(Result::unwrap).collect()
        };
        assert_eq!(lines, [("CVE-2024-2".into(), Some(MERGED.into())), ("CVE-2024-3".into(), Some(CLOUD.into()))]);
        // A second sync replaces, never duplicates.
        apply(&mut conn, scan, &images, &scope).unwrap();
        let total: i64 =
            conn.query_row("SELECT COUNT(*) FROM findings WHERE scan_id = ?1", [scan], |r| r.get(0)).unwrap();
        assert_eq!(total, 3);

        // A new Inspector scan, Defender images down: previous findings carried over.
        conn.execute(
            "INSERT INTO scans (status, started_at, finished_at, scope) VALUES ('success', '2026-10-02T00:00:00Z', '2026-10-02T00:00:00Z', 'in_use')",
            [],
        )
        .unwrap();
        let next = conn.last_insert_rowid().unwrap();
        conn.execute(
            "INSERT INTO findings (scan_id, cve, severity, status, repository_name, image_hash, resource_arn)
             VALUES (?1, 'CVE-2024-2', 'MEDIUM', 'ACTIVE', 'shop/api', 'sha256:aa', 'arn:img')",
            [next],
        )
        .unwrap();
        assert_eq!(carry_over(&mut conn, next, CLOUD).unwrap(), 1);
        assert_eq!(carry_over(&mut conn, next, CLOUD).unwrap(), 0, "already there");
        let merged: Option<String> = conn
            .query_row("SELECT sources FROM findings WHERE scan_id = ?1 AND cve = 'CVE-2024-2'", [next], |r| r.get(0))
            .unwrap();
        assert_eq!(merged.as_deref(), Some(MERGED));
        assert_eq!(carry_over(&mut conn, next, VM).unwrap(), 1);
        let read_at: Option<String> = conn
            .query_row("SELECT read_at FROM findings WHERE scan_id = ?1 AND machine_id = 'p0'", [next], |r| r.get(0))
            .unwrap();
        assert!(read_at.is_some());
    }

    #[test]
    fn defender_only_syncs_get_their_own_scans() {
        let pool = db::test_pool();
        let conn = pool.get().unwrap();
        let first = target_scan(&conn).unwrap();
        let second = target_scan(&conn).unwrap();
        assert_ne!(first, second);
        let scope: String = conn.query_row("SELECT scope FROM scans WHERE id = ?1", [second], |r| r.get(0)).unwrap();
        assert_eq!(scope, "defender");
    }
}
