//! Machines pages and API (spec 021): list and discovery, hierarchical
//! table Machine › Container › Image (› SBOM), Mermaid architecture
//! diagram, access accounts, scans. Spec 027 (FR-018, FR-032): effective
//! importance and exposure of each machine and container, their origin and
//! applications, the « Surcharger » / « Valeurs propres » button and the cap
//! an exposure entered on the machine puts on its containers.

use std::collections::BTreeMap;

use askama::Template;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};
use serde::Deserialize;
use serde_json::json;

use crate::applications_pages::{Editable, Rights, editable};
use crate::auth::CurrentUser;
use crate::context::{Graph, Key, Level};
use crate::db;
use crate::machines::{self, Account, Credential, Machine};
use crate::state::AppState;
use crate::views::{AppError, Layout, PageResult, layout, render};

pub struct ContainerView {
    pub name: String,
    pub image: String,
    pub state: String,
    /// SBOM of the image's repository, if the CI sent one (spec 019).
    pub sbom: Option<i64>,
    pub class: Classification,
}

/// Effective values of an element as the machine pages show them (027 FR-018).
#[derive(Default)]
pub struct Classification {
    /// `importance 9 · Internet`
    pub values: String,
    /// « héritée de Portail client », « plafonnée par la machine srv-12 »…
    pub origin: String,
    /// Names of the applications that reach it, comma-separated; empty: none.
    pub applications: String,
    pub edit: Editable,
}

fn classification(graph: &Graph, level: Level, key: &str, rights: Rights) -> Classification {
    let e = graph.resolve(level, key);
    let (values, origin) = graph.describe(&e);
    let applications: Vec<String> =
        graph.applications_of(level, key).into_iter().map(|id| graph.application_name(id)).collect();
    Classification {
        values,
        origin,
        applications: applications.join(", "),
        edit: editable(graph, level, key, rights, &e),
    }
}

pub struct MachineView {
    pub m: Machine,
    pub containers: Vec<ContainerView>,
    pub class: Classification,
}

#[derive(Template)]
#[template(path = "machines.html")]
pub struct MachinesPage {
    pub layout: Layout,
    pub local: Vec<MachineView>,
    pub internet: Vec<MachineView>,
    pub accounts: Vec<Account>,
    pub diagram: String,
    pub server_network: String,
    pub can_write: bool,
}

/// Mermaid label: plain text only (no quotes, brackets or markup).
fn label(text: &str) -> String {
    text.chars()
        .map(|c| if c.is_alphanumeric() || " ._-:/@".contains(c) { c } else { ' ' })
        .take(60)
        .collect::<String>()
        .trim()
        .to_owned()
}

/// `graph LR` of networks › machines › containers › images (an image on
/// several machines is drawn once).
pub fn mermaid(views: &[MachineView]) -> String {
    let mut out = String::from("graph LR\n");
    let mut images: BTreeMap<String, usize> = BTreeMap::new();
    for (network, title) in [("local", "Réseau local"), ("internet", "Internet")] {
        let here: Vec<&MachineView> = views.iter().filter(|v| v.m.network == network).collect();
        if here.is_empty() {
            continue;
        }
        out.push_str(&format!("  subgraph {network}[\"{title}\"]\n"));
        for v in &here {
            let os = v.m.os_name.as_deref().map(label).unwrap_or_default();
            out.push_str(&format!(
                "    m{}[\"{}<br/>{}<br/>{}\"]\n",
                v.m.id,
                label(&v.m.name),
                label(&v.m.address),
                os
            ));
        }
        out.push_str("  end\n");
    }
    for v in views {
        for (i, c) in v.containers.iter().enumerate() {
            let repo = crate::context::repository(&c.image).to_owned();
            let next = images.len();
            let img = *images.entry(repo.clone()).or_insert(next);
            out.push_str(&format!("  m{} --> c{}_{}([\"{}\"])\n", v.m.id, v.m.id, i, label(&c.name)));
            out.push_str(&format!("  c{}_{} --> i{}[(\"{}\")]\n", v.m.id, i, img, label(&repo)));
            if c.sbom.is_some() {
                out.push_str(&format!("  i{img}:::sbom\n"));
            }
        }
    }
    out.push_str("  classDef sbom stroke-width:3px\n");
    out
}

async fn views(state: &AppState, rights: Rights) -> Result<(Vec<MachineView>, Vec<Account>, Graph), AppError> {
    Ok(db::run(&state.pool, move |conn| {
        let list = machines::list(conn)?;
        let mut stmt =
            conn.prepare("SELECT machine_id, name, image, state FROM machine_containers ORDER BY machine_id, name")?;
        let rows: Vec<(i64, String, String, String)> =
            stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?.collect::<Result<_, _>>()?;
        let mut stmt = conn.prepare("SELECT asset, id FROM sboms WHERE current = 1 AND kind = 'image'")?;
        let sboms: BTreeMap<String, i64> =
            stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))?.collect::<Result<_, _>>()?;
        let graph = crate::risk::graph(conn)?.0;
        let views = list
            .into_iter()
            .map(|m| {
                let containers = rows
                    .iter()
                    .filter(|r| r.0 == m.id)
                    .map(|r| {
                        let key = Key::SshContainer { machine: m.id, name: r.1.clone() }.to_string();
                        ContainerView {
                            name: r.1.clone(),
                            image: r.2.clone(),
                            state: r.3.clone(),
                            sbom: sboms.get(crate::context::repository(&r.2)).copied(),
                            class: classification(&graph, Level::Container, &key, rights),
                        }
                    })
                    .collect();
                let class = classification(&graph, Level::Machine, &Key::SshMachine(m.id).to_string(), rights);
                MachineView { m, containers, class }
            })
            .collect();
        Ok((views, machines::accounts(conn)?, graph))
    })
    .await?)
}

pub async fn page(State(state): State<AppState>, Extension(user): Extension<CurrentUser>) -> PageResult {
    let (all, accounts, _) = views(&state, Rights::of(&user)).await?;
    let diagram = mermaid(&all);
    let (local, internet): (Vec<MachineView>, Vec<MachineView>) = all.into_iter().partition(|v| v.m.network == "local");
    render(&MachinesPage {
        layout: layout(&state, &user, "Machines", "machines").await?,
        local,
        internet,
        accounts,
        diagram,
        server_network: crate::discovery::server_network().map(|(n, p)| format!("{n}/{p}")).unwrap_or_default(),
        can_write: user.access.can(crate::tenant::Domain::Machines, crate::tenant::WRITE),
    })
}

pub struct VulnView {
    pub id: String,
    pub cve: Option<String>,
    pub package: String,
    pub version: String,
    pub severity: String,
    pub fixed: String,
    pub summary: String,
    pub source: String,
}

#[derive(Template)]
#[template(path = "machine.html")]
pub struct MachinePage {
    pub layout: Layout,
    pub m: Machine,
    pub containers: Vec<ContainerView>,
    pub vulns: Vec<VulnView>,
    pub accounts: Vec<Account>,
    pub can_write: bool,
    pub class: Classification,
    /// The exposure entered on the machine caps its containers (FR-032); empty: none entered.
    pub cap: String,
}

impl MachinePage {
    pub fn is_account(&self, id: &i64) -> bool {
        self.m.account_id == Some(*id)
    }
}

pub async fn detail(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(id): Path<i64>,
) -> PageResult {
    let (all, accounts, graph) = views(&state, Rights::of(&user)).await?;
    let Some(view) = all.into_iter().find(|v| v.m.id == id) else {
        return Ok((StatusCode::NOT_FOUND, "machine introuvable").into_response());
    };
    let cap = graph
        .entered(Level::Machine, &Key::SshMachine(id).to_string())
        .exposure
        .map(|e| e.label().to_owned())
        .unwrap_or_default();
    let vulns = db::run(&state.pool, move |conn| {
        let mut stmt = conn.prepare(
            "SELECT vuln_id, cve, package, version, COALESCE(severity, ''), COALESCE(fixed, ''), COALESCE(summary, ''), source
               FROM machine_vulns WHERE machine_id = ?1
              ORDER BY CASE upper(severity) WHEN 'CRITICAL' THEN 0 WHEN 'HIGH' THEN 1 WHEN 'MEDIUM' THEN 2 WHEN 'LOW' THEN 3 ELSE 4 END,
                       package, vuln_id LIMIT 5000",
        )?;
        let rows = stmt.query_map([id], |r| {
            Ok(VulnView {
                id: r.get(0)?,
                cve: r.get(1)?,
                package: r.get(2)?,
                version: r.get(3)?,
                severity: r.get(4)?,
                fixed: r.get(5)?,
                summary: r.get(6)?,
                source: r.get(7)?,
            })
        })?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    })
    .await?;
    render(&MachinePage {
        layout: layout(&state, &user, &view.m.name, "machines").await?,
        m: view.m,
        containers: view.containers,
        class: view.class,
        cap,
        vulns,
        accounts,
        can_write: user.access.can(crate::tenant::Domain::Machines, crate::tenant::WRITE),
    })
}

fn outcome<T: serde::Serialize>(result: anyhow::Result<T>, status: StatusCode) -> Response {
    match result {
        Ok(v) => (status, Json(json!({ "ok": true, "result": v }))).into_response(),
        Err(err) => (StatusCode::UNPROCESSABLE_ENTITY, Json(json!({ "error": format!("{err:#}") }))).into_response(),
    }
}

#[derive(Deserialize)]
pub struct DiscoverBody {
    #[serde(default)]
    range: String,
}

/// Sweep a private range (the server's network when empty).
pub async fn api_discover(State(state): State<AppState>, Json(body): Json<DiscoverBody>) -> Result<Response, AppError> {
    let (network, prefix) = match crate::discovery::parse_range(&body.range) {
        Ok(r) => r,
        Err(err) => return Ok(outcome::<()>(Err(err), StatusCode::OK)),
    };
    let found = crate::discovery::sweep(network, prefix).await;
    let count = found.len();
    let recorded = db::run(&state.pool, move |conn| machines::record_discovery(conn, &found)).await?;
    tracing::info!(range = %format!("{network}/{prefix}"), found = count, "découverte réseau");
    Ok(outcome(
        Ok(json!({ "range": format!("{network}/{prefix}"), "found": count, "added": recorded.0, "known": recorded.1 })),
        StatusCode::OK,
    ))
}

#[derive(Deserialize)]
pub struct NewMachine {
    name: String,
    address: String,
    #[serde(default)]
    description: String,
}

pub async fn api_add(State(state): State<AppState>, Json(b): Json<NewMachine>) -> Result<Response, AppError> {
    let r = db::run(&state.pool, move |conn| Ok(machines::add(conn, &b.name, &b.address, &b.description))).await?;
    Ok(outcome(r, StatusCode::CREATED))
}

#[derive(Deserialize)]
pub struct MachineChange {
    name: String,
    #[serde(default)]
    description: String,
    #[serde(default)]
    account: Option<i64>,
    #[serde(default = "ssh_port")]
    ssh_port: i64,
}

fn ssh_port() -> i64 {
    22
}

pub async fn api_update(
    State(state): State<AppState>,
    Path(id): Path<i64>,
    Json(b): Json<MachineChange>,
) -> Result<Response, AppError> {
    let r = db::run(&state.pool, move |conn| {
        Ok(machines::update(conn, id, &b.name, &b.description, b.account, b.ssh_port))
    })
    .await?;
    Ok(outcome(r, StatusCode::OK))
}

pub async fn api_delete(State(state): State<AppState>, Path(id): Path<i64>) -> Result<Response, AppError> {
    let r = db::run(&state.pool, move |conn| Ok(machines::remove(conn, id))).await?;
    Ok(outcome(r, StatusCode::OK))
}

pub async fn api_forget_key(State(state): State<AppState>, Path(id): Path<i64>) -> Result<Response, AppError> {
    let r = db::run(&state.pool, move |conn| Ok(machines::forget_host_key(conn, id))).await?;
    Ok(outcome(r, StatusCode::OK))
}

/// Scan in the background; the page shows the state.
pub async fn api_scan(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(id): Path<i64>,
) -> Response {
    let st = state.clone();
    tracing::info!(user = %user.name, machine = id, "scan de machine lancé");
    crate::tenant::spawn(async move {
        if let Err(err) = machines::scan(&st, id).await {
            tracing::warn!(machine = id, error = %format!("{err:#}"), "scan de machine en échec");
        }
    });
    (StatusCode::ACCEPTED, Json(json!({ "started": true }))).into_response()
}

#[derive(Deserialize)]
pub struct NewAccount {
    name: String,
    username: String,
    /// `password`, `generate` or `import`.
    kind: String,
    #[serde(default)]
    secret: String,
}

pub async fn api_add_account(State(state): State<AppState>, Json(b): Json<NewAccount>) -> Result<Response, AppError> {
    let secrets = state.secrets.clone();
    let r = db::run(&state.pool, move |conn| {
        let credential = match b.kind.as_str() {
            "password" => Credential::Password(b.secret),
            "generate" => Credential::Key(String::new()),
            "import" if !b.secret.trim().is_empty() => Credential::Key(b.secret),
            _ => return Ok(Err(anyhow::anyhow!("type de compte : password, generate ou import (avec la clé)"))),
        };
        Ok(machines::add_account(conn, &secrets, &b.name, &b.username, credential))
    })
    .await?;
    Ok(outcome(r.map(|public| json!({ "public_key": public })), StatusCode::CREATED))
}

pub async fn api_delete_account(State(state): State<AppState>, Path(id): Path<i64>) -> Result<Response, AppError> {
    let r = db::run(&state.pool, move |conn| Ok(machines::remove_account(conn, id))).await?;
    Ok(outcome(r, StatusCode::OK))
}

/// Scheduled scans: every machine of the organisation with an account.
pub async fn scan_all(state: &AppState) {
    let ids: Vec<i64> = db::run(&state.pool, |conn| {
        let mut stmt = conn.prepare("SELECT id FROM machines WHERE account_id IS NOT NULL ORDER BY id")?;
        Ok(stmt.query_map([], |r| r.get(0))?.collect::<Result<Vec<i64>, _>>()?)
    })
    .await
    .unwrap_or_default();
    for id in ids {
        if let Err(err) = machines::scan(state, id).await {
            tracing::warn!(machine = id, error = %format!("{err:#}"), "scan planifié de machine en échec");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn diagram_and_repositories() {
        let m = |id: i64, name: &str, network: &str| Machine {
            id,
            name: name.into(),
            address: format!("10.0.0.{id}"),
            network: network.into(),
            description: String::new(),
            origin: "manual".into(),
            ports: String::new(),
            os_family: None,
            os_name: Some("Debian GNU/Linux 12 \"bookworm\"".into()),
            os_version: None,
            account: None,
            account_id: None,
            ssh_port: 22,
            host_key: None,
            scanned_at: None,
            scan_status: None,
            scan_error: None,
            scanner: None,
            packages: 0,
            vulns: 0,
            critical: 0,
            containers: 0,
        };
        let c = |n: &str, img: &str| ContainerView {
            name: n.into(),
            image: img.into(),
            state: "running".into(),
            sbom: None,
            class: Classification::default(),
        };
        let views = vec![
            MachineView {
                m: m(1, "srv-a", "local"),
                containers: vec![c("web", "acme/api:1.0")],
                class: Classification::default(),
            },
            MachineView {
                m: m(2, "srv-b", "local"),
                containers: vec![c("web2", "acme/api:1.1")],
                class: Classification::default(),
            },
        ];
        let d = mermaid(&views);
        assert!(d.starts_with("graph LR"));
        assert_eq!(d.matches("i0[(").count(), 2, "même image, un seul nœud");
        assert!(!d.contains("\\\"bookworm"), "guillemets retirés des libellés");
        assert!(!d.contains("Internet"));
    }
}
