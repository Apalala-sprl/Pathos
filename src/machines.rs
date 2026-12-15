//! Machines of an organisation (spec 021): discovered on private networks
//! or declared by hand (Internet machines only by hand), their access
//! account, OS, packages, vulnerabilities and containers.

use anyhow::{Result, bail};
use serde::Serialize;

use crate::crypto::SecretBox;
use crate::db::{sql::Connection, sql::OptionalExtension, sql::params};

const ACCOUNT_SECRET: &str = "machine-account";

#[derive(Clone, Debug, Serialize)]
pub struct Machine {
    pub id: i64,
    pub name: String,
    pub address: String,
    pub network: String,
    pub description: String,
    pub origin: String,
    pub ports: String,
    pub os_family: Option<String>,
    pub os_name: Option<String>,
    pub os_version: Option<String>,
    pub account: Option<String>,
    pub account_id: Option<i64>,
    pub ssh_port: i64,
    pub host_key: Option<String>,
    pub scanned_at: Option<String>,
    pub scan_status: Option<String>,
    pub scan_error: Option<String>,
    pub scanner: Option<String>,
    pub packages: i64,
    pub vulns: i64,
    pub critical: i64,
    pub containers: i64,
}

const SELECT: &str = "SELECT m.id, m.name, m.address, m.network, m.description, m.origin, m.ports, m.os_family, m.os_name,
        m.os_version, a.name, m.account_id, m.ssh_port, m.host_key, m.scanned_at, m.scan_status, m.scan_error, m.scanner,
        (SELECT COUNT(*) FROM machine_packages p WHERE p.machine_id = m.id),
        (SELECT COUNT(*) FROM machine_vulns v WHERE v.machine_id = m.id),
        (SELECT COUNT(*) FROM machine_vulns v WHERE v.machine_id = m.id AND upper(v.severity) = 'CRITICAL'),
        (SELECT COUNT(*) FROM machine_containers c WHERE c.machine_id = m.id)
   FROM machines m LEFT JOIN access_accounts a ON a.id = m.account_id";

fn row(r: &crate::db::sql::Row<'_>) -> crate::db::sql::Result<Machine> {
    Ok(Machine {
        id: r.get(0)?,
        name: r.get(1)?,
        address: r.get(2)?,
        network: r.get(3)?,
        description: r.get(4)?,
        origin: r.get(5)?,
        ports: r.get(6)?,
        os_family: r.get(7)?,
        os_name: r.get(8)?,
        os_version: r.get(9)?,
        account: r.get(10)?,
        account_id: r.get(11)?,
        ssh_port: r.get(12)?,
        host_key: r.get(13)?,
        scanned_at: r.get(14)?,
        scan_status: r.get(15)?,
        scan_error: r.get(16)?,
        scanner: r.get(17)?,
        packages: r.get(18)?,
        vulns: r.get(19)?,
        critical: r.get(20)?,
        containers: r.get(21)?,
    })
}

pub fn list(conn: &Connection) -> Result<Vec<Machine>> {
    let mut stmt = conn.prepare(&format!("{SELECT} ORDER BY m.network, m.name, m.address"))?;
    Ok(stmt.query_map([], row)?.collect::<Result<_, _>>()?)
}

pub fn get(conn: &Connection, id: i64) -> Result<Option<Machine>> {
    Ok(conn.query_row(&format!("{SELECT} WHERE m.id = ?1"), [id], row).optional()?)
}

fn valid_address(address: &str) -> Result<()> {
    let ok = !address.is_empty()
        && address.len() <= 253
        && address.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':'));
    if !ok {
        bail!("adresse : IP ou nom DNS");
    }
    Ok(())
}

/// Declare a machine by hand; a public address is an Internet machine.
pub fn add(conn: &Connection, name: &str, address: &str, description: &str) -> Result<i64> {
    let (name, address) = (name.trim(), address.trim());
    valid_address(address)?;
    if name.is_empty() || name.chars().count() > 120 {
        bail!("nom : 1 à 120 caractères");
    }
    let network = match address.parse::<std::net::Ipv4Addr>() {
        Ok(ip) if crate::discovery::is_private(ip) => "local",
        Ok(_) => "internet",
        // A name: where it resolves to is unknown here, the user said where it is.
        Err(_) => {
            if address.ends_with(".local") || address.ends_with(".lan") || !address.contains('.') {
                "local"
            } else {
                "internet"
            }
        }
    };
    let id = conn
        .query_row(
            "INSERT INTO machines (name, address, network, description, origin) VALUES (?1, ?2, ?3, ?4, 'manual')
             ON CONFLICT (org_id, address) DO NOTHING RETURNING id",
            params![name, address, network, description.trim()],
            |r| r.get::<_, i64>(0),
        )
        .optional()?;
    id.ok_or_else(|| anyhow::anyhow!("une machine a déjà l'adresse {address}"))
}

pub fn update(
    conn: &Connection,
    id: i64,
    name: &str,
    description: &str,
    account: Option<i64>,
    ssh_port: i64,
) -> Result<()> {
    if name.trim().is_empty() || !(1..=65535).contains(&ssh_port) {
        bail!("nom requis, port SSH 1 à 65535");
    }
    if let Some(a) = account {
        let exists: bool =
            conn.query_row("SELECT EXISTS (SELECT FROM access_accounts WHERE id = ?1)", [a], |r| r.get(0))?;
        if !exists {
            bail!("compte d'accès inconnu");
        }
    }
    // Another account or port: the next connection pins the host key again.
    conn.execute(
        "UPDATE machines SET name = ?2, description = ?3,
           host_key = CASE WHEN account_id IS DISTINCT FROM ?4 OR ssh_port <> ?5 THEN NULL ELSE host_key END,
           account_id = ?4, ssh_port = ?5 WHERE id = ?1",
        params![id, name.trim(), description.trim(), account, ssh_port],
    )?;
    Ok(())
}

pub fn remove(conn: &Connection, id: i64) -> Result<()> {
    conn.execute("DELETE FROM machines WHERE id = ?1", [id])?;
    Ok(())
}

/// Forget the pinned host key (after a legitimate reinstallation).
pub fn forget_host_key(conn: &Connection, id: i64) -> Result<()> {
    conn.execute("UPDATE machines SET host_key = NULL WHERE id = ?1", [id])?;
    Ok(())
}

/// Store a sweep's results: new addresses become machines, known ones get
/// their ports and discovery date refreshed (their name is kept).
pub fn record_discovery(conn: &Connection, found: &[crate::discovery::Found]) -> Result<(usize, usize)> {
    let (mut added, mut seen) = (0, 0);
    let now = crate::db::now();
    for f in found {
        let ports = f.ports.iter().map(u16::to_string).collect::<Vec<_>>().join(",");
        let address = f.ip.to_string();
        let name = f.name.clone().unwrap_or_else(|| address.clone());
        let inserted = conn
            .query_row(
                "INSERT INTO machines (name, address, network, origin, ports, discovered_at) VALUES (?1, ?2, 'local', 'scan', ?3, ?4)
                 ON CONFLICT (org_id, address) DO UPDATE SET ports = excluded.ports, discovered_at = excluded.discovered_at
                 RETURNING (xmax = 0)",
                params![name, address, ports, now],
                |r| r.get::<_, bool>(0),
            )?;
        if inserted { added += 1 } else { seen += 1 }
    }
    Ok((added, seen))
}

// ── Access accounts ──────────────────────────────────────────────────────

#[derive(Clone, Debug, Serialize)]
pub struct Account {
    pub id: i64,
    pub name: String,
    pub username: String,
    pub kind: String,
    pub public_key: Option<String>,
    pub machines: i64,
}

pub fn accounts(conn: &Connection) -> Result<Vec<Account>> {
    let mut stmt = conn.prepare(
        "SELECT a.id, a.name, a.username, a.kind, a.public_key, (SELECT COUNT(*) FROM machines m WHERE m.account_id = a.id)
           FROM access_accounts a ORDER BY a.name",
    )?;
    let rows = stmt.query_map([], |r| {
        Ok(Account {
            id: r.get(0)?,
            name: r.get(1)?,
            username: r.get(2)?,
            kind: r.get(3)?,
            public_key: r.get(4)?,
            machines: r.get(5)?,
        })
    })?;
    Ok(rows.collect::<Result<_, _>>()?)
}

/// What an account authenticates with.
pub enum Credential {
    Password(String),
    /// OpenSSH private key.
    Key(String),
}

/// Create an account. `Key` with an empty value generates an Ed25519 key
/// pair; the public key is returned, to install in `authorized_keys`.
pub fn add_account(
    conn: &Connection,
    secrets: &SecretBox,
    name: &str,
    username: &str,
    credential: Credential,
) -> Result<Option<String>> {
    let (name, username) = (name.trim(), username.trim());
    if name.is_empty() || name.chars().count() > 80 || username.is_empty() || username.len() > 64 {
        bail!("nom (1 à 80) et utilisateur (1 à 64) requis");
    }
    let (kind, secret, public) = match credential {
        Credential::Password(p) if !p.is_empty() => ("password", p, None),
        Credential::Password(_) => bail!("mot de passe vide"),
        Credential::Key(pem) if pem.trim().is_empty() => {
            let (private, public) = crate::ssh::generate_key(&format!("pathos-{name}"))?;
            ("key", private, Some(public))
        }
        Credential::Key(pem) => {
            let public = crate::ssh::public_of(&pem)?;
            ("key", pem, Some(public))
        }
    };
    let n = conn.execute(
        "INSERT INTO access_accounts (name, username, kind, secret, public_key, created_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6)
         ON CONFLICT (org_id, name) DO NOTHING",
        params![name, username, kind, secrets.seal(ACCOUNT_SECRET, secret.as_bytes()), public, crate::db::now()],
    )?;
    if n == 0 {
        bail!("un compte « {name} » existe déjà");
    }
    Ok(public)
}

pub fn remove_account(conn: &Connection, id: i64) -> Result<()> {
    conn.execute("DELETE FROM access_accounts WHERE id = ?1", [id])?;
    Ok(())
}

/// Username and credential of an account, opened for a connection.
pub fn credential(conn: &Connection, secrets: &SecretBox, id: i64) -> Result<(String, Credential)> {
    let (username, kind, sealed): (String, String, String) = conn
        .query_row("SELECT username, kind, secret FROM access_accounts WHERE id = ?1", [id], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })
        .optional()?
        .ok_or_else(|| anyhow::anyhow!("compte d'accès inconnu"))?;
    let secret = String::from_utf8(secrets.open(ACCOUNT_SECRET, &sealed)?)?;
    Ok((username, if kind == "key" { Credential::Key(secret) } else { Credential::Password(secret) }))
}

// ── Scan of a machine ────────────────────────────────────────────────────

/// What a scan found, stored at once.
struct Scanned {
    host_key: String,
    os: crate::ssh::Os,
    packages: Vec<(String, String, Option<String>)>,
    containers: Vec<(String, String, String, String)>,
    vulns: Vec<(crate::ssh::Vuln, Option<String>, &'static str)>,
    scanner: &'static str,
}

const SHORT: std::time::Duration = std::time::Duration::from_secs(60);
const LONG: std::time::Duration = std::time::Duration::from_secs(900);

async fn collect(state: &crate::state::AppState, m: &Machine, user: &str, cred: &Credential) -> Result<Scanned> {
    let port = u16::try_from(m.ssh_port).unwrap_or(22);
    let session = crate::ssh::connect(&m.address, port, user, cred, m.host_key.as_deref()).await?;
    let host_key = session.host_key.clone();
    let (_, os_release) = session.run("cat /etc/os-release 2>/dev/null", SHORT).await?;
    let (code, mut uname) = session.run("uname -sr 2>/dev/null", SHORT).await?;
    if code != 0 || uname.trim().is_empty() {
        // Windows through OpenSSH: `ver` in cmd.
        uname = session.run("cmd /c ver", SHORT).await.map(|r| r.1).unwrap_or_default();
    }
    let os = crate::ssh::parse_os(&os_release, &uname);
    let ecosystem = crate::ssh::ecosystem(&os);
    let mut packages = Vec::new();
    let mut containers = Vec::new();
    let mut vulns = Vec::new();
    let mut scanner = "aucun";
    if os.family != "windows" {
        let (_, listed) = session.run(crate::ssh::PACKAGES, SHORT).await?;
        packages = crate::ssh::parse_packages(&listed).into_iter().map(|(n, v)| (n, v, ecosystem.clone())).collect();
        let (code, ps) =
            session.run("docker ps --format '{{.ID}}\t{{.Names}}\t{{.Image}}\t{{.State}}' 2>/dev/null", SHORT).await?;
        if code == 0 {
            containers = crate::ssh::parse_containers(&ps);
        }
        // A scanner installed on the machine is preferred (spec 021, clarification 1).
        let (has_trivy, _) = session.run("command -v trivy >/dev/null 2>&1", SHORT).await?;
        if has_trivy == 0 {
            let (code, report) =
                session.run("trivy rootfs --quiet --format json --scanners vuln / 2>/dev/null", LONG).await?;
            if code == 0 {
                vulns = crate::ssh::parse_trivy(&report)?
                    .into_iter()
                    .map(|v| {
                        let cve = v.id.starts_with("CVE-").then(|| v.id.clone());
                        (v, cve, "trivy")
                    })
                    .collect();
                scanner = "trivy";
            }
        }
    }
    session.close().await;
    if scanner == "aucun" && ecosystem.is_some() && !packages.is_empty() && state.config.advisory_lookup {
        let components: Vec<crate::providers::Component> = packages
            .iter()
            .map(|(n, v, e)| crate::providers::Component {
                name: n.clone(),
                version: v.clone(),
                ecosystem: e.clone().unwrap_or_default(),
                ..Default::default()
            })
            .collect();
        for chunk in components.chunks(crate::providers::MAX_COMPONENTS) {
            let (matches, _) = crate::providers::check(state, chunk.to_vec()).await?;
            for m in matches {
                for a in m.advisories {
                    let cve = a.cve().map(str::to_owned);
                    vulns.push((
                        crate::ssh::Vuln {
                            id: a.id.clone(),
                            package: m.component.name.clone(),
                            version: m.component.version.clone(),
                            severity: a.severity.clone(),
                            fixed: a.fixed.first().cloned(),
                            summary: a.summary.clone(),
                        },
                        cve,
                        "osv",
                    ));
                }
            }
        }
        scanner = "sources";
    }
    Ok(Scanned { host_key, os, packages, containers, vulns, scanner })
}

/// Scan one machine now: connection (host key pinned), OS, packages,
/// containers, vulnerabilities. The outcome is stored on the machine.
pub async fn scan(state: &crate::state::AppState, id: i64) -> Result<()> {
    let secrets = state.secrets.clone();
    let loaded = crate::db::run(&state.pool, move |conn| {
        let Some(m) = get(conn, id)? else { bail!("machine inconnue") };
        let Some(account) = m.account_id else { bail!("aucun compte d'accès pour cette machine") };
        let (user, cred) = credential(conn, &secrets, account)?;
        Ok((m, user, cred))
    })
    .await?;
    let (m, user, cred) = loaded;
    crate::db::run(&state.pool, move |conn| {
        conn.execute("UPDATE machines SET scan_status = 'running', scan_error = NULL WHERE id = ?1", [id])?;
        Ok(())
    })
    .await?;
    let outcome = collect(state, &m, &user, &cred).await;
    let now = crate::db::now();
    crate::db::run(&state.pool, move |conn| {
        match outcome {
            Err(err) => {
                conn.execute(
                    "UPDATE machines SET scan_status = 'failed', scan_error = ?2, scanned_at = ?3 WHERE id = ?1",
                    params![id, format!("{err:#}"), now],
                )?;
            }
            Ok(s) => {
                let tx = conn.transaction()?;
                tx.execute(
                    "UPDATE machines SET scan_status = 'success', scan_error = NULL, scanned_at = ?2, scanner = ?3,
                       os_family = ?4, os_name = ?5, os_version = ?6, host_key = COALESCE(host_key, ?7) WHERE id = ?1",
                    params![id, now, s.scanner, s.os.family, s.os.name, s.os.version, s.host_key],
                )?;
                for table in ["machine_packages", "machine_vulns", "machine_containers"] {
                    tx.execute(&format!("DELETE FROM {table} WHERE machine_id = ?1"), [id])?;
                }
                for (name, version, eco) in &s.packages {
                    tx.execute(
                        "INSERT INTO machine_packages (machine_id, name, version, ecosystem) VALUES (?1, ?2, ?3, ?4)",
                        params![id, name, version, eco],
                    )?;
                }
                for (v, cve, source) in &s.vulns {
                    tx.execute(
                        "INSERT INTO machine_vulns (machine_id, vuln_id, cve, package, version, severity, fixed, summary, source)
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                        params![id, v.id, cve, v.package, v.version, v.severity, v.fixed, v.summary, source],
                    )?;
                }
                for (cid, name, image, st) in &s.containers {
                    tx.execute(
                        "INSERT INTO machine_containers (machine_id, container_id, name, image, state) VALUES (?1, ?2, ?3, ?4, ?5)",
                        params![id, cid, name, image, st],
                    )?;
                }
                tx.commit()?;
            }
        }
        Ok(())
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db;

    #[test]
    fn machines_and_discovery() {
        let pool = db::test_pool();
        let conn = pool.get().unwrap();
        let web = add(&conn, "Site public", "203.0.113.10", "vitrine").unwrap();
        let nas = add(&conn, "NAS", "192.168.1.20", "").unwrap();
        assert!(add(&conn, "Doublon", "192.168.1.20", "").is_err());
        assert!(add(&conn, "Mauvais", "a b", "").is_err());
        let found = vec![
            crate::discovery::Found {
                ip: "192.168.1.20".parse().unwrap(),
                ports: vec![22, 445],
                name: Some("nas.lan".into()),
            },
            crate::discovery::Found { ip: "192.168.1.30".parse().unwrap(), ports: vec![3389], name: None },
        ];
        assert_eq!(record_discovery(&conn, &found).unwrap(), (1, 1));
        let all = list(&conn).unwrap();
        let get = |id: i64| all.iter().find(|m| m.id == id).unwrap();
        assert_eq!(get(web).network, "internet");
        assert_eq!((get(nas).name.as_str(), get(nas).ports.as_str()), ("NAS", "22,445"), "nom gardé, ports relevés");
        assert!(all.iter().any(|m| m.address == "192.168.1.30" && m.origin == "scan" && m.name == "192.168.1.30"));
    }

    #[test]
    fn accounts_are_sealed() {
        let pool = db::test_pool();
        let conn = pool.get().unwrap();
        let secrets = SecretBox::from_key([5; 32]);
        add_account(&conn, &secrets, "admin linux", "root", Credential::Password("s3cret-mot".into())).unwrap();
        let public =
            add_account(&conn, &secrets, "clé pathos", "pathos", Credential::Key(String::new())).unwrap().unwrap();
        assert!(public.starts_with("ssh-ed25519 "));
        let stored: String =
            conn.query_row("SELECT secret FROM access_accounts WHERE name = 'admin linux'", [], |r| r.get(0)).unwrap();
        assert!(!stored.contains("s3cret"));
        let id: i64 =
            conn.query_row("SELECT id FROM access_accounts WHERE name = 'clé pathos'", [], |r| r.get(0)).unwrap();
        match credential(&conn, &secrets, id).unwrap() {
            (user, Credential::Key(pem)) => assert!(user == "pathos" && pem.contains("OPENSSH PRIVATE KEY")),
            _ => panic!("clé attendue"),
        }
        let m = add(&conn, "srv", "10.0.0.4", "").unwrap();
        update(&conn, m, "srv", "", Some(id), 22).unwrap();
        assert!(update(&conn, m, "srv", "", Some(9999), 22).is_err());
        assert_eq!(accounts(&conn).unwrap().iter().find(|a| a.id == id).unwrap().machines, 1);
    }
}
