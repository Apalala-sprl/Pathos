//! Organisation of the work in progress (spec 016). The authentication
//! middleware runs each request inside `scope(org, …)`; background work
//! started from it inherits the organisation through `spawn`. `db::run`
//! puts it on the connection (`pathos.org`), where row-level security limits
//! every query to that organisation: without one, no business row is visible.

use std::future::Future;

/// The organisation every installation has, holding the data of before 016.
pub const DEFAULT_ORG: i64 = 1;

tokio::task_local! {
    static ORG: i64;
}

thread_local! {
    /// Organisation of the blocking work `db::run` is doing on this thread.
    static BLOCKING: std::cell::Cell<Option<i64>> = const { std::cell::Cell::new(None) };
}

/// Organisation of the current task (or of the database work on this thread).
pub fn current() -> Option<i64> {
    ORG.try_with(|o| *o).ok().or_else(|| BLOCKING.with(std::cell::Cell::get))
}

/// Run blocking `work` for `org` (used by `db::run` on its worker thread).
pub fn blocking<T>(org: Option<i64>, work: impl FnOnce() -> T) -> T {
    let before = BLOCKING.with(|b| b.replace(org));
    let out = work();
    BLOCKING.with(|b| b.set(before));
    out
}

/// Run `fut` for organisation `org`.
pub async fn scope<F: Future>(org: i64, fut: F) -> F::Output {
    ORG.scope(org, fut).await
}

/// `tokio::spawn` keeping the current organisation.
pub fn spawn<F>(fut: F) -> tokio::task::JoinHandle<F::Output>
where
    F: Future + Send + 'static,
    F::Output: Send + 'static,
{
    match current() {
        Some(org) => tokio::spawn(ORG.scope(org, fut)),
        None => tokio::spawn(fut),
    }
}

/// Rights of a member in the active organisation: per domain, 0 none,
/// 1 read, 2 write (the highest of its profiles).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Access {
    pub vulns: u8,
    pub code: u8,
    pub scans: u8,
    pub connectors: u8,
    pub machines: u8,
    /// Applications, their links and the overrides of the Application, Code
    /// and Image levels (spec 027).
    pub applications: u8,
    pub org_admin: u8,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Domain {
    Vulns,
    Code,
    Scans,
    Connectors,
    /// Machines and their access accounts (spec 021).
    Machines,
    /// Applications and the classification of code and images (spec 027);
    /// containers and machines stay under `Machines`.
    Applications,
    OrgAdmin,
}

pub const READ: u8 = 1;
pub const WRITE: u8 = 2;

impl Access {
    pub fn level(&self, domain: Domain) -> u8 {
        match domain {
            Domain::Vulns => self.vulns,
            Domain::Code => self.code,
            Domain::Scans => self.scans,
            Domain::Connectors => self.connectors,
            Domain::Machines => self.machines,
            Domain::Applications => self.applications,
            Domain::OrgAdmin => self.org_admin,
        }
    }

    pub fn can(&self, domain: Domain, level: u8) -> bool {
        self.level(domain) >= level
    }

    /// The instance API token (until per-organisation tokens, spec 019).
    pub fn api_token() -> Self {
        // Applications: no token route in this version (spec 027 FR-024).
        Access {
            vulns: WRITE,
            code: WRITE,
            scans: WRITE,
            connectors: READ,
            machines: READ,
            applications: 0,
            org_admin: 0,
        }
    }
}

/// Rights of `user_id` in `org`, from its memberships.
pub fn access(conn: &crate::db::sql::Connection, user_id: i64, org: i64) -> anyhow::Result<Access> {
    let row: (i64, i64, i64, i64, i64, i64, i64) = conn.query_row(
        "SELECT COALESCE(max(p.vulns), 0)::bigint, COALESCE(max(p.code), 0)::bigint, COALESCE(max(p.scans), 0)::bigint,
                COALESCE(max(p.connectors), 0)::bigint, COALESCE(max(p.machines), 0)::bigint,
                COALESCE(max(p.org_admin), 0)::bigint, COALESCE(max(p.applications), 0)::bigint
           FROM memberships m JOIN profiles p ON p.id = m.profile_id
          WHERE m.user_id = ?1 AND m.org_id = ?2",
        crate::db::sql::params![user_id, org],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?)),
    )?;
    let c = |v: i64| v.clamp(0, 2) as u8;
    Ok(Access {
        vulns: c(row.0),
        code: c(row.1),
        scans: c(row.2),
        connectors: c(row.3),
        machines: c(row.4),
        applications: c(row.6),
        org_admin: c(row.5),
    })
}

/// Domain and level a request needs, from its path and method; `None` for
/// what every signed-in user may do, or what handlers reserve to platform
/// administrators (users, instance options, network, diagnostic).
pub fn required(path: &str, write: bool) -> Option<(Domain, u8)> {
    const PLATFORM: &[&str] = &[
        "/admin/network",
        "/admin/platform",
        "/api/v1/platform",
        "/api/v1/admin/users",
        "/api/v1/admin/options",
        "/api/v1/admin/network",
        "/diagnostic",
        "/api/v1/diagnostic",
    ];
    const CONNECTORS: &[&str] = &[
        "/aws",
        "/admin/aws",
        "/admin/sonarqube",
        "/admin/gitlab",
        "/admin/gitea",
        "/admin/defender",
        "/admin/layers",
        "/api/v1/admin/sonarqube",
        "/api/v1/admin/gitlab",
        "/api/v1/admin/gitea",
        "/api/v1/admin/defender",
        "/api/v1/admin/layer-rules",
        "/api/v1/sso",
        "/api/v1/fallback-credentials",
        "/api/v1/sonarqube/projects",
        "/api/v1/gitlab/projects",
        "/api/v1/gitea/projects",
        "/admin/sources",
        "/api/v1/sources",
    ];
    const CODE: &[&str] = &["/code", "/api/v1/code", "/projects", "/api/v1/links", "/api/v1/link-suggestions"];
    const SCANS: &[&str] = &["/scans", "/api/v1/scans", "/api/v1/settings"];
    const MACHINES: &[&str] = &["/machines", "/api/v1/machines", "/api/v1/machine-accounts"];
    const APPLICATIONS: &[&str] = &["/applications", "/api/v1/applications"];
    const ORG_ADMIN: &[&str] =
        &["/admin/org", "/api/v1/org", "/admin/audit", "/api/v1/audit", "/admin/tokens", "/admin/indicators"];
    let under = |prefixes: &[&str]| {
        prefixes.iter().any(|p| path == *p || path.strip_prefix(p).is_some_and(|rest| rest.starts_with('/')))
    };
    let level = if write { WRITE } else { READ };
    if path == "/admin" || path == "/api/v1/session/org" || path == "/logout" || under(PLATFORM) {
        None
    } else if write && under(&["/api/v1/kpis"]) {
        // Indicators are the organisation's: its administrators define them.
        Some((Domain::OrgAdmin, WRITE))
    } else if under(ORG_ADMIN) {
        Some((Domain::OrgAdmin, level))
    } else if under(MACHINES) {
        Some((Domain::Machines, level))
    } else if under(&["/api/v1/context"]) {
        // The level is in the path: overriding a container or a machine edits the machine.
        // The path is still percent-encoded while axum's `Path` decodes it, so the
        // segment is decoded here too; any level not known to be an application's
        // falls to Machines, the stricter domain.
        let level_segment = path.trim_start_matches("/api/v1/context").trim_start_matches('/');
        let raw = level_segment.split('/').next().unwrap_or_default();
        let element = percent_encoding::percent_decode_str(raw).decode_utf8_lossy();
        if matches!(element.as_ref(), "" | "application" | "code" | "image") {
            Some((Domain::Applications, level))
        } else {
            Some((Domain::Machines, level))
        }
    } else if under(APPLICATIONS) {
        Some((Domain::Applications, level))
    } else if under(CONNECTORS) {
        Some((Domain::Connectors, level))
    } else if under(CODE) {
        Some((Domain::Code, level))
    } else if under(SCANS) {
        Some((Domain::Scans, level))
    } else {
        Some((Domain::Vulns, level))
    }
}

pub struct OrgChoice {
    pub id: i64,
    pub name: String,
    pub active: bool,
}

/// Active organisations `username` belongs to (all of them for a platform
/// administrator), `active` marking the session's.
pub fn choices(conn: &crate::db::sql::Connection, username: &str, active: i64) -> anyhow::Result<Vec<OrgChoice>> {
    let mut stmt = conn.prepare(
        "SELECT o.id, o.name FROM organisations o
          WHERE o.status = 'active' AND (
                EXISTS (SELECT FROM memberships m JOIN users u ON u.id = m.user_id
                         WHERE m.org_id = o.id AND u.username = ?1)
             OR EXISTS (SELECT FROM users u WHERE u.username = ?1 AND u.platform_admin = 1))
          ORDER BY o.name",
    )?;
    let rows = stmt.query_map([username], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)))?;
    let mut out = Vec::new();
    for row in rows {
        let (id, name) = row?;
        out.push(OrgChoice { id, name, active: id == active });
    }
    Ok(out)
}

/// Make `org` the session's organisation, if the user may work in it.
pub fn switch(conn: &crate::db::sql::Connection, username: &str, token_hash: &str, org: i64) -> anyhow::Result<bool> {
    if !choices(conn, username, org)?.iter().any(|o| o.id == org) {
        return Ok(false);
    }
    conn.execute("UPDATE sessions SET org_id = ?2 WHERE token_hash = ?1", crate::db::sql::params![token_hash, org])?;
    Ok(true)
}

/// Seal context bound to the current organisation, so that a secret copied
/// to another organisation does not open there.
pub fn seal_context(context: &str) -> String {
    match current() {
        Some(org) => format!("{context}:org:{org}"),
        None => context.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db;
    use crate::queries::{self, tests::finding, tests::seed_scan};

    /// Two organisations with different data: each sees only its own, the
    /// same CVE is triaged separately, and nothing is written without one.
    #[test]
    fn organisations_are_isolated() {
        let pool = db::test_pool();
        let mut conn = pool.get().unwrap();
        conn.execute("INSERT INTO organisations (id, slug, name, created_at) VALUES (2, 'autre', 'Autre', 'x')", [])
            .unwrap();

        db::set_org(&conn, Some(1)).unwrap();
        seed_scan(&mut conn, vec![finding("CVE-1", "HIGH", "a/api", "h1", 1, None)]);
        db::set_org(&conn, Some(2)).unwrap();
        seed_scan(
            &mut conn,
            vec![finding("CVE-1", "LOW", "b/web", "h2", 1, None), finding("CVE-2", "CRITICAL", "b/web", "h2", 1, None)],
        );

        db::set_org(&conn, Some(1)).unwrap();
        let one: Vec<String> = queries::cve_rows(&conn).unwrap().into_iter().map(|r| r.cve).collect();
        assert_eq!(one, ["CVE-1"]);
        queries::decide(&mut conn, "CVE-1", "false_positive", "pas atteignable", "alice").unwrap();

        db::set_org(&conn, Some(2)).unwrap();
        let rows = queries::cve_rows(&conn).unwrap();
        let two: Vec<&str> = rows.iter().map(|r| r.cve.as_str()).collect();
        assert_eq!(two, ["CVE-2", "CVE-1"]);
        assert!(rows.iter().all(|r| r.triage_status.is_none()), "le triage de l'organisation 1 a fuité");
        let repos: Vec<String> = queries::image_rows(&conn).unwrap().into_iter().map(|i| i.repo).collect();
        assert_eq!(repos, ["b/web"]);

        // No organisation on the connection: nothing visible, nothing writable.
        conn.execute_batch("SET pathos.org = ''").unwrap();
        let scans: i64 = conn.query_row("SELECT COUNT(*) FROM scans", [], |r| r.get(0)).unwrap();
        assert_eq!(scans, 0);
        assert!(conn.execute("INSERT INTO scans (status, started_at) VALUES ('running', 'x')", []).is_err());
        // Nor into another organisation's rows.
        db::set_org(&conn, Some(1)).unwrap();
        assert!(conn.execute("INSERT INTO scans (org_id, status, started_at) VALUES (2, 'running', 'x')", []).is_err());
    }

    #[tokio::test]
    async fn spawned_work_keeps_the_organisation() {
        let org = scope(7, async { spawn(async { current() }).await.unwrap() }).await;
        assert_eq!(org, Some(7));
        assert_eq!(seal_context("sonar"), "sonar");
        assert_eq!(scope(3, async { seal_context("sonar") }).await, "sonar:org:3");
    }
}

#[cfg(test)]
mod access_tests {
    use super::*;
    use crate::db;

    #[test]
    fn routes_map_to_domains() {
        assert_eq!(required("/", false), Some((Domain::Vulns, READ)));
        assert_eq!(required("/api/v1/triage/CVE-1", true), Some((Domain::Vulns, WRITE)));
        assert_eq!(required("/admin/sonarqube", false), Some((Domain::Connectors, READ)));
        assert_eq!(required("/api/v1/admin/gitea/test", true), Some((Domain::Connectors, WRITE)));
        assert_eq!(required("/code/tree", false), Some((Domain::Code, READ)));
        assert_eq!(required("/api/v1/scans", true), Some((Domain::Scans, WRITE)));
        assert_eq!(required("/codex", false), Some((Domain::Vulns, READ)), "préfixe sans séparateur");
        assert_eq!(required("/api/v1/admin/users", true), None);
        assert_eq!(required("/api/v1/session/org", true), None);
        assert_eq!(required("/api/v1/org/members/4", true), Some((Domain::OrgAdmin, WRITE)));
        // Spec 027: applications and the classification of code and images; containers and
        // machines are overridden with the Machines rights.
        assert_eq!(required("/applications", false), Some((Domain::Applications, READ)));
        assert_eq!(required("/applications/3", false), Some((Domain::Applications, READ)));
        assert_eq!(required("/applicationsx", false), Some((Domain::Vulns, READ)), "préfixe sans séparateur");
        assert_eq!(required("/api/v1/applications", true), Some((Domain::Applications, WRITE)));
        assert_eq!(
            required("/api/v1/applications/3/links/image/portal%2Ffront", true),
            Some((Domain::Applications, WRITE))
        );
        assert_eq!(required("/api/v1/context/image/portal%2Ffront", true), Some((Domain::Applications, WRITE)));
        assert_eq!(required("/api/v1/context/code/gitlab%3A12", false), Some((Domain::Applications, READ)));
        assert_eq!(required("/api/v1/context/application/3", false), Some((Domain::Applications, READ)));
        assert_eq!(required("/api/v1/context/container/ssh%3A1%2Fweb-1", true), Some((Domain::Machines, WRITE)));
        assert_eq!(required("/api/v1/context/machine/ssh%3A1", false), Some((Domain::Machines, READ)));
        // The extractor decodes the level: an encoded one must not slip into Applications.
        assert_eq!(required("/api/v1/context/%63ontainer/ssh%3A1%2Fweb-1", true), Some((Domain::Machines, WRITE)));
        assert_eq!(required("/api/v1/context/%6Dachine/ssh%3A1", true), Some((Domain::Machines, WRITE)));
        assert_eq!(required("/api/v1/context/%69mage/portal", true), Some((Domain::Applications, WRITE)));
        assert_eq!(required("/api/v1/context/inconnu/x", true), Some((Domain::Machines, WRITE)));
        assert_eq!(required("/api/v1/machines/1/defender", true), Some((Domain::Machines, WRITE)));
        assert_eq!(required("/api/v1/org/context-defaults", true), Some((Domain::OrgAdmin, WRITE)));
        // Spec 023: the risk settings and their preview are the organisation administrators'.
        assert_eq!(required("/api/v1/org/risk", true), Some((Domain::OrgAdmin, WRITE)));
        assert_eq!(required("/api/v1/org/risk", false), Some((Domain::OrgAdmin, READ)));
        assert_eq!(required("/api/v1/org/risk/preview", false), Some((Domain::OrgAdmin, READ)));
    }

    #[test]
    fn rights_come_from_memberships() {
        let pool = db::test_pool();
        let conn = pool.get().unwrap();
        crate::auth::set_password(&conn, "lea", "un mot de passe assez long").unwrap();
        let id: i64 = conn.query_row("SELECT id FROM users WHERE username = 'lea'", [], |r| r.get(0)).unwrap();
        // A new local account is an analyst of the default organisation.
        let analyst = access(&conn, id, DEFAULT_ORG).unwrap();
        assert!(analyst.can(Domain::Vulns, WRITE) && !analyst.can(Domain::Connectors, READ));
        assert!(analyst.can(Domain::Applications, WRITE), "Applications suit Vulnérabilités (027 FR-025)");
        conn.execute("UPDATE memberships SET profile_id = 1 WHERE user_id = ?1", [id]).unwrap();
        let reader = access(&conn, id, DEFAULT_ORG).unwrap();
        assert!(reader.can(Domain::Vulns, READ) && !reader.can(Domain::Vulns, WRITE));
        assert!(reader.can(Domain::Applications, READ) && !reader.can(Domain::Applications, WRITE));
        // Profiles add up.
        conn.execute("INSERT INTO memberships (user_id, org_id, profile_id) VALUES (?1, 1, 3)", [id]).unwrap();
        assert!(access(&conn, id, DEFAULT_ORG).unwrap().can(Domain::OrgAdmin, WRITE));
        // Nothing in an organisation without membership.
        conn.execute("INSERT INTO organisations (id, slug, name, created_at) VALUES (5, 'cinq', 'Cinq', 'x')", [])
            .unwrap();
        assert_eq!(access(&conn, id, 5).unwrap(), Access::default());
    }
}
