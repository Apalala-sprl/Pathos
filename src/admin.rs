//! Administration: user accounts and the general options stored in `meta`.
//! Only administrators reach it; the last administrator cannot be demoted or
//! deleted, so the instance never locks itself out.

use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};

use crate::auth;
use crate::db::{self, sql::Connection, sql::OptionalExtension, sql::params};

/// Microsoft 365 Copilot Chat, opened in the user's own browser with the
/// question in `q`. Pathos itself never calls it.
pub const COPILOT_URL: &str = "https://m365.cloud.microsoft/chat/";
/// Copilot Chat no longer accepts a prefilled question by URL: the button and
/// its option stay in the code, switched off, until a working entry point exists.
pub const COPILOT_AVAILABLE: bool = false;

#[derive(Debug, Serialize)]
pub struct UserRow {
    pub username: String,
    pub admin: bool,
    pub created_at: String,
    pub password_changed_at: String,
    pub sessions: i64,
}

pub fn list_users(conn: &Connection) -> Result<Vec<UserRow>> {
    let mut stmt = conn.prepare(
        "SELECT u.username, u.platform_admin, u.created_at, u.password_changed_at,
                (SELECT COUNT(*) FROM sessions s WHERE s.user_id = u.id AND s.expires_at > ?1)
           FROM users u ORDER BY u.username",
    )?;
    let rows = stmt.query_map([db::now()], |r| {
        Ok(UserRow {
            username: r.get(0)?,
            admin: r.get::<_, i64>(1)? != 0,
            created_at: r.get(2)?,
            password_changed_at: r.get(3)?,
            sessions: r.get(4)?,
        })
    })?;
    Ok(rows.collect::<Result<_, _>>()?)
}

fn exists(conn: &Connection, username: &str) -> Result<bool> {
    Ok(conn.query_row("SELECT 1 FROM users WHERE username = ?1", [username], |_| Ok(())).optional()?.is_some())
}

fn admin_count(conn: &Connection) -> Result<i64> {
    Ok(conn.query_row("SELECT COUNT(*) FROM users WHERE platform_admin = 1", [], |r| r.get(0))?)
}

fn is_admin(conn: &Connection, username: &str) -> Result<bool> {
    Ok(conn
        .query_row("SELECT platform_admin FROM users WHERE username = ?1", [username], |r| r.get::<_, i64>(0))
        .optional()?
        .is_some_and(|v| v != 0))
}

pub fn create_user(conn: &Connection, username: &str, password: &str, admin: bool) -> Result<()> {
    auth::validate_username(username)?;
    if exists(conn, username)? {
        bail!("l'utilisateur « {username} » existe déjà");
    }
    auth::set_password(conn, username, password)?;
    set_admin_flag(conn, username, admin)
}

fn set_admin_flag(conn: &Connection, username: &str, admin: bool) -> Result<()> {
    conn.execute("UPDATE users SET platform_admin = ?2 WHERE username = ?1", params![username, admin as i64])?;
    if admin {
        // A platform administrator also runs the default organisation.
        conn.execute(
            "INSERT INTO memberships (user_id, org_id, profile_id)
             SELECT id, ?2, 3 FROM users WHERE username = ?1 ON CONFLICT DO NOTHING",
            params![username, crate::tenant::DEFAULT_ORG],
        )?;
    }
    Ok(())
}

/// Grant or withdraw the administrator role. `actor` cannot demote itself,
/// and the last administrator stays one.
pub fn set_admin(conn: &Connection, actor: &str, username: &str, admin: bool) -> Result<()> {
    if !exists(conn, username)? {
        bail!("utilisateur inconnu : {username}");
    }
    if !admin && is_admin(conn, username)? {
        if username == actor {
            bail!("vous ne pouvez pas retirer votre propre rôle d'administrateur");
        }
        if admin_count(conn)? <= 1 {
            bail!("il doit rester au moins un administrateur");
        }
    }
    set_admin_flag(conn, username, admin)
}

pub fn reset_password(conn: &Connection, username: &str, password: &str) -> Result<()> {
    if !exists(conn, username)? {
        bail!("utilisateur inconnu : {username}");
    }
    auth::set_password(conn, username, password)
}

pub fn delete_user(conn: &Connection, actor: &str, username: &str) -> Result<()> {
    if username == actor {
        bail!("vous ne pouvez pas supprimer votre propre compte");
    }
    if !exists(conn, username)? {
        bail!("utilisateur inconnu : {username}");
    }
    if is_admin(conn, username)? && admin_count(conn)? <= 1 {
        bail!("il doit rester au moins un administrateur");
    }
    conn.execute("DELETE FROM users WHERE username = ?1", [username])?;
    Ok(())
}

/// General options set from the administration page.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Options {
    /// "Ask Copilot" button on the CVE card.
    #[serde(default)]
    pub copilot: bool,
    /// Show the highest CVSS of AWS, ENISA and cve.org (`scores::highest`).
    #[serde(default)]
    pub cvss_highest: bool,
    /// Confidence (%) from which the pre-treatment's proposal becomes the decision; 0: never.
    #[serde(default)]
    pub auto_triage_threshold: u8,
    /// SonarQube quality gate badge next to the linked projects (spec 022).
    #[serde(default = "shown")]
    pub quality_gate: bool,
}

fn shown() -> bool {
    true
}

impl Default for Options {
    fn default() -> Self {
        Options { copilot: false, cvss_highest: false, auto_triage_threshold: 0, quality_gate: true }
    }
}

const COPILOT_KEY: &str = "copilot_enabled";

pub fn load_options(conn: &Connection) -> Result<Options> {
    Ok(Options {
        copilot: db::meta_get(conn, COPILOT_KEY)?.is_some_and(|v| v == "1"),
        cvss_highest: crate::scores::highest(conn)?,
        auto_triage_threshold: crate::pretriage::threshold(conn)?,
        quality_gate: crate::quality_gate::enabled(conn)?,
    })
}

pub fn save_options(conn: &Connection, options: &Options) -> Result<()> {
    db::meta_set(conn, COPILOT_KEY, if options.copilot { "1" } else { "0" })?;
    crate::scores::set_highest(conn, options.cvss_highest)?;
    crate::pretriage::set_threshold(conn, options.auto_triage_threshold)?;
    crate::quality_gate::set_enabled(conn, options.quality_gate)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const PW: &str = "un mot de passe long";

    #[test]
    fn last_admin_is_protected() {
        let pool = db::test_pool();
        let conn = pool.get().unwrap();
        create_user(&conn, "alice", PW, true).unwrap();
        create_user(&conn, "bob", PW, false).unwrap();
        assert!(create_user(&conn, "bob", PW, false).is_err());

        assert!(set_admin(&conn, "alice", "alice", false).is_err(), "no self-demotion");
        assert!(delete_user(&conn, "alice", "alice").is_err(), "no self-deletion");
        assert!(delete_user(&conn, "bob", "alice").is_err(), "last admin");

        set_admin(&conn, "alice", "bob", true).unwrap();
        set_admin(&conn, "bob", "alice", false).unwrap();
        let users = list_users(&conn).unwrap();
        assert_eq!(
            users.iter().map(|u| (u.username.as_str(), u.admin)).collect::<Vec<_>>(),
            [("alice", false), ("bob", true)]
        );
        delete_user(&conn, "bob", "alice").unwrap();
        assert!(reset_password(&conn, "alice", PW).is_err());
    }

    #[test]
    fn options_roundtrip() {
        let pool = db::test_pool();
        let conn = pool.get().unwrap();
        assert_eq!(load_options(&conn).unwrap(), Options::default());
        save_options(
            &conn,
            &Options { copilot: true, cvss_highest: true, auto_triage_threshold: 85, quality_gate: false },
        )
        .unwrap();
        assert!(load_options(&conn).unwrap().copilot);
        assert!(!load_options(&conn).unwrap().quality_gate);
        assert_eq!(load_options(&conn).unwrap().auto_triage_threshold, 85);
    }
}
