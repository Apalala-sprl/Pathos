//! API tokens of an organisation (spec 019): named, with scopes, an
//! optional expiry, revocable. Only the SHA-256 of a token is kept; its
//! value is shown once, at creation.

use anyhow::{Result, bail};

use crate::crypto::{random_token, sha256_hex};
use crate::db::{sql::Connection, sql::OptionalExtension, sql::params};
use crate::tenant::{Access, READ, WRITE};

/// Scopes a token may carry, with what they allow.
pub const SCOPES: &[(&str, &str)] = &[
    ("vulns:read", "lire les vulnérabilités, images, exports"),
    ("vulns:write", "trier (implique la lecture)"),
    ("scans:write", "lancer un scan et lire les scans"),
    ("code:read", "lire le code indexé"),
    ("sbom:write", "envoyer des SBOM"),
];

pub struct TokenRow {
    pub id: i64,
    pub name: String,
    pub scopes: String,
    pub created_by: String,
    pub created_at: String,
    pub expires_at: Option<String>,
    pub last_used_at: Option<String>,
    pub revoked: bool,
}

/// Create a token; returns its value, to show once.
pub fn create(
    conn: &Connection,
    org: i64,
    name: &str,
    scopes: &[String],
    expires: Option<&str>,
    by: &str,
) -> Result<String> {
    let name = name.trim();
    if name.is_empty() || name.chars().count() > 80 {
        bail!("nom : 1 à 80 caractères");
    }
    if scopes.is_empty() || scopes.iter().any(|s| !SCOPES.iter().any(|(k, _)| k == s)) {
        bail!("portées : au moins une parmi {}", SCOPES.iter().map(|s| s.0).collect::<Vec<_>>().join(", "));
    }
    let expires = match expires.map(str::trim).filter(|e| !e.is_empty()) {
        None => None,
        Some(e) => {
            let date = chrono::NaiveDate::parse_from_str(e, "%Y-%m-%d")
                .map_err(|_| anyhow::anyhow!("expiration : AAAA-MM-JJ"))?;
            if date <= chrono::Utc::now().date_naive() {
                bail!("expiration dans le passé");
            }
            Some(format!("{e}T23:59:59Z"))
        }
    };
    let value = format!("pth_{}", random_token(32));
    conn.execute(
        "INSERT INTO api_tokens (org_id, name, token_hash, scopes, created_by, created_at, expires_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![org, name, sha256_hex(&value), scopes.join(" "), by, crate::db::now(), expires],
    )?;
    Ok(value)
}

pub fn list(conn: &Connection, org: i64) -> Result<Vec<TokenRow>> {
    let mut stmt = conn.prepare(
        "SELECT id, name, scopes, created_by, created_at, expires_at, last_used_at, revoked_at IS NOT NULL
           FROM api_tokens WHERE org_id = ?1 ORDER BY revoked_at IS NOT NULL, created_at DESC",
    )?;
    let rows = stmt.query_map([org], |r| {
        Ok(TokenRow {
            id: r.get(0)?,
            name: r.get(1)?,
            scopes: r.get(2)?,
            created_by: r.get(3)?,
            created_at: r.get(4)?,
            expires_at: r.get(5)?,
            last_used_at: r.get(6)?,
            revoked: r.get(7)?,
        })
    })?;
    Ok(rows.collect::<Result<_, _>>()?)
}

pub fn revoke(conn: &Connection, org: i64, id: i64) -> Result<()> {
    let n = conn.execute(
        "UPDATE api_tokens SET revoked_at = ?3 WHERE id = ?1 AND org_id = ?2 AND revoked_at IS NULL",
        params![id, org, crate::db::now()],
    )?;
    if n == 0 {
        bail!("jeton inconnu ou déjà révoqué");
    }
    Ok(())
}

/// A token in use: organisation, name and scopes.
pub struct Resolved {
    pub org: i64,
    pub name: String,
    pub scopes: Vec<String>,
}

impl Resolved {
    fn has(&self, scope: &str) -> bool {
        self.scopes.iter().any(|s| s == scope)
    }

    /// Rights for the pages and handlers reached with this token.
    pub fn access(&self) -> Access {
        let vulns = if self.has("vulns:write") {
            WRITE
        } else if self.has("vulns:read") {
            READ
        } else {
            0
        };
        Access {
            vulns,
            code: if self.has("code:read") { READ } else { 0 },
            scans: if self.has("scans:write") { WRITE } else { 0 },
            // No scope opens the Applications domain in this version (spec 027 FR-024).
            applications: 0,
            ..Access::default()
        }
    }

    /// Whether the token's scopes allow this request.
    pub fn allows(&self, path: &str, write: bool) -> bool {
        if path == "/api/v1/sbom" || path.starts_with("/api/v1/sbom/") {
            return if write { self.has("sbom:write") } else { self.has("vulns:read") || self.has("sbom:write") };
        }
        match crate::tenant::required(path, write) {
            Some((domain, level)) => self.access().can(domain, level),
            // Platform and session routes are not for tokens.
            None => false,
        }
    }
}

/// The active token with this value, if any (and note its use).
pub fn resolve(conn: &Connection, value: &str) -> Result<Option<Resolved>> {
    let row: Option<(i64, i64, String, String, Option<String>)> = conn
        .query_row(
            "SELECT t.id, t.org_id, t.name, t.scopes, t.expires_at FROM api_tokens t JOIN organisations o ON o.id = t.org_id
              WHERE t.token_hash = ?1 AND t.revoked_at IS NULL AND o.status = 'active'",
            [sha256_hex(value)],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )
        .optional()?;
    let Some((id, org, name, scopes, expires)) = row else { return Ok(None) };
    if expires.as_deref().and_then(crate::db::parse_ts).is_some_and(|e| e < chrono::Utc::now()) {
        return Ok(None);
    }
    conn.execute("UPDATE api_tokens SET last_used_at = ?2 WHERE id = ?1", params![id, crate::db::now()])?;
    Ok(Some(Resolved { org, name, scopes: scopes.split_whitespace().map(str::to_owned).collect() }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db;

    #[test]
    fn scopes_revocation_expiry() {
        let pool = db::test_pool();
        let conn = pool.get().unwrap();
        let ci = create(&conn, 1, "CI paiement", &["sbom:write".into()], None, "admin").unwrap();
        assert!(ci.starts_with("pth_"));
        let stored: String = conn.query_row("SELECT token_hash FROM api_tokens", [], |r| r.get(0)).unwrap();
        assert!(!stored.contains(&ci[4..]), "seule l'empreinte est gardée");
        let r = resolve(&conn, &ci).unwrap().unwrap();
        assert_eq!((r.org, r.name.as_str()), (1, "CI paiement"));
        assert!(r.allows("/api/v1/sbom", true));
        assert!(!r.allows("/api/v1/cves", false), "sbom:write ne lit pas les CVE");
        assert!(!r.allows("/api/v1/triage/CVE-1", true));
        assert!(!r.allows("/api/v1/admin/users", false), "jamais les routes de plateforme");
        let reader = create(&conn, 1, "Lecture", &["vulns:read".into()], Some("2999-12-31"), "admin").unwrap();
        let r = resolve(&conn, &reader).unwrap().unwrap();
        assert!(r.allows("/api/v1/cves", false) && !r.allows("/api/v1/triage/CVE-1", true));
        // Applications and classification are not open to tokens (spec 027 FR-024).
        let all: Vec<String> = SCOPES.iter().map(|s| s.0.to_owned()).collect();
        let every = create(&conn, 1, "Toutes portées", &all, None, "admin").unwrap();
        let r = resolve(&conn, &every).unwrap().unwrap();
        assert_eq!(r.access().applications, 0);
        assert!(!r.allows("/api/v1/applications", false));
        assert!(!r.allows("/api/v1/context/image/portal%2Ffront", false));
        assert!(!r.allows("/api/v1/context/machine/ssh%3A1", false));
        assert!(create(&conn, 1, "x", &["tout".into()], None, "admin").is_err());
        assert!(create(&conn, 1, "x", &["vulns:read".into()], Some("2000-01-01"), "admin").is_err());
        let id: i64 = conn.query_row("SELECT id FROM api_tokens WHERE name = 'CI paiement'", [], |r| r.get(0)).unwrap();
        revoke(&conn, 1, id).unwrap();
        assert!(resolve(&conn, &ci).unwrap().is_none(), "révoqué");
        assert!(revoke(&conn, 2, id).is_err(), "autre organisation");
        conn.execute("UPDATE api_tokens SET expires_at = '2000-01-01T00:00:00Z' WHERE name = 'Lecture'", []).unwrap();
        assert!(resolve(&conn, &reader).unwrap().is_none(), "expiré");
    }
}
