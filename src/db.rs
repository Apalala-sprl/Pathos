//! PostgreSQL storage: connection settings, pool, versioned schema, and the async bridge.
//!
//! Queries go through [`crate::sql`] (rusqlite-shaped, blocking), so every
//! access goes through [`run`], which borrows a pooled connection on the
//! blocking thread pool.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};
use r2d2::Pool;
use sha2::{Digest, Sha256};

pub(crate) use crate::sql;
use crate::sql::Connection;

pub type DbPool = Pool<Manager>;

/// Schema evolutions, applied in order; never edited once released (their
/// checksum is checked at every start).
const MIGRATIONS: &[(i64, &str, &str)] = &[
    (1, "initial", include_str!("../migrations/0001_initial.sql")),
    (2, "code_catalog", include_str!("../migrations/0002_code_catalog.sql")),
    (3, "organisations", include_str!("../migrations/0003_organisations.sql")),
    (4, "audit", include_str!("../migrations/0004_audit.sql")),
    (5, "providers", include_str!("../migrations/0005_providers.sql")),
    (6, "tokens_sbom", include_str!("../migrations/0006_tokens_sbom.sql")),
    (7, "labels_kpis", include_str!("../migrations/0007_labels_kpis.sql")),
    (8, "machines", include_str!("../migrations/0008_machines.sql")),
    (9, "quality_gate", include_str!("../migrations/0009_quality_gate.sql")),
    (10, "applications", include_str!("../migrations/0010_applications.sql")),
];

/// `pg_advisory_lock` key held while the schema is applied ("pathos" in ASCII).
const SCHEMA_LOCK: i64 = 0x7061_7468_6f73;

// ── Settings ─────────────────────────────────────────────────────────────

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TlsMode {
    Disable,
    /// TLS when the server offers it, certificate verified; plain otherwise (local only).
    Prefer,
    /// TLS required, certificate and host name verified.
    VerifyFull,
}

impl TlsMode {
    pub fn label(self) -> &'static str {
        match self {
            TlsMode::Disable => "disable",
            TlsMode::Prefer => "prefer",
            TlsMode::VerifyFull => "verify-full",
        }
    }
}

/// Where and how to connect; never holds the password in anything printable.
#[derive(Clone)]
pub struct Settings {
    pub host: String,
    pub port: u16,
    pub dbname: String,
    pub user: String,
    pub tls: TlsMode,
    pub pool: u32,
    pub timeout: Duration,
    pub extra_ca: Option<PathBuf>,
    password: Option<String>,
}

impl std::fmt::Debug for Settings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Database")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("dbname", &self.dbname)
            .field("user", &self.user)
            .field("tls", &self.tls.label())
            .field("pool", &self.pool)
            .finish_non_exhaustive()
    }
}

/// Loopback, a Unix socket or a name without a dot (a service of the container network).
fn is_local(host: &str) -> bool {
    host.starts_with('/') || matches!(host, "localhost" | "127.0.0.1" | "::1" | "[::1]") || !host.contains(['.', ':'])
}

impl Settings {
    pub const DEFAULT_URL: &str = "postgres://pathos@db:5432/pathos";

    pub fn from_env(extra_ca: Option<PathBuf>) -> Result<Self> {
        let var = |name: &str| std::env::var(name).ok().map(|v| v.trim().to_owned()).filter(|v| !v.is_empty());
        let file = var("PATHOS_DATABASE_PASSWORD_FILE");
        let plain = var("PATHOS_DATABASE_PASSWORD");
        let password = match (file, plain) {
            (Some(_), Some(_)) => {
                bail!("PATHOS_DATABASE_PASSWORD_FILE et PATHOS_DATABASE_PASSWORD sont définies : n'en gardez qu'une")
            }
            (Some(path), None) => {
                let raw = std::fs::read_to_string(&path)
                    .with_context(|| format!("lecture de PATHOS_DATABASE_PASSWORD_FILE ({path})"))?;
                let value = raw.trim_end().to_owned();
                if value.is_empty() {
                    bail!("PATHOS_DATABASE_PASSWORD_FILE ({path}) est vide");
                }
                Some(value)
            }
            (None, plain) => plain,
        };
        Self::parse(
            &var("PATHOS_DATABASE_URL").unwrap_or_else(|| Self::DEFAULT_URL.into()),
            password,
            var("PATHOS_DATABASE_POOL").as_deref(),
            var("PATHOS_DATABASE_TIMEOUT_SECONDS").as_deref(),
            extra_ca,
        )
    }

    pub fn parse(
        raw: &str,
        password: Option<String>,
        pool: Option<&str>,
        timeout: Option<&str>,
        extra_ca: Option<PathBuf>,
    ) -> Result<Self> {
        let url = url::Url::parse(raw)
            .map_err(|_| anyhow!("PATHOS_DATABASE_URL invalide (postgres://compte@hôte:port/base)"))?;
        if !matches!(url.scheme(), "postgres" | "postgresql") {
            bail!("PATHOS_DATABASE_URL doit commencer par postgres://");
        }
        if url.password().is_some() {
            bail!("PATHOS_DATABASE_URL ne doit pas contenir de mot de passe : utilisez PATHOS_DATABASE_PASSWORD_FILE");
        }
        let query: Vec<(String, String)> = url.query_pairs().into_owned().collect();
        let param = |key: &str| query.iter().find(|(k, _)| k == key).map(|(_, v)| v.clone());
        let host = param("host")
            .or_else(|| url.host_str().map(|h| h.trim_matches(['[', ']']).to_owned()))
            .filter(|h| !h.is_empty())
            .context("PATHOS_DATABASE_URL : hôte manquant")?;
        let user = percent_encoding::percent_decode_str(url.username()).decode_utf8_lossy().into_owned();
        if user.is_empty() {
            bail!("PATHOS_DATABASE_URL : compte manquant (postgres://compte@hôte/base)");
        }
        let dbname = url.path().trim_start_matches('/').to_owned();
        let dbname = if dbname.is_empty() { user.clone() } else { dbname };
        let local = is_local(&host);
        let tls = match param("sslmode").as_deref() {
            None if local => TlsMode::Prefer,
            None | Some("verify-full") => TlsMode::VerifyFull,
            Some("disable" | "allow") if local => TlsMode::Disable,
            Some("prefer" | "require" | "verify-ca") if local => TlsMode::Prefer,
            Some("disable" | "allow" | "prefer" | "require" | "verify-ca") => bail!(
                "connexion non chiffrée refusée vers {host} : sslmode=verify-full (et PATHOS_EXTRA_CA_FILE pour une autorité privée)"
            ),
            Some(other) => bail!("PATHOS_DATABASE_URL : sslmode « {other} » inconnu"),
        };
        let pool = match pool {
            None => 8,
            Some(raw) => raw
                .parse::<u32>()
                .ok()
                .filter(|n| (1..=64).contains(n))
                .context("PATHOS_DATABASE_POOL doit être entre 1 et 64")?,
        };
        let timeout = match timeout {
            None => 10,
            Some(raw) => raw
                .parse::<u64>()
                .ok()
                .filter(|n| (1..=300).contains(n))
                .context("PATHOS_DATABASE_TIMEOUT_SECONDS doit être entre 1 et 300")?,
        };
        Ok(Self {
            host,
            port: url.port().unwrap_or(5432),
            dbname,
            user,
            tls,
            pool,
            timeout: Duration::from_secs(timeout),
            extra_ca,
            password,
        })
    }

    fn client_config(&self) -> postgres::Config {
        let mut config = postgres::Config::new();
        config
            .host(&self.host)
            .port(self.port)
            .dbname(&self.dbname)
            .user(&self.user)
            .application_name("pathos")
            .connect_timeout(self.timeout)
            .ssl_mode(match self.tls {
                TlsMode::Disable => postgres::config::SslMode::Disable,
                TlsMode::Prefer => postgres::config::SslMode::Prefer,
                TlsMode::VerifyFull => postgres::config::SslMode::Require,
            });
        if let Some(password) = &self.password {
            config.password(password);
        }
        config
    }

    fn tls_connector(&self) -> Result<Option<tokio_postgres_rustls::MakeRustlsConnect>> {
        if self.tls == TlsMode::Disable {
            return Ok(None);
        }
        let mut roots = rustls::RootCertStore::empty();
        for cert in rustls_native_certs::load_native_certs().certs {
            let _ = roots.add(cert);
        }
        if let Some(path) = &self.extra_ca {
            use rustls::pki_types::{CertificateDer, pem::PemObject};
            for cert in
                CertificateDer::pem_file_iter(path).with_context(|| format!("lecture de la CA {}", path.display()))?
            {
                roots.add(cert.context("CA supplémentaire illisible")?).context("CA supplémentaire refusée")?;
            }
        }
        let config =
            rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
                .with_safe_default_protocol_versions()
                .context("configuration TLS")?
                .with_root_certificates(roots)
                .with_no_client_auth();
        Ok(Some(tokio_postgres_rustls::MakeRustlsConnect::new(config)))
    }

    /// `pathos@db:5432/pathos (TLS prefer)`, for the journal and the diagnostic.
    pub fn label(&self) -> String {
        format!("{}@{}:{}/{} (TLS {})", self.user, self.host, self.port, self.dbname, self.tls.label())
    }
}

// ── Pool ─────────────────────────────────────────────────────────────────

#[derive(Clone)]
pub struct Manager {
    config: postgres::Config,
    tls: Option<tokio_postgres_rustls::MakeRustlsConnect>,
    host: String,
}

impl r2d2::ManageConnection for Manager {
    type Connection = Connection;
    type Error = sql::Error;

    fn connect(&self) -> Result<Connection, sql::Error> {
        let client = sql::blocking(|| match &self.tls {
            Some(tls) => self.config.connect(tls.clone()),
            None => self.config.connect(postgres::NoTls),
        });
        let conn = Connection::new(client?);
        tenant_role(&conn)?;
        Ok(conn)
    }

    fn is_valid(&self, conn: &mut Connection) -> Result<(), sql::Error> {
        conn.execute_batch("")
    }

    fn has_broken(&self, conn: &mut Connection) -> bool {
        conn.is_closed()
    }
}

impl Manager {
    /// Readable cause of a failed connection, without any secret.
    fn explain(&self, err: &(dyn std::error::Error + 'static)) -> String {
        let mut chain = Vec::new();
        let mut source = Some(err);
        while let Some(e) = source {
            chain.push(e.to_string());
            source = e.source();
        }
        let text = chain.join(" : ");
        let lower = text.to_ascii_lowercase();
        if lower.contains("certificate") || lower.contains("unknownissuer") || lower.contains("invalid peer") {
            format!("certificat de {} refusé : {text}", self.host)
        } else {
            text
        }
    }
}

pub fn open(settings: &Settings) -> Result<DbPool> {
    let manager =
        Manager { config: settings.client_config(), tls: settings.tls_connector()?, host: settings.host.clone() };
    wait_for_database(&manager, settings)?;
    let pool = Pool::builder()
        .max_size(settings.pool)
        .min_idle(Some(0))
        .connection_timeout(settings.timeout)
        .test_on_check_out(true)
        .build_unchecked(manager);
    let conn = pool.get().context("connexion PostgreSQL indisponible")?;
    migrate(&conn, settings).context("initialisation du schéma")?;
    Ok(pool)
}

/// Waits for the database at startup: 1 s, 2 s, 4 s… up to 30 s between tries, two minutes in all.
fn wait_for_database(manager: &Manager, settings: &Settings) -> Result<()> {
    use r2d2::ManageConnection;
    let started = Instant::now();
    let mut delay = Duration::from_secs(1);
    loop {
        match manager.connect() {
            Ok(_) => return Ok(()),
            Err(e) => {
                let cause = manager.explain(&e);
                if cause.starts_with("certificat")
                    || e.code() == Some("28P01")
                    || started.elapsed() > Duration::from_secs(120)
                {
                    bail!("base {} injoignable : {cause}", settings.label());
                }
                tracing::warn!(
                    "base {}:{} injoignable, nouvel essai dans {} s : {cause}",
                    settings.host,
                    settings.port,
                    delay.as_secs()
                );
                std::thread::sleep(delay);
                delay = (delay * 2).min(Duration::from_secs(30));
            }
        }
    }
}

// ── Schema ───────────────────────────────────────────────────────────────

fn checksum(sql: &str) -> String {
    Sha256::digest(sql.as_bytes()).iter().map(|b| format!("{b:02x}")).collect()
}

/// Latest schema version this binary knows.
/// Tables of the versioned schema, in creation order (parents before children).
pub fn schema_tables() -> Vec<&'static str> {
    MIGRATIONS
        .iter()
        .flat_map(|(_, _, body)| body.lines())
        .filter_map(|line| line.strip_prefix("CREATE TABLE "))
        .filter_map(|rest| rest.split([' ', '(']).next())
        .collect()
}

pub fn schema_target() -> i64 {
    MIGRATIONS.last().map(|m| m.0).unwrap_or(0)
}

/// Applies the missing evolutions under an advisory lock, one transaction each;
/// refuses a newer schema or a changed evolution.
/// A superuser ignores row-level security: requests then run as the
/// unprivileged `pathos_tenant` role, once the schema has created it.
fn tenant_role(conn: &Connection) -> Result<(), sql::Error> {
    let switch: bool = conn.query_row(
        "SELECT r.rolsuper AND EXISTS (SELECT FROM pg_roles WHERE rolname = 'pathos_tenant')
           FROM pg_roles r WHERE r.rolname = session_user",
        [],
        |r| r.get(0),
    )?;
    if switch {
        conn.execute_batch("SET ROLE pathos_tenant")?;
    }
    Ok(())
}

/// Put the organisation of this work on the connection (`None`: the
/// connection's default, normally none, so no business row is visible).
pub fn set_org(conn: &Connection, org: Option<i64>) -> sql::Result<()> {
    match org {
        Some(org) => conn.query_row("SELECT set_config('pathos.org', ?1, false)", [org.to_string()], |_| Ok(())),
        None => conn.execute_batch("RESET pathos.org"),
    }
}

fn migrate(conn: &Connection, settings: &Settings) -> Result<()> {
    // Schema changes need the owner, not the tenant role.
    conn.execute_batch("RESET ROLE")?;
    let outcome = migrate_as_owner(conn, settings);
    tenant_role(conn)?;
    outcome
}

fn migrate_as_owner(conn: &Connection, settings: &Settings) -> Result<()> {
    let denied = |e: sql::Error| -> anyhow::Error {
        if e.code() == Some("42501") {
            anyhow!("le compte {} ne peut pas créer de table dans {}", settings.user, settings.dbname)
        } else {
            e.into()
        }
    };
    conn.query_row("SELECT pg_advisory_lock(?1)", [SCHEMA_LOCK], |_| Ok(())).map_err(denied)?;
    let result = (|| -> Result<()> {
        // Quiet: the NOTICE « already exists » would reach the journal at every start.
        conn.execute_batch(
            "SET client_min_messages = warning;
             CREATE TABLE IF NOT EXISTS schema_migrations (
                 version BIGINT PRIMARY KEY,
                 name TEXT COLLATE \"C\" NOT NULL,
                 checksum TEXT COLLATE \"C\" NOT NULL,
                 applied_at TEXT COLLATE \"C\" NOT NULL
             );
             RESET client_min_messages;",
        )
        .map_err(denied)?;
        let mut stmt = conn.prepare("SELECT version, checksum FROM schema_migrations ORDER BY version")?;
        let applied: Vec<(i64, String)> =
            stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?.collect::<Result<_, _>>()?;
        let target = schema_target();
        if let Some((newest, _)) = applied.last()
            && *newest > target
        {
            bail!(
                "base au schéma {newest}, ce binaire connaît {target} : utilisez Pathos {} ou plus récent",
                env!("CARGO_PKG_VERSION")
            );
        }
        let mut created = Vec::new();
        for (version, name, body) in MIGRATIONS {
            match applied.iter().find(|(v, _)| v == version) {
                Some((_, sum)) if *sum == checksum(body) => {}
                Some(_) => {
                    bail!("l'évolution de schéma {version} ({name}) a changé depuis son application : binaire altéré ?")
                }
                None => {
                    let tx = conn.transaction()?;
                    tx.execute_batch(body)
                        .map_err(denied)
                        .with_context(|| format!("évolution de schéma {version} ({name})"))?;
                    tx.execute(
                        "INSERT INTO schema_migrations (version, name, checksum, applied_at) VALUES (?1, ?2, ?3, ?4)",
                        sql::params![version, name, checksum(body), now()],
                    )?;
                    tx.commit()?;
                    created.push(*version);
                }
            }
        }
        if applied.is_empty() {
            tracing::info!("schéma créé (version {target})");
        } else if created.is_empty() {
            tracing::info!("schéma à jour (version {target})");
        } else {
            tracing::info!(versions = ?created, "schéma mis à jour (version {target})");
        }
        Ok(())
    })();
    let _ = conn.query_row("SELECT pg_advisory_unlock(?1)", [SCHEMA_LOCK], |_| Ok(()));
    result
}

/// Server and schema versions, for the diagnostic and the health check.
pub fn versions(conn: &Connection) -> sql::Result<(String, i64)> {
    let server: String = conn.query_row("SHOW server_version", [], |r| r.get(0))?;
    let schema: i64 = conn.query_row("SELECT COALESCE(MAX(version), 0) FROM schema_migrations", [], |r| r.get(0))?;
    Ok((server, schema))
}

/// Database for tests: a fresh schema on `PATHOS_TEST_DATABASE_URL`, left in place
/// (the test server is a throwaway container).
#[cfg(test)]
pub fn test_pool() -> DbPool {
    use std::str::FromStr;
    let url = std::env::var("PATHOS_TEST_DATABASE_URL")
        .expect("PATHOS_TEST_DATABASE_URL : base PostgreSQL de test requise (.gitea/scripts/test-pg.sh)");
    let mut raw = [0u8; 8];
    getrandom::getrandom(&mut raw).unwrap();
    let schema: String = format!("t_{}", raw.iter().map(|b| format!("{b:02x}")).collect::<String>());
    sql::blocking(|| {
        let mut admin = postgres::Client::connect(&url, postgres::NoTls).expect("connexion à la base de test");
        admin.batch_execute(&format!("CREATE SCHEMA {schema}")).unwrap();
    });
    let mut config = postgres::Config::from_str(&url).unwrap();
    // Tests work in the default organisation unless they say otherwise.
    config.options(&format!("-c search_path={schema} -c pathos.org={}", crate::tenant::DEFAULT_ORG));
    let manager = Manager { config, tls: None, host: "test".into() };
    let pool = Pool::builder().max_size(4).min_idle(Some(0)).build_unchecked(manager);
    let settings = Settings::parse("postgres://test@localhost/test", None, None, None, None).unwrap();
    migrate(&pool.get().unwrap(), &settings).unwrap();
    pool
}

/// Run blocking database work off the async runtime.
pub async fn run<T, F>(pool: &DbPool, work: F) -> Result<T>
where
    T: Send + 'static,
    F: FnOnce(&mut Connection) -> Result<T> + Send + 'static,
{
    let pool = pool.clone();
    let org = crate::tenant::current();
    tokio::task::spawn_blocking(move || {
        sql::off_runtime(|| {
            let mut conn = pool.get().context("connexion PostgreSQL indisponible")?;
            set_org(&conn, org)?;
            crate::tenant::blocking(org, || work(&mut conn))
        })
    })
    .await
    .context("tâche base de données interrompue")?
}

pub fn now() -> String {
    chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Micros, true)
}

/// Parse the timestamps we and AWS write (RFC 3339, naive treated as UTC).
pub fn parse_ts(value: &str) -> Option<chrono::DateTime<chrono::Utc>> {
    let text = value.trim();
    if text.is_empty() {
        return None;
    }
    if let Ok(parsed) = chrono::DateTime::parse_from_rfc3339(text) {
        return Some(parsed.with_timezone(&chrono::Utc));
    }
    let text = text.trim_end_matches(" UTC").replace(' ', "T");
    if let Ok(parsed) = chrono::DateTime::parse_from_rfc3339(&format!("{text}Z")) {
        return Some(parsed.with_timezone(&chrono::Utc));
    }
    chrono::NaiveDateTime::parse_from_str(&text, "%Y-%m-%dT%H:%M:%S%.f").ok().map(|naive| naive.and_utc())
}

pub fn meta_get(conn: &Connection, key: &str) -> sql::Result<Option<String>> {
    use sql::OptionalExtension;
    conn.query_row("SELECT value FROM meta WHERE key = ?1", [key], |row| row.get(0)).optional()
}

pub fn meta_set(conn: &Connection, key: &str, value: &str) -> sql::Result<()> {
    conn.execute(
        "INSERT INTO meta (key, value) VALUES (?1, ?2)
         ON CONFLICT(org_id, key) DO UPDATE SET value = excluded.value",
        [key, value],
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(url: &str) -> Result<Settings> {
        Settings::parse(url, None, None, None, None)
    }

    /// Run by `.gitea/scripts/test-pg-tls.sh` (a TLS server and a private CA); skipped otherwise.
    #[test]
    fn tls_verify_full_against_private_ca() {
        use r2d2::ManageConnection;
        let Ok(ca) = std::env::var("PATHOS_TEST_TLS_CA") else { return };
        let password = std::env::var("PATHOS_TEST_TLS_PASSWORD").unwrap();
        let connect = |host: &str, ca: Option<PathBuf>| -> Result<()> {
            let url = format!("postgres://pathos@{host}:5432/pathos?sslmode=verify-full");
            let s = Settings::parse(&url, Some(password.clone()), None, Some("5"), ca)?;
            let m = Manager { config: s.client_config(), tls: s.tls_connector()?, host: s.host.clone() };
            m.connect().map(|_| ()).map_err(|e| anyhow!("{e}"))
        };
        connect("pg.test.local", Some(ca.clone().into())).expect("TLS vérifié avec l'autorité privée");
        assert!(connect("pg.test.local", None).is_err(), "autorité inconnue acceptée");
        assert!(connect("pg-other.test.local", Some(ca.into())).is_err(), "nom absent du certificat accepté");
        let disable = Settings::parse(
            "postgres://pathos@pg.test.local:5432/pathos?sslmode=disable",
            Some(password),
            None,
            None,
            None,
        );
        assert!(disable.is_err(), "TLS désactivé vers un hôte distant accepté");
        let shown = format!(
            "{:?}",
            Settings::parse("postgres://pathos@pg.test.local/pathos", Some("x-secret-x".into()), None, None, None)
                .unwrap()
        );
        assert!(!shown.contains("x-secret-x"));
    }

    #[test]
    fn database_url_rules() {
        let s = parse(Settings::DEFAULT_URL).unwrap();
        assert_eq!((s.host.as_str(), s.port, s.dbname.as_str(), s.user.as_str()), ("db", 5432, "pathos", "pathos"));
        assert_eq!(s.tls, TlsMode::Prefer);
        assert_eq!(parse("postgres://p@pg.exemple.be/pathos").unwrap().tls, TlsMode::VerifyFull);
        assert_eq!(parse("postgres://p@localhost/pathos?sslmode=disable").unwrap().tls, TlsMode::Disable);
        let pw = parse("postgres://p:secret@db/pathos").err().unwrap().to_string();
        assert!(pw.contains("ne doit pas contenir de mot de passe") && !pw.contains("secret"));
        assert!(
            parse("postgres://p@pg.exemple.be/pathos?sslmode=disable")
                .unwrap_err()
                .to_string()
                .contains("non chiffrée")
        );
        assert!(parse("postgres://p@10.0.0.5/pathos?sslmode=require").is_err());
        assert!(Settings::parse(Settings::DEFAULT_URL, None, Some("65"), None, None).is_err());
        assert!(Settings::parse(Settings::DEFAULT_URL, None, Some("0"), None, None).is_err());
        assert_eq!(Settings::parse(Settings::DEFAULT_URL, None, Some("16"), None, None).unwrap().pool, 16);
    }

    #[test]
    fn settings_never_print_the_password() {
        let s = Settings::parse(Settings::DEFAULT_URL, Some("hunter2".into()), None, None, None).unwrap();
        assert!(!format!("{s:?} {}", s.label()).contains("hunter2"));
    }

    #[test]
    fn schema_is_versioned_and_newer_refused() {
        let pool = test_pool();
        let conn = pool.get().unwrap();
        let settings = parse("postgres://test@localhost/test").unwrap();
        assert_eq!(versions(&conn).unwrap().1, schema_target());
        migrate(&conn, &settings).unwrap();
        let count: i64 = conn.query_row("SELECT COUNT(*) FROM schema_migrations", [], |r| r.get(0)).unwrap();
        assert_eq!(count, MIGRATIONS.len() as i64);
        conn.execute("INSERT INTO schema_migrations VALUES (99, 'futur', 'x', 'now')", []).unwrap();
        assert!(migrate(&conn, &settings).unwrap_err().to_string().contains("base au schéma 99"));
        conn.execute("DELETE FROM schema_migrations WHERE version = 99", []).unwrap();
        conn.execute("UPDATE schema_migrations SET checksum = 'altéré' WHERE version = 1", []).unwrap();
        assert!(migrate(&conn, &settings).unwrap_err().to_string().contains("a changé"));
    }

    /// 0010 gives every profile, provided or created by an organisation,
    /// the Applications level it had under Vulnerabilities (spec 027 FR-025).
    #[test]
    fn applications_rights_start_from_vulns() {
        let pool = test_pool();
        let conn = pool.get().unwrap();
        let provided: Vec<(i64, i64)> = conn
            .prepare("SELECT vulns::bigint, applications::bigint FROM profiles WHERE org_id IS NULL ORDER BY id")
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(provided, [(1, 1), (2, 2), (2, 2)]);

        // A base at schema 9 with an organisation's own profile, then 0010.
        let schema: String = conn.query_row("SELECT current_schema()", [], |r| r.get(0)).unwrap();
        conn.execute_batch(&format!("RESET ROLE; CREATE SCHEMA {schema}_v9; SET search_path = {schema}_v9")).unwrap();
        for (version, _, body) in MIGRATIONS.iter().filter(|m| m.0 < 10) {
            conn.execute_batch(body).unwrap_or_else(|e| panic!("évolution {version} : {e}"));
        }
        conn.execute(
            "INSERT INTO profiles (org_id, name, vulns, code, scans, connectors, machines, org_admin)
             VALUES (1, 'Auditeur', 1, 0, 1, 0, 0, 0), (1, 'Sans vulnérabilités', 0, 2, 0, 0, 2, 0)",
            [],
        )
        .unwrap();
        let (_, _, ten) = MIGRATIONS.iter().find(|m| m.0 == 10).unwrap();
        conn.execute_batch(ten).unwrap();
        let own: Vec<(String, i64)> = conn
            .prepare("SELECT name, applications::bigint FROM profiles WHERE org_id = 1 ORDER BY name")
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(own, [("Auditeur".to_owned(), 1), ("Sans vulnérabilités".to_owned(), 0)]);
    }

    #[test]
    fn parses_aws_and_local_timestamps() {
        assert!(parse_ts("2026-10-26T10:00:00Z").is_some());
        assert!(parse_ts("2026-10-26T10:00:00.123+02:00").is_some());
        assert!(parse_ts("2026-10-26T10:00:00").is_some());
        assert!(parse_ts("2026-10-26 10:00:00 UTC").is_some());
        assert!(parse_ts("").is_none());
        assert!(parse_ts("pas une date").is_none());
    }
}
