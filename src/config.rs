//! Configuration, read once from the environment at startup.
//!
//! Every secret can also be given as `<NAME>_FILE` (Docker / Compose secrets),
//! which wins over the plain variable so a secret never has to sit in
//! `docker inspect` output.

use std::net::SocketAddr;
use std::path::PathBuf;

use anyhow::{Context, Result, bail};

#[derive(Clone, Debug)]
pub struct SsoConfig {
    pub start_url: String,
    pub region: String,
    pub account_id: String,
    pub role_name: String,
}

#[derive(Clone)]
pub struct Config {
    pub listen: SocketAddr,
    pub data_dir: PathBuf,
    /// SQLite file of a 1.x installation: only the default source of `pathos migrate-sqlite`.
    pub db_path: PathBuf,
    pub database: crate::db::Settings,
    pub aws_region: String,
    pub scan_interval_hours: f64,
    pub sso: Option<SsoConfig>,
    /// Extra PEM bundle trusted on top of the system roots (TLS-intercepting proxy).
    pub extra_ca_file: Option<PathBuf>,
    pub secret_key: Option<String>,
    pub admin_user: String,
    pub admin_password: Option<String>,
    pub api_token: Option<String>,
    pub cookie_secure: bool,
    pub session_hours: i64,
    /// Trust `X-Forwarded-For` for the login rate limiter (only behind a reverse proxy).
    pub trust_proxy: bool,
    pub hsts: bool,
    /// Support address offered on the diagnostic page (`mailto:`).
    pub support_email: Option<String>,
    /// Issue tracker or support portal offered on the diagnostic page.
    pub support_url: Option<String>,
    /// Daily check of the versions published on ghcr.io.
    pub update_check: bool,
    /// Vulnerable functions looked up on OSV.dev and GitHub (CVE id only).
    pub advisory_lookup: bool,
    /// Microsoft Defender connector allowed (`PATHOS_DEFENDER=false`: no call to Microsoft).
    pub defender: bool,
    /// One server in place of the Microsoft hosts, for the demo (http only on loopback).
    pub defender_endpoint: Option<String>,
}

impl std::fmt::Debug for Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Config")
            .field("listen", &self.listen)
            .field("db_path", &self.db_path)
            .field("database", &self.database)
            .field("aws_region", &self.aws_region)
            .field("scan_interval_hours", &self.scan_interval_hours)
            .field("sso", &self.sso)
            .field("extra_ca_file", &self.extra_ca_file)
            .field("cookie_secure", &self.cookie_secure)
            .field("trust_proxy", &self.trust_proxy)
            .field("hsts", &self.hsts)
            .field("session_hours", &self.session_hours)
            .field("api_token", &self.api_token.is_some())
            .field("support_email", &self.support_email.is_some())
            .field("update_check", &self.update_check)
            .field("advisory_lookup", &self.advisory_lookup)
            .field("defender", &self.defender)
            .field("defender_endpoint", &self.defender_endpoint)
            .finish_non_exhaustive()
    }
}

fn var(name: &str) -> Option<String> {
    std::env::var(name).ok().map(|v| v.trim().to_owned()).filter(|v| !v.is_empty())
}

/// `NAME_FILE` first (content of the file, trimmed), then `NAME`.
pub fn secret(name: &str) -> Result<Option<String>> {
    if let Some(path) = var(&format!("{name}_FILE")) {
        let raw = std::fs::read_to_string(&path).with_context(|| format!("lecture de {name}_FILE ({path})"))?;
        let value = raw.trim().to_owned();
        if value.is_empty() {
            bail!("{name}_FILE ({path}) est vide");
        }
        return Ok(Some(value));
    }
    Ok(var(name))
}

fn flag(name: &str, default: bool) -> Result<bool> {
    match var(name).as_deref().map(str::to_ascii_lowercase).as_deref() {
        None => Ok(default),
        Some("1" | "true" | "yes" | "on") => Ok(true),
        Some("0" | "false" | "no" | "off") => Ok(false),
        Some(other) => bail!("{name} : valeur booléenne invalide « {other} »"),
    }
}

impl Config {
    pub fn from_env() -> Result<Self> {
        let listen: SocketAddr = var("PATHOS_LISTEN")
            .unwrap_or_else(|| "0.0.0.0:8090".into())
            .parse()
            .context("PATHOS_LISTEN doit être de la forme 0.0.0.0:8090")?;
        let data_dir = PathBuf::from(var("PATHOS_DATA_DIR").unwrap_or_else(|| "/data".into()));
        let db_path = var("PATHOS_DB_PATH").map(PathBuf::from).unwrap_or_else(|| data_dir.join("pathos.db"));

        let scan_interval_hours = match var("PATHOS_SCAN_INTERVAL_HOURS") {
            None => 24.0,
            Some(raw) => raw
                .parse::<f64>()
                .ok()
                .filter(|h| h.is_finite() && *h >= 0.0)
                .context("PATHOS_SCAN_INTERVAL_HOURS doit être un nombre ≥ 0 (0 = désactivé)")?,
        };

        let aws_region = var("PATHOS_AWS_REGION").or_else(|| var("AWS_REGION")).unwrap_or_else(|| "eu-west-3".into());

        let sso = match var("PATHOS_SSO_START_URL") {
            None => None,
            Some(start_url) => {
                let parsed = url::Url::parse(&start_url).context("PATHOS_SSO_START_URL invalide")?;
                if parsed.scheme() != "https" {
                    bail!("PATHOS_SSO_START_URL doit être en https");
                }
                let account_id = var("PATHOS_SSO_ACCOUNT_ID")
                    .context("PATHOS_SSO_ACCOUNT_ID est requis avec PATHOS_SSO_START_URL")?;
                if account_id.len() != 12 || !account_id.chars().all(|c| c.is_ascii_digit()) {
                    bail!("PATHOS_SSO_ACCOUNT_ID doit compter 12 chiffres");
                }
                Some(SsoConfig {
                    start_url,
                    region: var("PATHOS_SSO_REGION").unwrap_or_else(|| aws_region.clone()),
                    account_id,
                    role_name: var("PATHOS_SSO_ROLE_NAME")
                        .context("PATHOS_SSO_ROLE_NAME est requis avec PATHOS_SSO_START_URL")?,
                })
            }
        };

        let public_https =
            var("PATHOS_PUBLIC_URL").map(|u| u.to_ascii_lowercase().starts_with("https://")).unwrap_or(false);

        let session_hours = var("PATHOS_SESSION_HOURS")
            .map(|v| v.parse::<i64>())
            .transpose()
            .context("PATHOS_SESSION_HOURS doit être un entier")?
            .unwrap_or(12)
            .clamp(1, 24 * 30);

        let support_email = var("PATHOS_SUPPORT_EMAIL");
        if let Some(email) = &support_email
            && (email.len() > 254 || email.matches('@').count() != 1 || email.contains(['?', '&', '<', '>', ' ']))
        {
            bail!("PATHOS_SUPPORT_EMAIL n'est pas une adresse e-mail valide");
        }
        let support_url = var("PATHOS_SUPPORT_URL");
        if let Some(u) = &support_url {
            let parsed = url::Url::parse(u).context("PATHOS_SUPPORT_URL invalide")?;
            if parsed.scheme() != "https" {
                bail!("PATHOS_SUPPORT_URL doit être en https");
            }
        }

        let defender_endpoint = var("PATHOS_DEFENDER_ENDPOINT");
        if let Some(raw) = &defender_endpoint {
            let u = url::Url::parse(raw).context("PATHOS_DEFENDER_ENDPOINT invalide")?;
            let local = matches!(u.host_str(), Some("127.0.0.1" | "localhost" | "[::1]"));
            if !(u.scheme() == "https" || (u.scheme() == "http" && local)) {
                bail!("PATHOS_DEFENDER_ENDPOINT doit être en https (http seulement sur 127.0.0.1)");
            }
        }

        let api_token = secret("PATHOS_API_TOKEN")?;
        if let Some(token) = &api_token
            && token.len() < 32
        {
            bail!("PATHOS_API_TOKEN doit compter au moins 32 caractères");
        }

        let extra_ca_file = var("PATHOS_EXTRA_CA_FILE").map(PathBuf::from);
        let database = crate::db::Settings::from_env(extra_ca_file.clone())?;

        Ok(Self {
            listen,
            data_dir,
            db_path,
            database,
            aws_region,
            scan_interval_hours,
            sso,
            extra_ca_file,
            secret_key: secret("PATHOS_SECRET_KEY")?,
            admin_user: var("PATHOS_ADMIN_USER").unwrap_or_else(|| "admin".into()),
            admin_password: secret("PATHOS_ADMIN_PASSWORD")?,
            api_token,
            cookie_secure: flag("PATHOS_COOKIE_SECURE", public_https)?,
            session_hours,
            trust_proxy: flag("PATHOS_TRUST_PROXY", false)?,
            hsts: flag("PATHOS_HSTS", public_https)?,
            support_email,
            support_url,
            update_check: flag("PATHOS_UPDATE_CHECK", true)?,
            advisory_lookup: flag("PATHOS_ADVISORY_LOOKUP", true)?,
            defender: flag("PATHOS_DEFENDER", true)?,
            defender_endpoint,
        })
    }
}
