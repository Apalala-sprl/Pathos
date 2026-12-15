//! Network checks for the administrator: is there a proxy, does it answer,
//! can the container resolve and reach AWS, SonarQube or any http(s) target,
//! directly and through the proxy. The container image has no shell tools,
//! so this is the only way to see the network from Pathos' side.
//!
//! The PostgreSQL server is checked too (DNS, TCP, TLS offer), without
//! logging in: no password is involved.
//!
//! Only the status line of a response is kept, never its body.

use std::error::Error as _;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use serde::Serialize;
use url::Url;

use crate::config::Config;
use crate::db::{Settings as DbSettings, TlsMode};

const DNS_TIMEOUT: Duration = Duration::from_secs(5);
const TCP_TIMEOUT: Duration = Duration::from_secs(5);
const HTTP_CONNECT_TIMEOUT: Duration = Duration::from_secs(8);
const HTTP_TIMEOUT: Duration = Duration::from_secs(15);
/// Targets checked in one run.
pub const MAX_TARGETS: usize = 10;

#[derive(Clone, Debug, Serialize)]
pub struct Check {
    pub label: String,
    pub ok: bool,
    pub detail: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
    pub ms: u64,
}

impl Check {
    fn new(label: impl Into<String>, started: Instant, result: Result<String, String>) -> Self {
        let ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        match result {
            Ok(detail) => Self { label: label.into(), ok: true, detail, hint: None, ms },
            Err(detail) => Self { label: label.into(), ok: false, hint: hint(&detail), detail, ms },
        }
    }
}

#[derive(Debug, Serialize)]
pub struct ProxyReport {
    /// Proxy variables as the process sees them, credentials masked.
    pub variables: Vec<(String, String)>,
    pub extra_ca: Option<String>,
    /// `nameserver` lines of the container's resolv.conf.
    pub resolvers: Vec<String>,
    pub checks: Vec<Check>,
}

#[derive(Debug, Serialize)]
pub struct TargetReport {
    pub url: String,
    /// Proxy Pathos uses for this target (after `NO_PROXY`), masked.
    pub proxy: Option<String>,
    pub checks: Vec<Check>,
}

#[derive(Debug, Serialize)]
pub struct Report {
    pub proxy: ProxyReport,
    pub targets: Vec<TargetReport>,
}

impl Report {
    pub fn failures(&self) -> usize {
        self.proxy.checks.iter().chain(self.targets.iter().flat_map(|t| &t.checks)).filter(|c| !c.ok).count()
    }
}

// ── proxy environment ───────────────────────────────────────────────────

#[derive(Clone, Debug, Default)]
pub struct ProxyEnv {
    pub https: Option<String>,
    pub http: Option<String>,
    pub all: Option<String>,
    pub no_proxy: Vec<String>,
}

impl ProxyEnv {
    pub fn from_env() -> Self {
        Self::from_lookup(|name| std::env::var(name).ok())
    }

    /// Upper case first, then lower case, like curl and the AWS SDK.
    pub fn from_lookup(get: impl Fn(&str) -> Option<String>) -> Self {
        let read = |name: &str| {
            get(name).or_else(|| get(&name.to_ascii_lowercase())).map(|v| v.trim().to_owned()).filter(|v| !v.is_empty())
        };
        Self {
            https: read("HTTPS_PROXY"),
            http: read("HTTP_PROXY"),
            all: read("ALL_PROXY"),
            no_proxy: read("NO_PROXY")
                .map(|v| v.split(',').map(|e| e.trim().to_ascii_lowercase()).filter(|e| !e.is_empty()).collect())
                .unwrap_or_default(),
        }
    }

    pub fn variables(&self) -> Vec<(String, String)> {
        let mut out = Vec::new();
        for (name, value) in [("HTTPS_PROXY", &self.https), ("HTTP_PROXY", &self.http), ("ALL_PROXY", &self.all)] {
            out.push((name.to_owned(), value.as_deref().map_or_else(|| "(non défini)".to_owned(), mask)));
        }
        out.push((
            "NO_PROXY".to_owned(),
            if self.no_proxy.is_empty() { "(non défini)".to_owned() } else { self.no_proxy.join(",") },
        ));
        out
    }

    /// Distinct proxies configured, whatever the scheme.
    fn proxies(&self) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for p in [&self.https, &self.http, &self.all].into_iter().flatten() {
            if !out.contains(p) {
                out.push(p.clone());
            }
        }
        out
    }

    /// `NO_PROXY` match: `*`, exact host or IP, or a domain suffix
    /// (`example.com` and `.example.com` both cover `a.example.com`).
    pub fn bypassed(&self, host: &str) -> bool {
        let host = host.trim_start_matches('[').trim_end_matches(']').to_ascii_lowercase();
        self.no_proxy.iter().any(|entry| {
            let entry = entry.trim_start_matches("*.").trim_start_matches('.');
            entry == "*" || host == entry || host.ends_with(&format!(".{entry}"))
        })
    }

    /// The proxy Pathos would use for this URL.
    pub fn for_url(&self, url: &Url) -> Option<String> {
        if self.bypassed(url.host_str().unwrap_or_default()) {
            return None;
        }
        let specific = if url.scheme() == "https" { &self.https } else { &self.http };
        specific.clone().or_else(|| self.all.clone())
    }
}

/// Proxy URL with any credentials masked.
pub fn mask(raw: &str) -> String {
    match Url::parse(raw) {
        Ok(mut url) => {
            if !url.username().is_empty() {
                let _ = url.set_username("***");
            }
            if url.password().is_some() {
                let _ = url.set_password(Some("***"));
            }
            url.to_string().trim_end_matches('/').to_owned()
        }
        Err(_) => "(valeur illisible)".to_owned(),
    }
}

// ── targets ─────────────────────────────────────────────────────────────

/// `https://host`, `http://10.0.0.1:8080/path`, or a bare host / IP (taken as https).
pub fn parse_target(raw: &str) -> Result<Url> {
    let raw = raw.trim();
    if raw.is_empty() || raw.len() > 512 {
        bail!("cible vide ou trop longue");
    }
    let with_scheme = if raw.contains("://") { raw.to_owned() } else { format!("https://{raw}") };
    let url = Url::parse(&with_scheme).with_context(|| format!("cible invalide : {raw}"))?;
    if !matches!(url.scheme(), "http" | "https") || url.host_str().is_none() {
        bail!("cible invalide : {raw} (http:// ou https:// uniquement)");
    }
    if !url.username().is_empty() || url.password().is_some() {
        bail!("cible invalide : {raw} (pas d'identifiants dans l'URL)");
    }
    Ok(url)
}

/// What Pathos itself talks to: Identity Center, STS, Inspector, SonarQube, GitLab, Microsoft.
pub fn default_targets(config: &Config, code_urls: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(sso) = &config.sso {
        out.push(format!("https://oidc.{}.amazonaws.com", sso.region));
        out.push(format!("https://portal.sso.{}.amazonaws.com", sso.region));
        out.push(sso.start_url.clone());
    }
    out.push(format!("https://sts.{}.amazonaws.com", config.aws_region));
    out.push(format!("https://inspector2.{}.amazonaws.com", config.aws_region));
    out.extend(code_urls.iter().cloned());
    if config.defender {
        match &config.defender_endpoint {
            Some(fake) => out.push(fake.clone()),
            None => out.extend(crate::defender::HOSTS.iter().map(|h| (*h).to_owned())),
        }
    }
    out.dedup();
    out
}

// ── checks ──────────────────────────────────────────────────────────────

/// `database`, when given, comes first in the report.
pub async fn run(extra_ca: Option<&Path>, database: Option<&DbSettings>, targets: Vec<Url>) -> Report {
    let env = ProxyEnv::from_env();
    let proxy = proxy_report(&env, extra_ca).await;
    let database = match database {
        Some(settings) => Some(check_database(settings).await),
        None => None,
    };
    let mut set = tokio::task::JoinSet::new();
    for (index, url) in targets.into_iter().enumerate() {
        let env = env.clone();
        let extra_ca = extra_ca.map(Path::to_path_buf);
        set.spawn(async move { (index, check_target(&env, extra_ca.as_deref(), url).await) });
    }
    let mut reports: Vec<(usize, TargetReport)> = set.join_all().await;
    reports.sort_by_key(|(i, _)| *i);
    Report { proxy, targets: database.into_iter().chain(reports.into_iter().map(|(_, r)| r)).collect() }
}

/// DNS, TCP and the TLS offer of the PostgreSQL server (SSLRequest), never a
/// login. PostgreSQL does not go through the HTTP proxy.
async fn check_database(settings: &DbSettings) -> TargetReport {
    let url = format!("postgres://{}:{}/{} (base de données)", settings.host, settings.port, settings.dbname);
    if settings.host.starts_with('/') {
        let checks = vec![Check {
            label: "Socket Unix".into(),
            ok: true,
            detail: format!("{} : pas de test réseau", settings.host),
            hint: None,
            ms: 0,
        }];
        return TargetReport { url, proxy: None, checks };
    }
    let mut checks = Vec::new();
    let (dns, addrs) = resolve("DNS", &settings.host, settings.port).await;
    checks.push(dns);
    if let Some(addr) = addrs.first() {
        let check = tcp(&format!("TCP {addr}"), *addr).await;
        let reachable = check.ok;
        checks.push(check);
        if reachable {
            checks.push(tls_offer(*addr, settings.tls).await);
        }
    }
    TargetReport { url, proxy: None, checks }
}

/// Sends PostgreSQL's SSLRequest and reads the one-byte answer.
async fn tls_offer(addr: SocketAddr, mode: TlsMode) -> Check {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    const SSL_REQUEST: [u8; 8] = [0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f];
    let started = Instant::now();
    let probe = async {
        let mut stream = tokio::net::TcpStream::connect(addr).await?;
        stream.write_all(&SSL_REQUEST).await?;
        let mut answer = [0u8; 1];
        stream.read_exact(&mut answer).await?;
        Ok::<u8, std::io::Error>(answer[0])
    };
    let answer = match tokio::time::timeout(TCP_TIMEOUT, probe).await {
        Ok(Ok(byte)) => byte,
        Ok(Err(err)) => return Check::new("TLS", started, Err(format!("pas de réponse PostgreSQL : {err}"))),
        Err(_) => return Check::new("TLS", started, Err("réponse PostgreSQL : délai dépassé (5 s)".into())),
    };
    Check::new("TLS", started, tls_verdict(answer, mode))
}

fn tls_verdict(answer: u8, mode: TlsMode) -> Result<String, String> {
    let mode_label = mode.label();
    match (answer, mode) {
        (b'S', TlsMode::Disable) => Ok("le serveur propose TLS, mais sslmode=disable : connexion en clair".into()),
        (b'S', _) => Ok(format!("le serveur propose TLS (sslmode={mode_label})")),
        (b'N', TlsMode::VerifyFull) => {
            Err("le serveur refuse TLS alors que sslmode=verify-full : la connexion échouera".into())
        }
        (b'N', _) => Ok(format!("le serveur n'offre pas TLS : connexion en clair (sslmode={mode_label})")),
        (other, _) => Err(format!("réponse inattendue (0x{other:02x}) : ce port n'est pas un serveur PostgreSQL ?")),
    }
}

async fn proxy_report(env: &ProxyEnv, extra_ca: Option<&Path>) -> ProxyReport {
    let mut checks = Vec::new();
    let extra = extra_ca.map(|p| {
        let state = match std::fs::read(p) {
            Ok(pem) => match reqwest::Certificate::from_pem_bundle(&pem) {
                Ok(certs) => format!("{} certificat(s)", certs.len()),
                Err(_) => "illisible".to_owned(),
            },
            Err(err) => format!("absent ({err})"),
        };
        format!("{} — {state}", p.display())
    });
    let proxies = env.proxies();
    if proxies.is_empty() {
        checks.push(Check {
            label: "Proxy".into(),
            ok: true,
            detail: "aucun proxy configuré : accès direct".into(),
            hint: None,
            ms: 0,
        });
    }
    for raw in proxies {
        let shown = mask(&raw);
        let url = match Url::parse(&raw) {
            Ok(url) if url.host_str().is_some() => url,
            _ => {
                checks.push(Check {
                    label: format!("Proxy {shown}"),
                    ok: false,
                    detail: "URL de proxy invalide (attendu : http://hôte:port)".into(),
                    hint: None,
                    ms: 0,
                });
                continue;
            }
        };
        let host = url.host_str().unwrap_or_default().to_owned();
        let port = url.port_or_known_default().unwrap_or(3128);
        if is_loopback(&host) {
            checks.push(Check {
                label: format!("Proxy {shown}"),
                ok: false,
                detail: format!("{host} désigne le conteneur lui-même, pas la machine hôte"),
                hint: Some(
                    "Un proxy local de l'hôte (px, cntlm…) se joint depuis le conteneur par host.docker.internal \
                     ou l'adresse IP de l'hôte, et doit écouter sur cette interface."
                        .into(),
                ),
                ms: 0,
            });
        }
        let (dns, addrs) = resolve(&format!("DNS du proxy {host}"), &host, port).await;
        checks.push(dns);
        if let Some(addr) = addrs.first() {
            checks.push(tcp(&format!("TCP vers le proxy {addr}"), *addr).await);
        }
    }
    ProxyReport { variables: env.variables(), extra_ca: extra, resolvers: resolvers(), checks }
}

async fn check_target(env: &ProxyEnv, extra_ca: Option<&Path>, url: Url) -> TargetReport {
    let host = url.host_str().unwrap_or_default().to_owned();
    let port = url.port_or_known_default().unwrap_or(443);
    let used = env.for_url(&url);
    let mut checks = Vec::new();

    let (dns, addrs) = resolve("DNS", &host, port).await;
    checks.push(dns);
    if let Some(addr) = addrs.first() {
        checks.push(tcp(&format!("TCP direct {addr}"), *addr).await);
    }
    checks.push(http(direct_client(extra_ca), &url, "HTTP direct").await);
    for proxy in env.proxies() {
        let label = format!("HTTP via {}", mask(&proxy));
        checks.push(http(proxied_client(extra_ca, &proxy), &url, &label).await);
    }
    TargetReport { url: url.to_string(), proxy: used.as_deref().map(mask), checks }
}

fn is_loopback(host: &str) -> bool {
    let host = host.trim_start_matches('[').trim_end_matches(']');
    host.eq_ignore_ascii_case("localhost") || host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

async fn resolve(label: &str, host: &str, port: u16) -> (Check, Vec<SocketAddr>) {
    let started = Instant::now();
    let lookup =
        tokio::time::timeout(DNS_TIMEOUT, tokio::net::lookup_host((host.trim_matches(['[', ']']), port))).await;
    match lookup {
        Ok(Ok(addrs)) => {
            let addrs: Vec<SocketAddr> = addrs.collect();
            let shown: Vec<String> = addrs.iter().take(4).map(|a| a.ip().to_string()).collect();
            (Check::new(label, started, Ok(shown.join(", "))), addrs)
        }
        Ok(Err(err)) => (Check::new(label, started, Err(format!("résolution impossible : {err}"))), Vec::new()),
        Err(_) => (Check::new(label, started, Err("résolution DNS : délai dépassé (5 s)".into())), Vec::new()),
    }
}

async fn tcp(label: &str, addr: SocketAddr) -> Check {
    let started = Instant::now();
    let result = match tokio::time::timeout(TCP_TIMEOUT, tokio::net::TcpStream::connect(addr)).await {
        Ok(Ok(_)) => Ok("connexion établie".to_owned()),
        Ok(Err(err)) => Err(format!("connexion refusée ou impossible : {err}")),
        Err(_) => Err("connexion : délai dépassé (5 s)".to_owned()),
    };
    Check::new(label, started, result)
}

fn base(extra_ca: Option<&Path>) -> Result<reqwest::ClientBuilder> {
    Ok(crate::sonar::client_builder(extra_ca)?.connect_timeout(HTTP_CONNECT_TIMEOUT).timeout(HTTP_TIMEOUT))
}

fn direct_client(extra_ca: Option<&Path>) -> Result<reqwest::Client> {
    Ok(base(extra_ca)?.no_proxy().build()?)
}

fn proxied_client(extra_ca: Option<&Path>, proxy: &str) -> Result<reqwest::Client> {
    let proxy = reqwest::Proxy::all(proxy).context("URL de proxy invalide")?;
    Ok(base(extra_ca)?.proxy(proxy).build()?)
}

async fn http(client: Result<reqwest::Client>, url: &Url, label: &str) -> Check {
    let started = Instant::now();
    let client = match client {
        Ok(client) => client,
        Err(err) => return Check::new(label, started, Err(format!("{err:#}"))),
    };
    let result = match client.get(url.clone()).send().await {
        Ok(resp) if resp.status() == reqwest::StatusCode::PROXY_AUTHENTICATION_REQUIRED => {
            Err("HTTP 407 : le proxy demande une authentification".to_owned())
        }
        Ok(resp) => {
            let server = resp
                .headers()
                .get(reqwest::header::SERVER)
                .and_then(|v| v.to_str().ok())
                .map(|s| format!(", serveur {}", s.chars().take(60).collect::<String>()))
                .unwrap_or_default();
            Ok(format!("réponse HTTP {}{server}", resp.status().as_u16()))
        }
        Err(err) => Err(error_chain(&err)),
    };
    Check::new(label, started, result)
}

/// reqwest hides the cause behind "error sending request": walk the chain.
fn error_chain(err: &reqwest::Error) -> String {
    let mut parts = vec![err.to_string()];
    let mut source = err.source();
    while let Some(cause) = source {
        let text = cause.to_string();
        if !parts.iter().any(|p| p.contains(&text)) {
            parts.push(text);
        }
        source = cause.source();
    }
    parts.join(" : ")
}

fn hint(detail: &str) -> Option<String> {
    let d = detail.to_ascii_lowercase();
    let text = if d.contains("unknownissuer") || d.contains("unknown issuer") || d.contains("invalid peer certificate")
    {
        "Certificat non reconnu : le proxy intercepte probablement TLS. Montez la CA d'entreprise dans le conteneur \
         et indiquez-la dans PATHOS_EXTRA_CA_FILE."
    } else if d.contains("407") {
        "Ajoutez les identifiants au proxy : HTTPS_PROXY=http://utilisateur:motdepasse@proxy:port."
    } else if d.contains("résolution") || d.contains("dns error") || d.contains("failed to lookup") {
        "Le conteneur ne résout pas ce nom. Sans proxy, vérifiez le DNS de Docker (option dns du compose) ; \
         avec un proxy, seul le nom du proxy doit être résolu."
    } else if d.contains("refus") || d.contains("refused") {
        "La machine répond mais rien n'écoute sur ce port, ou un pare-feu rejette la connexion."
    } else if d.contains("throughput") {
        "La connexion s'ouvre puis plus rien ne passe. Avec un VPN sur l'hôte, c'est typiquement le MTU : \
         réduisez celui du réseau Docker (driver_opts com.docker.network.driver.mtu: 1400 dans le compose). \
         Sinon, un proxy accepte la connexion sans la relayer."
    } else if d.contains("délai") || d.contains("deadline") || d.contains("timed out") || d.contains("timeout") {
        "Aucune réponse : trafic bloqué (pare-feu, VPN de l'hôte non partagé avec Docker) ou un proxy est \
         nécessaire pour sortir. Si la connexion TCP réussit mais que HTTPS expire, suspectez le MTU \
         (com.docker.network.driver.mtu: 1400 dans le compose)."
    } else {
        return None;
    };
    Some(text.to_owned())
}

fn resolvers() -> Vec<String> {
    std::fs::read_to_string("/etc/resolv.conf")
        .map(|text| {
            text.lines().filter_map(|l| l.trim().strip_prefix("nameserver")).map(|s| s.trim().to_owned()).collect()
        })
        .unwrap_or_default()
}

/// Plain-text rendering for the CLI and the journal.
pub fn render_text(report: &Report) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    let _ = writeln!(out, "== Proxy ==");
    for (name, value) in &report.proxy.variables {
        let _ = writeln!(out, "{name:<12} {value}");
    }
    let _ = writeln!(out, "{:<12} {}", "CA en plus", report.proxy.extra_ca.as_deref().unwrap_or("(aucune)"));
    let _ = writeln!(
        out,
        "{:<12} {}",
        "DNS",
        if report.proxy.resolvers.is_empty() { "(inconnu)".to_owned() } else { report.proxy.resolvers.join(", ") }
    );
    write_checks(&mut out, &report.proxy.checks);
    for target in &report.targets {
        let _ = writeln!(
            out,
            "\n== {} ==  (Pathos passe par : {})",
            target.url,
            target.proxy.as_deref().unwrap_or("accès direct")
        );
        write_checks(&mut out, &target.checks);
    }
    out
}

fn write_checks(out: &mut String, checks: &[Check]) {
    use std::fmt::Write as _;
    for c in checks {
        let _ = writeln!(out, "  [{}] {} ({} ms) : {}", if c.ok { "OK" } else { "KO" }, c.label, c.ms, c.detail);
        if let Some(hint) = &c.hint {
            let _ = writeln!(out, "       → {hint}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env(pairs: &[(&str, &str)]) -> ProxyEnv {
        let map: std::collections::HashMap<String, String> =
            pairs.iter().map(|(k, v)| ((*k).to_owned(), (*v).to_owned())).collect();
        ProxyEnv::from_lookup(|name| map.get(name).cloned())
    }

    #[test]
    fn proxy_selection_honours_no_proxy() {
        let e = env(&[("https_proxy", "http://proxy.corp:8080"), ("NO_PROXY", "localhost, .spw.wallonie.be,10.1.2.3")]);
        let aws = Url::parse("https://oidc.eu-west-3.amazonaws.com").unwrap();
        let sonar = Url::parse("https://sonarqube.spw.wallonie.be").unwrap();
        let ip = Url::parse("https://10.1.2.3/").unwrap();
        let plain = Url::parse("http://example.com").unwrap();
        assert_eq!(e.for_url(&aws).as_deref(), Some("http://proxy.corp:8080"));
        assert_eq!(e.for_url(&sonar), None);
        assert_eq!(e.for_url(&ip), None);
        assert_eq!(e.for_url(&plain), None, "no HTTP_PROXY nor ALL_PROXY");
        assert!(env(&[("NO_PROXY", "*")]).bypassed("anything"));
    }

    #[test]
    fn proxy_credentials_are_masked() {
        assert_eq!(mask("http://bob:s3cret@proxy:3128"), "http://***:***@proxy:3128");
        assert_eq!(mask("http://proxy:3128/"), "http://proxy:3128");
        let e = env(&[("HTTPS_PROXY", "http://bob:s3cret@proxy:3128")]);
        assert!(!format!("{:?}", e.variables()).contains("s3cret"));
    }

    #[test]
    fn targets_are_http_or_https_only() {
        assert_eq!(
            parse_target("sts.eu-west-3.amazonaws.com").unwrap().as_str(),
            "https://sts.eu-west-3.amazonaws.com/"
        );
        assert_eq!(parse_target("http://10.0.0.1:8080/x").unwrap().port(), Some(8080));
        assert!(parse_target("ftp://host").is_err());
        assert!(parse_target("file:///etc/passwd").is_err());
        assert!(parse_target("https://user:pw@host").is_err());
        assert!(parse_target("").is_err());
    }

    #[test]
    fn loopback_proxies_are_flagged() {
        assert!(is_loopback("127.0.0.1"));
        assert!(is_loopback("localhost"));
        assert!(is_loopback("[::1]"));
        assert!(!is_loopback("host.docker.internal"));
    }

    #[test]
    fn hints_name_the_likely_cause() {
        assert!(hint("invalid peer certificate: UnknownIssuer").unwrap().contains("PATHOS_EXTRA_CA_FILE"));
        assert!(hint("connexion : délai dépassé (5 s)").unwrap().contains("bloqué"));
        assert!(hint("réponse HTTP 404").is_none());
    }

    #[test]
    fn tls_offer_is_judged_against_the_mode() {
        assert!(tls_verdict(b'S', TlsMode::VerifyFull).is_ok());
        assert!(tls_verdict(b'N', TlsMode::VerifyFull).is_err());
        assert!(tls_verdict(b'N', TlsMode::Prefer).unwrap().contains("en clair"));
        assert!(tls_verdict(b'S', TlsMode::Disable).unwrap().contains("en clair"));
        assert!(tls_verdict(b'H', TlsMode::Prefer).is_err());
    }

    #[tokio::test]
    async fn tls_offer_reads_the_server_answer() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = [0u8; 8];
            socket.read_exact(&mut request).await.unwrap();
            assert_eq!(request, [0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f]);
            socket.write_all(b"N").await.unwrap();
        });
        let check = tls_offer(addr, TlsMode::VerifyFull).await;
        assert!(!check.ok, "{}", check.detail);
        assert!(check.detail.contains("verify-full"));
    }

    #[tokio::test]
    async fn refused_port_is_reported() {
        // Bind then drop: the port is free and refuses connections.
        let addr = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
        let check = tcp("TCP", addr).await;
        assert!(!check.ok);
        assert!(check.hint.is_some());
    }
}
