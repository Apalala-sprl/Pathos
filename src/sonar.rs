//! SonarQube: the connection (URL, optional organization for SonarQube
//! Cloud, a user token sealed with the instance key) and the links between
//! ECR repositories and SonarQube projects. Read-only on the SonarQube side:
//! Pathos only lists projects the token can browse.

use std::time::Duration;

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

use crate::crypto::SecretBox;
use crate::db::{self, sql::Connection, sql::OptionalExtension, sql::params};

const TOKEN_CONTEXT: &str = "sonar-token";
/// `api/components/search` pages (500 projects each) read at most.
const MAX_PAGES: u32 = 20;
/// Files listed per project for the usage analysis (500 per page).
pub const MAX_FILES: usize = 10_000;
/// Source files larger than this are skipped (generated or minified code).
pub const MAX_SOURCE_BYTES: usize = 1024 * 1024;

/// HTTP client for SonarQube: system roots plus `PATHOS_EXTRA_CA_FILE`,
/// `HTTPS_PROXY` / `NO_PROXY` from the environment, bounded timeouts.
pub fn http_client(extra_ca: Option<&std::path::Path>) -> Result<reqwest::Client> {
    client_builder(extra_ca)?.build().context("client HTTP SonarQube")
}

/// Shared by the SonarQube client and the network checks.
pub fn client_builder(extra_ca: Option<&std::path::Path>) -> Result<reqwest::ClientBuilder> {
    // reqwest is built without a bundled provider: use aws-lc, like the AWS SDK.
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let mut builder = reqwest::Client::builder()
        .use_rustls_tls()
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(30))
        .redirect(reqwest::redirect::Policy::none())
        .user_agent(concat!("pathos/", env!("CARGO_PKG_VERSION")));
    if let Some(path) = extra_ca {
        let pem = std::fs::read(path).with_context(|| format!("lecture de la CA {}", path.display()))?;
        for cert in reqwest::Certificate::from_pem_bundle(&pem).context("CA supplémentaire illisible")? {
            builder = builder.add_root_certificate(cert);
        }
    }
    Ok(builder)
}

/// Base URL as entered: `https://sonar.example.com` or with a context path.
pub fn normalize_url(raw: &str) -> Result<String> {
    let url = url::Url::parse(raw.trim()).context("URL SonarQube invalide")?;
    if !matches!(url.scheme(), "https" | "http") || url.host_str().is_none() {
        bail!("l'URL SonarQube doit commencer par https:// (ou http:// sur un réseau interne)");
    }
    if !url.username().is_empty() || url.password().is_some() || url.query().is_some() || url.fragment().is_some() {
        bail!("l'URL SonarQube ne doit contenir ni identifiants, ni paramètres");
    }
    Ok(url.as_str().trim_end_matches('/').to_owned())
}

fn valid_organization(org: &str) -> bool {
    (1..=255).contains(&org.len()) && org.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

/// SonarQube project keys: letters, digits, `-_.:`, at least one non-digit.
pub fn valid_project_key(key: &str) -> bool {
    (1..=400).contains(&key.len())
        && key.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ':'))
        && !key.chars().all(|c| c.is_ascii_digit())
}

/// What the UI and the API may see: never the token.
#[derive(Clone, Debug, Default, Serialize)]
pub struct Summary {
    pub present: bool,
    pub url: Option<String>,
    pub organization: Option<String>,
    pub server_version: Option<String>,
    pub validated_at: Option<String>,
    pub insecure_tls: bool,
}

#[derive(Clone, Debug)]
pub struct Server {
    pub url: String,
    pub organization: Option<String>,
    pub token: String,
    /// Accept a certificate that cannot be verified (opt-in, see `tls`).
    pub insecure_tls: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Project {
    pub key: String,
    pub name: String,
}

pub fn summary(conn: &Connection) -> Result<Summary> {
    let row = conn
        .query_row(
            "SELECT url, organization, server_version, validated_at, insecure_tls FROM sonar_connection WHERE id = 1",
            [],
            |r| {
                Ok(Summary {
                    present: true,
                    url: r.get(0)?,
                    organization: r.get(1)?,
                    server_version: r.get(2)?,
                    validated_at: r.get(3)?,
                    insecure_tls: r.get::<_, i64>(4)? != 0,
                })
            },
        )
        .optional()?;
    Ok(row.unwrap_or_default())
}

pub fn load(conn: &Connection, secrets: &SecretBox) -> Result<Option<Server>> {
    let row: Option<(String, Option<String>, String, i64)> = conn
        .query_row("SELECT url, organization, sealed, insecure_tls FROM sonar_connection WHERE id = 1", [], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
        })
        .optional()?;
    let Some((url, organization, sealed, insecure)) = row else { return Ok(None) };
    let token = String::from_utf8(secrets.open(TOKEN_CONTEXT, &sealed)?).context("jeton SonarQube illisible")?;
    Ok(Some(Server { url, organization, token, insecure_tls: insecure != 0 }))
}

pub fn store(conn: &Connection, secrets: &SecretBox, c: &Server, server_version: &str) -> Result<()> {
    conn.execute(
        "INSERT INTO sonar_connection (id, url, organization, sealed, server_version, validated_at, insecure_tls)
         VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6)
         ON CONFLICT(org_id, id) DO UPDATE SET url = excluded.url, organization = excluded.organization,
           sealed = excluded.sealed, server_version = excluded.server_version, validated_at = excluded.validated_at,
           insecure_tls = excluded.insecure_tls",
        params![
            c.url,
            c.organization,
            secrets.seal(TOKEN_CONTEXT, c.token.as_bytes()),
            server_version,
            db::now(),
            c.insecure_tls as i64
        ],
    )?;
    Ok(())
}

pub fn delete(conn: &Connection) -> Result<()> {
    conn.execute("DELETE FROM sonar_connection", [])?;
    Ok(())
}

/// Check what the user typed; an empty token keeps the stored one.
pub fn prepare(
    url: &str,
    organization: &str,
    token: &str,
    insecure_tls: bool,
    stored: Option<Server>,
) -> Result<Server> {
    let url = normalize_url(url)?;
    let organization = Some(organization.trim()).filter(|o| !o.is_empty()).map(str::to_owned);
    if organization.as_deref().is_some_and(|o| !valid_organization(o)) {
        bail!("organisation SonarQube invalide");
    }
    let token = match token.trim() {
        "" => stored.map(|s| s.token).context("jeton SonarQube requis")?,
        t if t.len() > 512 || t.chars().any(|c| c.is_whitespace() || c.is_control()) => {
            bail!("jeton SonarQube invalide")
        }
        t => t.to_owned(),
    };
    Ok(Server { url, organization, token, insecure_tls })
}

async fn get_json<T: serde::de::DeserializeOwned>(
    http: &reqwest::Client,
    c: &Server,
    path: &str,
    query: &[(&str, String)],
) -> Result<T> {
    send(http, c, path, query).await?.json().await.with_context(|| format!("réponse SonarQube inattendue sur {path}"))
}

async fn send(http: &reqwest::Client, c: &Server, path: &str, query: &[(&str, String)]) -> Result<reqwest::Response> {
    send_opt(http, c, path, query).await?.with_context(|| format!("SonarQube répond 404 Not Found sur {path}"))
}

/// Like [`send`], `None` when SonarQube answers 404 (unknown project or file).
async fn send_opt(
    http: &reqwest::Client,
    c: &Server,
    path: &str,
    query: &[(&str, String)],
) -> Result<Option<reqwest::Response>> {
    let resp = crate::tls::client(http, c.insecure_tls)
        .get(format!("{}/{path}", c.url))
        // Token as the basic-auth login: accepted by every SonarQube version and by SonarQube Cloud.
        .basic_auth(&c.token, Some(""))
        .query(query)
        .send()
        .await
        .map_err(|e| {
            let hint = crate::tls::is_certificate_error(&e).then_some(crate::tls::CERT_HINT);
            anyhow::Error::new(e).context(match hint {
                Some(h) => format!("SonarQube injoignable ({}) : {h}", c.url),
                None => format!("SonarQube injoignable ({})", c.url),
            })
        })?;
    let status = resp.status();
    if status == reqwest::StatusCode::UNAUTHORIZED {
        bail!("SonarQube refuse le jeton (401) : révoqué ou invalide");
    }
    if status == reqwest::StatusCode::FORBIDDEN {
        bail!("SonarQube refuse l'accès (403) : permissions du jeton insuffisantes");
    }
    if status.is_redirection() {
        bail!("SonarQube redirige ({status}) : vérifiez l'URL (https, chemin de contexte)");
    }
    if status == reqwest::StatusCode::NOT_FOUND {
        return Ok(None);
    }
    if !status.is_success() {
        bail!("SonarQube répond {status} sur {path}");
    }
    Ok(Some(resp))
}

fn org_param(c: &Server) -> Vec<(&'static str, String)> {
    c.organization.iter().map(|o| ("organization", o.clone())).collect()
}

/// Check the server and the token; returns the server version.
pub async fn validate(http: &reqwest::Client, c: &Server) -> Result<String> {
    #[derive(Deserialize)]
    struct Status {
        version: Option<String>,
        status: Option<String>,
    }
    #[derive(Deserialize)]
    struct Valid {
        valid: bool,
    }
    let status: Status = get_json(http, c, "api/system/status", &[]).await?;
    if status.status.as_deref().is_some_and(|s| s != "UP") {
        bail!("SonarQube n'est pas disponible (statut {})", status.status.unwrap_or_default());
    }
    let valid: Valid = get_json(http, c, "api/authentication/validate", &[]).await?;
    if !valid.valid {
        bail!("SonarQube refuse le jeton : révoqué, expiré ou invalide");
    }
    // Lists at least the first page: proves the token can browse projects.
    projects_page(http, c, 1, 1).await?;
    Ok(status.version.unwrap_or_else(|| "—".into()))
}

#[derive(Deserialize)]
struct Paging {
    total: u32,
}

#[derive(Deserialize)]
struct ComponentsPage {
    paging: Paging,
    components: Vec<Project>,
}

async fn projects_page(http: &reqwest::Client, c: &Server, page: u32, size: u32) -> Result<ComponentsPage> {
    let mut query = vec![("qualifiers", "TRK".to_owned()), ("p", page.to_string()), ("ps", size.to_string())];
    query.extend(org_param(c));
    get_json(http, c, "api/components/search", &query).await
}

/// Projects the token can browse, sorted by name.
pub async fn projects(http: &reqwest::Client, c: &Server) -> Result<Vec<Project>> {
    let mut all = Vec::new();
    for page in 1..=MAX_PAGES {
        let batch = projects_page(http, c, page, 500).await?;
        let done = batch.components.is_empty() || (page * 500) >= batch.paging.total;
        all.extend(batch.components);
        if done {
            break;
        }
    }
    all.sort_by_key(|p| p.name.to_lowercase());
    Ok(all)
}

/// A file of a project, as SonarQube indexed it.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
pub struct SourceFile {
    pub key: String,
    #[serde(default)]
    pub path: String,
    /// Version of this file when the source knows it (GitLab blob id).
    #[serde(skip)]
    pub revision: Option<String>,
}

#[derive(Deserialize)]
struct FilesPage {
    paging: Paging,
    components: Vec<SourceFile>,
}

/// Files of a project (main branch), up to [`MAX_FILES`]; `true` when the
/// list was cut.
pub async fn files(http: &reqwest::Client, c: &Server, project: &str) -> Result<(Vec<SourceFile>, bool)> {
    let mut all = Vec::new();
    let pages = MAX_FILES.div_ceil(500);
    for page in 1..=pages {
        let mut query = vec![
            ("component", project.to_owned()),
            ("qualifiers", "FIL".to_owned()),
            ("p", page.to_string()),
            ("ps", "500".to_owned()),
        ];
        query.extend(org_param(c));
        let batch: FilesPage = get_json(http, c, "api/components/tree", &query).await?;
        let total = batch.paging.total as usize;
        let empty = batch.components.is_empty();
        all.extend(batch.components.into_iter().filter(|f| !f.path.is_empty()));
        if empty || page * 500 >= total {
            return Ok((all, false));
        }
    }
    Ok((all, true))
}

/// Date of the last analysis of a project: the code index is read again
/// only when it changes.
pub async fn analysis_date(http: &reqwest::Client, c: &Server, project: &str) -> Result<Option<String>> {
    #[derive(Deserialize)]
    struct Component {
        #[serde(rename = "analysisDate")]
        analysis_date: Option<String>,
    }
    #[derive(Deserialize)]
    struct Show {
        component: Component,
    }
    let mut query = vec![("component", project.to_owned())];
    query.extend(org_param(c));
    let show: Show = get_json(http, c, "api/components/show", &query).await?;
    Ok(show.component.analysis_date)
}

/// One condition of a quality gate, as SonarQube reports it.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct GateCondition {
    /// `OK`, `WARN` (SonarQube ≤ 7.6) or `ERROR`.
    pub status: String,
    pub metric_key: String,
    #[serde(default)]
    pub comparator: Option<String>,
    #[serde(default)]
    pub error_threshold: Option<String>,
    #[serde(default)]
    pub actual_value: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Gate {
    /// `OK`, `WARN`, `ERROR` or `NONE` (no gate computed: never analysed).
    pub status: String,
    #[serde(default)]
    pub conditions: Vec<GateCondition>,
}

/// Quality gate of the project's main branch; `None` when SonarQube does not
/// know the key. Needs *Browse* on the project.
pub async fn quality_gate(http: &reqwest::Client, c: &Server, project: &str) -> Result<Option<Gate>> {
    #[derive(Deserialize)]
    struct Body {
        #[serde(rename = "projectStatus")]
        project_status: Gate,
    }
    let path = "api/qualitygates/project_status";
    let Some(resp) = send_opt(http, c, path, &[("projectKey", project.to_owned())]).await? else {
        return Ok(None);
    };
    let body: Body = resp.json().await.with_context(|| format!("réponse SonarQube inattendue sur {path}"))?;
    Ok(Some(body.project_status))
}

/// Raw content of a file: needs *See Source Code* on the project. `None`
/// when the file is larger than [`MAX_SOURCE_BYTES`].
pub async fn source(http: &reqwest::Client, c: &Server, file_key: &str) -> Result<Option<String>> {
    Ok(raw(http, c, file_key).await?.map(|b| String::from_utf8_lossy(&b).into_owned()))
}

/// Bytes of a source file; `None` when it is too large.
pub async fn raw(http: &reqwest::Client, c: &Server, file_key: &str) -> Result<Option<Vec<u8>>> {
    let resp = send(http, c, "api/sources/raw", &[("key", file_key.to_owned())]).await.map_err(|e| {
        if e.to_string().contains("(403)") {
            anyhow::anyhow!(
                "SonarQube refuse la lecture du code (403) : le jeton doit avoir « See Source Code » sur le projet"
            )
        } else {
            e
        }
    })?;
    read_capped_bytes(resp).await
}

/// Bytes of a file, `None` past [`MAX_SOURCE_BYTES`] (SonarQube, GitLab and Gitea).
pub async fn read_capped_bytes(mut resp: reqwest::Response) -> Result<Option<Vec<u8>>> {
    if resp.content_length().is_some_and(|n| n as usize > MAX_SOURCE_BYTES) {
        return Ok(None);
    }
    let mut body = Vec::new();
    while let Some(chunk) = resp.chunk().await.context("lecture du code source")? {
        body.extend_from_slice(&chunk);
        if body.len() > MAX_SOURCE_BYTES {
            return Ok(None);
        }
    }
    Ok(Some(body))
}

/// Code viewer on a file and line, for links in the UI.
pub fn code_url(base: &str, project: &str, file_key: &str, line: usize) -> String {
    let enc = |s: &str| url::form_urlencoded::byte_serialize(s.as_bytes()).collect::<String>();
    format!("{base}/code?id={}&selected={}&line={line}", enc(project), enc(file_key))
}

/// Dashboard of a project, for links in the UI.
pub fn dashboard_url(base: &str, key: &str) -> String {
    let enc: String = url::form_urlencoded::byte_serialize(key.as_bytes()).collect();
    format!("{base}/dashboard?id={enc}")
}

// ── Links ────────────────────────────────────────────────────────────────

#[derive(Clone, Debug, Serialize)]
pub struct Link {
    pub id: i64,
    pub repository_name: String,
    pub project_key: String,
    pub project_name: String,
    pub created_at: String,
    pub created_by: String,
}

pub fn links(conn: &Connection) -> Result<Vec<Link>> {
    let mut stmt = conn.prepare(
        "SELECT id, repository_name, project_key, project_name, created_at, created_by
           FROM sonar_links ORDER BY repository_name, project_name",
    )?;
    let rows = stmt.query_map([], |r| {
        Ok(Link {
            id: r.get(0)?,
            repository_name: r.get(1)?,
            project_key: r.get(2)?,
            project_name: r.get(3)?,
            created_at: r.get(4)?,
            created_by: r.get(5)?,
        })
    })?;
    Ok(rows.collect::<Result<_, _>>()?)
}

/// Link a repository to a project; `false` when the link already exists.
pub fn add_link(conn: &Connection, repository: &str, project: &Project, by: &str) -> Result<bool> {
    let n = conn.execute(
        "INSERT INTO sonar_links (repository_name, project_key, project_name, created_at, created_by)
         VALUES (?1, ?2, ?3, ?4, ?5) ON CONFLICT(org_id, repository_name, project_key) DO NOTHING",
        params![repository, project.key, project.name, db::now(), by],
    )?;
    Ok(n == 1)
}

pub fn delete_link(conn: &Connection, id: i64) -> Result<Option<Link>> {
    let link = links(conn)?.into_iter().find(|l| l.id == id);
    conn.execute("DELETE FROM sonar_links WHERE id = ?1", [id])?;
    Ok(link)
}

/// ECR repositories known to Pathos: the current scan's, plus the linked ones.
pub fn repositories(conn: &Connection) -> Result<Vec<String>> {
    let mut stmt = conn.prepare(
        "SELECT DISTINCT repository_name FROM findings
          WHERE scan_id = (SELECT id FROM scans WHERE status = 'success' ORDER BY started_at DESC, id DESC LIMIT 1)
            AND repository_name IS NOT NULL
         UNION SELECT repository_name FROM sonar_links
         ORDER BY 1",
    )?;
    let rows = stmt.query_map([], |r| r.get(0))?;
    Ok(rows.collect::<Result<_, _>>()?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urls_and_keys() {
        assert_eq!(normalize_url(" https://sonar.corp/sonar/ ").unwrap(), "https://sonar.corp/sonar");
        assert!(normalize_url("ftp://sonar.corp").is_err());
        assert!(normalize_url("https://u:p@sonar.corp").is_err());
        assert!(normalize_url("https://sonar.corp?x=1").is_err());
        assert!(valid_project_key("org.acme:billing-api"));
        assert!(!valid_project_key("12345"));
        assert!(!valid_project_key("a b"));
        assert_eq!(dashboard_url("https://s", "a:b"), "https://s/dashboard?id=a%3Ab");
    }

    #[test]
    fn token_is_sealed_and_kept_when_blank() {
        let pool = db::test_pool();
        let conn = pool.get().unwrap();
        let sb = SecretBox::from_key([3u8; 32]);
        let c = prepare("https://sonar.corp", "", "squ_secret_token", false, None).unwrap();
        store(&conn, &sb, &c, "10.7").unwrap();
        let sealed: String = conn.query_row("SELECT sealed FROM sonar_connection", [], |r| r.get(0)).unwrap();
        assert!(!sealed.contains("squ_secret_token"));
        let back = load(&conn, &sb).unwrap().unwrap();
        assert_eq!(back.token, "squ_secret_token");
        let again = prepare("https://sonar.corp", "acme", "", false, Some(back)).unwrap();
        assert_eq!((again.token.as_str(), again.organization.as_deref()), ("squ_secret_token", Some("acme")));
        assert!(prepare("https://sonar.corp", "", "", false, None).is_err());
        assert!(summary(&conn).unwrap().present);
    }

    #[test]
    fn links_are_unique_per_pair() {
        let pool = db::test_pool();
        let conn = pool.get().unwrap();
        let p = Project { key: "acme:api".into(), name: "API".into() };
        assert!(add_link(&conn, "team/api", &p, "alice").unwrap());
        assert!(!add_link(&conn, "team/api", &p, "bob").unwrap());
        let all = links(&conn).unwrap();
        assert_eq!(all.len(), 1);
        assert_eq!(repositories(&conn).unwrap(), ["team/api"]);
        assert_eq!(delete_link(&conn, all[0].id).unwrap().unwrap().created_by, "alice");
        assert!(links(&conn).unwrap().is_empty());
    }
}
