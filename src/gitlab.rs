//! GitLab: a second, independent way to read the code of the projects that
//! build the images (useful when SonarQube is down or does not index a
//! project). Connection = URL + access token sealed with the instance key;
//! read-only (`read_api`). Links reuse the image ↔ project table with keys
//! `gitlab:<project id>`.

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

use crate::crypto::SecretBox;
use crate::db::{self, sql::Connection, sql::OptionalExtension, sql::params};
use crate::sonar::{MAX_FILES, SourceFile};

const TOKEN_CONTEXT: &str = "gitlab-token";
/// Project list pages (100 projects each) read at most.
const MAX_PAGES: u32 = 30;
/// Prefix of GitLab project keys in the links table.
pub const KEY_PREFIX: &str = "gitlab:";

pub fn link_key(id: u64) -> String {
    format!("{KEY_PREFIX}{id}")
}

/// Project id of a `gitlab:<id>` link key.
pub fn project_id(key: &str) -> Option<u64> {
    key.strip_prefix(KEY_PREFIX)?.parse().ok()
}

/// `https://gitlab.example.com` or with a relative root (`/gitlab`).
pub fn normalize_url(raw: &str) -> Result<String> {
    let url = url::Url::parse(raw.trim()).context("URL GitLab invalide")?;
    if !matches!(url.scheme(), "https" | "http") || url.host_str().is_none() {
        bail!("l'URL GitLab doit commencer par https:// (ou http:// sur un réseau interne)");
    }
    if !url.username().is_empty() || url.password().is_some() || url.query().is_some() || url.fragment().is_some() {
        bail!("l'URL GitLab ne doit contenir ni identifiants, ni paramètres");
    }
    Ok(url.as_str().trim_end_matches('/').to_owned())
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct Summary {
    pub present: bool,
    pub url: Option<String>,
    pub server_version: Option<String>,
    pub user: Option<String>,
    pub validated_at: Option<String>,
    pub insecure_tls: bool,
}

#[derive(Clone, Debug)]
pub struct Server {
    pub url: String,
    pub token: String,
    /// Accept a certificate that cannot be verified (opt-in, see `tls`).
    pub insecure_tls: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Project {
    pub id: u64,
    pub name: String,
    pub path_with_namespace: String,
    pub web_url: String,
    #[serde(default)]
    pub default_branch: Option<String>,
}

pub fn summary(conn: &Connection) -> Result<Summary> {
    let row = conn
        .query_row(
            "SELECT url, server_version, user_name, validated_at, insecure_tls FROM gitlab_connection WHERE id = 1",
            [],
            |r| {
                Ok(Summary {
                    present: true,
                    url: r.get(0)?,
                    server_version: r.get(1)?,
                    user: r.get(2)?,
                    validated_at: r.get(3)?,
                    insecure_tls: r.get::<_, i64>(4)? != 0,
                })
            },
        )
        .optional()?;
    Ok(row.unwrap_or_default())
}

pub fn load(conn: &Connection, secrets: &SecretBox) -> Result<Option<Server>> {
    let row: Option<(String, String, i64)> = conn
        .query_row("SELECT url, sealed, insecure_tls FROM gitlab_connection WHERE id = 1", [], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })
        .optional()?;
    let Some((url, sealed, insecure)) = row else { return Ok(None) };
    let token = String::from_utf8(secrets.open(TOKEN_CONTEXT, &sealed)?).context("jeton GitLab illisible")?;
    Ok(Some(Server { url, token, insecure_tls: insecure != 0 }))
}

pub fn store(conn: &Connection, secrets: &SecretBox, s: &Server, identity: &Identity) -> Result<()> {
    conn.execute(
        "INSERT INTO gitlab_connection (id, url, sealed, server_version, user_name, validated_at, insecure_tls)
         VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6)
         ON CONFLICT(org_id, id) DO UPDATE SET url = excluded.url, sealed = excluded.sealed,
           server_version = excluded.server_version, user_name = excluded.user_name,
           validated_at = excluded.validated_at, insecure_tls = excluded.insecure_tls",
        params![
            s.url,
            secrets.seal(TOKEN_CONTEXT, s.token.as_bytes()),
            identity.version,
            identity.user,
            db::now(),
            s.insecure_tls as i64
        ],
    )?;
    Ok(())
}

pub fn delete(conn: &Connection) -> Result<()> {
    conn.execute("DELETE FROM gitlab_connection", [])?;
    Ok(())
}

/// Check what the user typed; an empty token keeps the stored one.
pub fn prepare(url: &str, token: &str, insecure_tls: bool, stored: Option<Server>) -> Result<Server> {
    let url = normalize_url(url)?;
    let token = match token.trim() {
        "" => stored.map(|s| s.token).context("jeton GitLab requis")?,
        t if t.len() > 512 || t.chars().any(|c| c.is_whitespace() || c.is_control()) => bail!("jeton GitLab invalide"),
        t => t.to_owned(),
    };
    Ok(Server { url, token, insecure_tls })
}

async fn send(http: &reqwest::Client, s: &Server, path: &str, query: &[(&str, String)]) -> Result<reqwest::Response> {
    let resp = crate::tls::client(http, s.insecure_tls)
        .get(format!("{}/api/v4/{path}", s.url))
        .header("PRIVATE-TOKEN", &s.token)
        .query(query)
        .send()
        .await
        .map_err(|e| {
            let hint = crate::tls::is_certificate_error(&e).then_some(crate::tls::CERT_HINT);
            anyhow::Error::new(e).context(match hint {
                Some(h) => format!("GitLab injoignable ({}) : {h}", s.url),
                None => format!("GitLab injoignable ({})", s.url),
            })
        })?;
    check(resp, path)
}

fn check(resp: reqwest::Response, path: &str) -> Result<reqwest::Response> {
    let status = resp.status();
    if status == reqwest::StatusCode::UNAUTHORIZED {
        bail!("GitLab refuse le jeton (401) : expiré, révoqué ou invalide");
    }
    if status == reqwest::StatusCode::FORBIDDEN {
        bail!("GitLab refuse l'accès (403) : le jeton doit avoir la portée read_api et le rôle Reporter");
    }
    if status == reqwest::StatusCode::NOT_FOUND {
        bail!("GitLab répond 404 sur {path} : projet ou fichier invisible avec ce jeton");
    }
    if status.is_redirection() {
        bail!("GitLab redirige ({status}) : vérifiez l'URL (https, chemin relatif)");
    }
    if !status.is_success() {
        bail!("GitLab répond {status} sur {path}");
    }
    Ok(resp)
}

async fn get_json<T: serde::de::DeserializeOwned>(
    http: &reqwest::Client,
    s: &Server,
    path: &str,
    query: &[(&str, String)],
) -> Result<T> {
    send(http, s, path, query).await?.json().await.with_context(|| format!("réponse GitLab inattendue sur {path}"))
}

pub struct Identity {
    pub version: String,
    pub user: String,
}

/// Check the server and the token.
pub async fn validate(http: &reqwest::Client, s: &Server) -> Result<Identity> {
    #[derive(Deserialize)]
    struct Version {
        version: String,
    }
    #[derive(Deserialize)]
    struct User {
        username: String,
    }
    let user: User = get_json(http, s, "user", &[]).await?;
    let version: Version = get_json(http, s, "version", &[]).await?;
    // Lists at least the first page: proves the token can read projects.
    get_json::<Vec<Project>>(http, s, "projects", &[("membership", "true".into()), ("per_page", "1".into())]).await?;
    Ok(Identity { version: version.version, user: user.username })
}

/// Projects the token is a member of (not archived), sorted by path.
pub async fn projects(http: &reqwest::Client, s: &Server) -> Result<Vec<Project>> {
    let mut all: Vec<Project> = Vec::new();
    for page in 1..=MAX_PAGES {
        let query = [
            ("membership", "true".to_owned()),
            ("archived", "false".to_owned()),
            ("simple", "true".to_owned()),
            ("order_by", "id".to_owned()),
            ("sort", "asc".to_owned()),
            ("per_page", "100".to_owned()),
            ("page", page.to_string()),
        ];
        let batch: Vec<Project> = get_json(http, s, "projects", &query).await?;
        let done = batch.len() < 100;
        all.extend(batch);
        if done {
            break;
        }
    }
    all.sort_by_key(|p| p.path_with_namespace.to_lowercase());
    Ok(all)
}

pub async fn project(http: &reqwest::Client, s: &Server, id: u64) -> Result<Project> {
    get_json(http, s, &format!("projects/{id}"), &[]).await
}

#[derive(Deserialize)]
struct TreeEntry {
    #[serde(default)]
    id: String,
    path: String,
    #[serde(rename = "type")]
    kind: String,
}

/// `Link: <…>; rel="next"` of a keyset-paginated response.
fn next_link(resp: &reqwest::Response) -> Option<String> {
    let header = resp.headers().get(reqwest::header::LINK)?.to_str().ok()?;
    header.split(',').find(|part| part.contains("rel=\"next\"")).and_then(|part| {
        let start = part.find('<')? + 1;
        let end = part.find('>')?;
        Some(part[start..end].to_owned())
    })
}

/// Files of a branch, up to [`MAX_FILES`]; `true` when the list was cut.
pub async fn files(http: &reqwest::Client, s: &Server, id: u64, branch: &str) -> Result<(Vec<SourceFile>, bool)> {
    let path = format!("projects/{id}/repository/tree");
    let query = [
        ("recursive", "true".to_owned()),
        ("per_page", "100".to_owned()),
        ("pagination", "keyset".to_owned()),
        ("ref", branch.to_owned()),
    ];
    let mut resp = send(http, s, &path, &query).await?;
    let mut all = Vec::new();
    loop {
        let next = next_link(&resp);
        let batch: Vec<TreeEntry> =
            resp.json().await.with_context(|| format!("réponse GitLab inattendue sur {path}"))?;
        all.extend(batch.into_iter().filter(|e| e.kind == "blob").map(|e| SourceFile {
            key: e.path.clone(),
            path: e.path,
            revision: Some(e.id).filter(|id| !id.is_empty()),
        }));
        if all.len() >= MAX_FILES {
            all.truncate(MAX_FILES);
            return Ok((all, true));
        }
        // Only follow links back to the same server: the token goes with them.
        let Some(next) = next.filter(|n| n.starts_with(&format!("{}/", s.url))) else { return Ok((all, false)) };
        let r = http
            .get(&next)
            .header("PRIVATE-TOKEN", &s.token)
            .send()
            .await
            .with_context(|| format!("GitLab injoignable ({})", s.url))?;
        resp = check(r, &path)?;
    }
}

/// Path parameter of the API: everything encoded, `/` and `.` included.
/// Commit at the head of a branch: the code index is refreshed when it moves.
pub async fn branch_head(http: &reqwest::Client, s: &Server, id: u64, branch: &str) -> Result<String> {
    #[derive(Deserialize)]
    struct Commit {
        id: String,
    }
    #[derive(Deserialize)]
    struct Branch {
        commit: Commit,
    }
    let b: Branch = get_json(http, s, &format!("projects/{id}/repository/branches/{}", encode(branch)), &[]).await?;
    Ok(b.commit.id)
}

fn encode(s: &str) -> String {
    percent_encoding::utf8_percent_encode(s, percent_encoding::NON_ALPHANUMERIC).to_string()
}

/// One path segment of a web URL.
const SEGMENT: &percent_encoding::AsciiSet =
    &percent_encoding::NON_ALPHANUMERIC.remove(b'.').remove(b'-').remove(b'_').remove(b'~');

/// Raw content of a file; `None` when it is too large.
pub async fn source(http: &reqwest::Client, s: &Server, id: u64, branch: &str, path: &str) -> Result<Option<String>> {
    Ok(raw(http, s, id, branch, path).await?.map(|b| String::from_utf8_lossy(&b).into_owned()))
}

/// Bytes of a file; `None` when it is too large.
pub async fn raw(http: &reqwest::Client, s: &Server, id: u64, branch: &str, path: &str) -> Result<Option<Vec<u8>>> {
    let resp =
        send(http, s, &format!("projects/{id}/repository/files/{}/raw", encode(path)), &[("ref", branch.to_owned())])
            .await?;
    crate::sonar::read_capped_bytes(resp).await
}

/// File and line in the GitLab web UI.
pub fn blob_url(web_url: &str, branch: &str, path: &str, line: usize) -> String {
    let seg = |s: &str| percent_encoding::utf8_percent_encode(s, SEGMENT).to_string();
    let path: Vec<String> = path.split('/').map(seg).collect();
    let branch: Vec<String> = branch.split('/').map(seg).collect();
    format!("{web_url}/-/blob/{}/{}#L{line}", branch.join("/"), path.join("/"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_urls_and_tokens() {
        assert_eq!(link_key(42), "gitlab:42");
        assert_eq!(project_id("gitlab:42"), Some(42));
        assert_eq!(project_id("acme:api"), None);
        assert!(crate::sonar::valid_project_key(&link_key(7)));
        assert_eq!(normalize_url(" https://git.corp/gitlab/ ").unwrap(), "https://git.corp/gitlab");
        assert!(normalize_url("ssh://git.corp").is_err());
        assert_eq!(
            blob_url("https://git.corp/a/b", "main", "src/a b.py", 3),
            "https://git.corp/a/b/-/blob/main/src/a%20b.py#L3"
        );
        assert!(prepare("https://git.corp", "", false, None).is_err());
        assert!(prepare("https://git.corp", "glpat x", false, None).is_err());
    }

    #[test]
    fn token_is_sealed_and_kept_when_blank() {
        let pool = db::test_pool();
        let conn = pool.get().unwrap();
        let sb = SecretBox::from_key([5u8; 32]);
        let s = prepare("https://git.corp", "glpat-secret", false, None).unwrap();
        store(&conn, &sb, &s, &Identity { version: "17.5".into(), user: "pathos-bot".into() }).unwrap();
        let sealed: String = conn.query_row("SELECT sealed FROM gitlab_connection", [], |r| r.get(0)).unwrap();
        assert!(!sealed.contains("glpat-secret"));
        let back = load(&conn, &sb).unwrap().unwrap();
        assert_eq!(back.token, "glpat-secret");
        assert_eq!(prepare("https://git.corp", "", false, Some(back)).unwrap().token, "glpat-secret");
        assert_eq!(summary(&conn).unwrap().user.as_deref(), Some("pathos-bot"));
        delete(&conn).unwrap();
        assert!(!summary(&conn).unwrap().present);
    }
}
