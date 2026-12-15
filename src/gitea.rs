//! Gitea (and Forgejo, same API): a third way to read the code of the projects
//! that build the images, alongside SonarQube and GitLab. Connection = URL +
//! access token sealed with the instance key; read-only (`read:repository`).
//! Links reuse the image ↔ project table with keys `gitea:<repository id>`.

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

use crate::crypto::SecretBox;
use crate::db::{self, sql::Connection, sql::OptionalExtension, sql::params};
use crate::sonar::{MAX_FILES, SourceFile};

const TOKEN_CONTEXT: &str = "gitea-token";
/// Repository list pages (50 repositories each, the server maximum) read at most.
const MAX_PAGES: u32 = 60;
const PAGE_SIZE: usize = 50;
/// Tree entries per page (the server caps it, 1000 by default).
const TREE_PAGE: usize = 1000;
/// Prefix of Gitea repository keys in the links table.
pub const KEY_PREFIX: &str = "gitea:";

pub fn link_key(id: u64) -> String {
    format!("{KEY_PREFIX}{id}")
}

/// Repository id of a `gitea:<id>` link key.
pub fn project_id(key: &str) -> Option<u64> {
    key.strip_prefix(KEY_PREFIX)?.parse().ok()
}

/// `https://git.example.com` or with a sub-path (`/gitea`).
pub fn normalize_url(raw: &str) -> Result<String> {
    let url = url::Url::parse(raw.trim()).context("URL Gitea invalide")?;
    if !matches!(url.scheme(), "https" | "http") || url.host_str().is_none() {
        bail!("l'URL Gitea doit commencer par https:// (ou http:// sur un réseau interne)");
    }
    if !url.username().is_empty() || url.password().is_some() || url.query().is_some() || url.fragment().is_some() {
        bail!("l'URL Gitea ne doit contenir ni identifiants, ni paramètres");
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
    /// `owner/name`.
    pub full_name: String,
    pub html_url: String,
    #[serde(default)]
    pub default_branch: Option<String>,
    #[serde(default)]
    pub archived: bool,
    #[serde(default)]
    pub empty: bool,
}

pub fn summary(conn: &Connection) -> Result<Summary> {
    let row = conn
        .query_row(
            "SELECT url, server_version, user_name, validated_at, insecure_tls FROM gitea_connection WHERE id = 1",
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
        .query_row("SELECT url, sealed, insecure_tls FROM gitea_connection WHERE id = 1", [], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })
        .optional()?;
    let Some((url, sealed, insecure)) = row else { return Ok(None) };
    let token = String::from_utf8(secrets.open(TOKEN_CONTEXT, &sealed)?).context("jeton Gitea illisible")?;
    Ok(Some(Server { url, token, insecure_tls: insecure != 0 }))
}

pub fn store(conn: &Connection, secrets: &SecretBox, s: &Server, identity: &Identity) -> Result<()> {
    conn.execute(
        "INSERT INTO gitea_connection (id, url, sealed, server_version, user_name, validated_at, insecure_tls)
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
    conn.execute("DELETE FROM gitea_connection", [])?;
    Ok(())
}

/// Check what the user typed; an empty token keeps the stored one.
pub fn prepare(url: &str, token: &str, insecure_tls: bool, stored: Option<Server>) -> Result<Server> {
    let url = normalize_url(url)?;
    let token = match token.trim() {
        "" => stored.map(|s| s.token).context("jeton Gitea requis")?,
        t if t.len() > 512 || t.chars().any(|c| c.is_whitespace() || c.is_control()) => bail!("jeton Gitea invalide"),
        t => t.to_owned(),
    };
    Ok(Server { url, token, insecure_tls })
}

async fn send(http: &reqwest::Client, s: &Server, path: &str, query: &[(&str, String)]) -> Result<reqwest::Response> {
    let resp = crate::tls::client(http, s.insecure_tls)
        .get(format!("{}/api/v1/{path}", s.url))
        .header(reqwest::header::AUTHORIZATION, format!("token {}", s.token))
        .query(query)
        .send()
        .await
        .map_err(|e| {
            let hint = crate::tls::is_certificate_error(&e).then_some(crate::tls::CERT_HINT);
            anyhow::Error::new(e).context(match hint {
                Some(h) => format!("Gitea injoignable ({}) : {h}", s.url),
                None => format!("Gitea injoignable ({})", s.url),
            })
        })?;
    check(resp, path)
}

fn check(resp: reqwest::Response, path: &str) -> Result<reqwest::Response> {
    let status = resp.status();
    if status == reqwest::StatusCode::UNAUTHORIZED {
        bail!("Gitea refuse le jeton (401) : expiré, révoqué ou invalide");
    }
    if status == reqwest::StatusCode::FORBIDDEN {
        bail!("Gitea refuse l'accès (403) : le jeton doit avoir les portées read:repository et read:user");
    }
    if status == reqwest::StatusCode::NOT_FOUND {
        bail!(
            "Gitea répond 404 sur {path} : dépôt ou fichier invisible avec ce jeton, ou serveur qui n'est pas un Gitea"
        );
    }
    if status.is_redirection() {
        bail!("Gitea redirige ({status}) : vérifiez l'URL (https, sous-chemin)");
    }
    if !status.is_success() {
        bail!("Gitea répond {status} sur {path}");
    }
    Ok(resp)
}

async fn get_json<T: serde::de::DeserializeOwned>(
    http: &reqwest::Client,
    s: &Server,
    path: &str,
    query: &[(&str, String)],
) -> Result<T> {
    send(http, s, path, query).await?.json().await.with_context(|| format!("réponse Gitea inattendue sur {path}"))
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
        login: String,
    }
    let version: Version = get_json(http, s, "version", &[]).await?;
    let user: User = get_json(http, s, "user", &[]).await?;
    // Lists at least the first page: proves the token can read repositories.
    search(http, s, 1, 1).await?;
    Ok(Identity { version: version.version, user: user.login })
}

#[derive(Deserialize)]
struct SearchPage {
    #[serde(default)]
    data: Vec<Project>,
}

async fn search(http: &reqwest::Client, s: &Server, page: u32, limit: usize) -> Result<Vec<Project>> {
    let query = [
        ("archived", "false".to_owned()),
        ("sort", "id".to_owned()),
        ("order", "asc".to_owned()),
        ("limit", limit.to_string()),
        ("page", page.to_string()),
    ];
    Ok(get_json::<SearchPage>(http, s, "repos/search", &query).await?.data)
}

/// Repositories the token can read (not archived, not empty), sorted by full name.
pub async fn projects(http: &reqwest::Client, s: &Server) -> Result<Vec<Project>> {
    let mut all: Vec<Project> = Vec::new();
    for page in 1..=MAX_PAGES {
        let batch = search(http, s, page, PAGE_SIZE).await?;
        let done = batch.len() < PAGE_SIZE;
        all.extend(batch.into_iter().filter(|p| !p.archived && !p.empty));
        if done {
            break;
        }
    }
    all.sort_by_key(|p| p.full_name.to_lowercase());
    Ok(all)
}

pub async fn project(http: &reqwest::Client, s: &Server, id: u64) -> Result<Project> {
    get_json(http, s, &format!("repositories/{id}"), &[]).await
}

/// `owner/name` with each part encoded for a path.
fn repo_path(full_name: &str) -> Result<String> {
    let (owner, name) = full_name.split_once('/').context("nom de dépôt Gitea invalide")?;
    Ok(format!("{}/{}", segments(owner), segments(name)))
}

/// Commit at the head of a branch: the code index is refreshed when it moves.
pub async fn branch_head(http: &reqwest::Client, s: &Server, full_name: &str, branch: &str) -> Result<String> {
    #[derive(Deserialize)]
    struct Commit {
        id: String,
    }
    #[derive(Deserialize)]
    struct Branch {
        commit: Commit,
    }
    // The route takes the rest of the path: a `/` in the branch name stays a `/`.
    let path = format!("repos/{}/branches/{}", repo_path(full_name)?, segments(branch));
    let b: Branch = get_json(http, s, &path, &[]).await?;
    Ok(b.commit.id)
}

#[derive(Deserialize)]
struct TreeEntry {
    path: String,
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    sha: String,
}

#[derive(Deserialize)]
struct Tree {
    #[serde(default)]
    tree: Vec<TreeEntry>,
    #[serde(default)]
    truncated: bool,
}

/// Files of a branch, up to [`MAX_FILES`]; `true` when the list was cut.
pub async fn files(
    http: &reqwest::Client,
    s: &Server,
    full_name: &str,
    branch: &str,
) -> Result<(Vec<SourceFile>, bool)> {
    // The tree of the head commit: a branch name is not accepted everywhere.
    let head = branch_head(http, s, full_name, branch).await?;
    let path = format!("repos/{}/git/trees/{head}", repo_path(full_name)?);
    let mut all = Vec::new();
    for page in 1.. {
        let query = [("recursive", "true".to_owned()), ("per_page", TREE_PAGE.to_string()), ("page", page.to_string())];
        let tree: Tree = get_json(http, s, &path, &query).await?;
        let got = tree.tree.len();
        all.extend(tree.tree.into_iter().filter(|e| e.kind == "blob").map(|e| SourceFile {
            key: e.path.clone(),
            path: e.path,
            revision: Some(e.sha).filter(|sha| !sha.is_empty()),
        }));
        if all.len() >= MAX_FILES {
            all.truncate(MAX_FILES);
            return Ok((all, true));
        }
        // `truncated`: more pages follow.
        if !tree.truncated || got == 0 {
            break;
        }
    }
    Ok((all, false))
}

/// One path segment of a URL.
const SEGMENT: &percent_encoding::AsciiSet =
    &percent_encoding::NON_ALPHANUMERIC.remove(b'.').remove(b'-').remove(b'_').remove(b'~');

/// A `/`-separated path with each segment encoded.
pub fn segments(path: &str) -> String {
    path.split('/').map(|p| percent_encoding::utf8_percent_encode(p, SEGMENT).to_string()).collect::<Vec<_>>().join("/")
}

/// Raw content of a file; `None` when it is too large.
pub async fn source(
    http: &reqwest::Client,
    s: &Server,
    full_name: &str,
    branch: &str,
    path: &str,
) -> Result<Option<String>> {
    Ok(raw(http, s, full_name, branch, path).await?.map(|b| String::from_utf8_lossy(&b).into_owned()))
}

/// Bytes of a file; `None` when it is too large.
pub async fn raw(
    http: &reqwest::Client,
    s: &Server,
    full_name: &str,
    branch: &str,
    path: &str,
) -> Result<Option<Vec<u8>>> {
    let api_path = format!("repos/{}/raw/{}", repo_path(full_name)?, segments(path));
    let resp = send(http, s, &api_path, &[("ref", branch.to_owned())]).await?;
    crate::sonar::read_capped_bytes(resp).await
}

/// File and line in the Gitea web UI.
pub fn blob_url(html_url: &str, branch: &str, path: &str, line: usize) -> String {
    format!("{html_url}/src/branch/{}/{}#L{line}", segments(branch), segments(path))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_urls_and_tokens() {
        assert_eq!(link_key(42), "gitea:42");
        assert_eq!(project_id("gitea:42"), Some(42));
        assert_eq!(project_id("gitlab:42"), None);
        assert!(crate::sonar::valid_project_key(&link_key(7)));
        assert_eq!(normalize_url(" https://git.corp/gitea/ ").unwrap(), "https://git.corp/gitea");
        assert!(normalize_url("ssh://git.corp").is_err());
        assert_eq!(
            blob_url("https://git.corp/acme/api", "release/2", "src/a b.py", 3),
            "https://git.corp/acme/api/src/branch/release/2/src/a%20b.py#L3"
        );
        assert_eq!(repo_path("Apalala/Pathos").unwrap(), "Apalala/Pathos");
        assert_eq!(repo_path("a b/c.d").unwrap(), "a%20b/c.d");
        assert!(repo_path("nope").is_err());
        assert!(prepare("https://git.corp", "", false, None).is_err());
        assert!(prepare("https://git.corp", "abc def", false, None).is_err());
    }

    #[test]
    fn token_is_sealed_and_kept_when_blank() {
        let pool = db::test_pool();
        let conn = pool.get().unwrap();
        let sb = SecretBox::from_key([6u8; 32]);
        let s = prepare("https://git.corp", "gitea-secret", true, None).unwrap();
        store(&conn, &sb, &s, &Identity { version: "1.27.3".into(), user: "pathos-bot".into() }).unwrap();
        let sealed: String = conn.query_row("SELECT sealed FROM gitea_connection", [], |r| r.get(0)).unwrap();
        assert!(!sealed.contains("gitea-secret"));
        let back = load(&conn, &sb).unwrap().unwrap();
        assert_eq!(back.token, "gitea-secret");
        assert!(back.insecure_tls);
        assert_eq!(prepare("https://git.corp", "", false, Some(back)).unwrap().token, "gitea-secret");
        let sum = summary(&conn).unwrap();
        assert_eq!(sum.user.as_deref(), Some("pathos-bot"));
        assert!(sum.insecure_tls);
        delete(&conn).unwrap();
        assert!(!summary(&conn).unwrap().present);
    }
}
