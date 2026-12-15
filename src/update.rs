//! New-version notice: once a day, read the image tags published on
//! ghcr.io (anonymous pull token, through the proxy like every other call)
//! and remember the highest `x.y.z` above the running version. Only tag
//! names are read; nothing about the instance is sent.
//! `PATHOS_UPDATE_CHECK=false` turns it off.

use std::time::Duration;

use anyhow::{Context, Result};
use serde::Deserialize;

use crate::db::{self, sql::Connection, sql::OptionalExtension};
use crate::state::AppState;

const REGISTRY: &str = "https://ghcr.io";
const REPOSITORY: &str = "apalala-sprl/pathos";
/// Where an administrator reads about the release.
pub const RELEASES_URL: &str = "https://github.com/orgs/Apalala-sprl/packages/container/package/pathos";
const EVERY: Duration = Duration::from_secs(24 * 3600);
const FIRST_DELAY: Duration = Duration::from_secs(60);
const KEY: &str = "latest_version";

/// `1.2.3` → (1, 2, 3); anything else (`latest`, `1.2`, commit tags) is ignored.
fn semver(tag: &str) -> Option<(u64, u64, u64)> {
    let mut parts = tag.strip_prefix('v').unwrap_or(tag).split('.');
    let v = (parts.next()?.parse().ok()?, parts.next()?.parse().ok()?, parts.next()?.parse().ok()?);
    parts.next().is_none().then_some(v)
}

/// Highest published version above `current`, if any.
pub fn newer<'a>(current: &str, tags: impl IntoIterator<Item = &'a str>) -> Option<String> {
    let current = semver(current)?;
    tags.into_iter()
        .filter_map(|t| semver(t).map(|v| (v, t)))
        .filter(|(v, _)| *v > current)
        .max_by_key(|(v, _)| *v)
        .map(|(_, t)| t.trim_start_matches('v').to_owned())
}

async fn published_tags(http: &reqwest::Client) -> Result<Vec<String>> {
    #[derive(Deserialize)]
    struct Token {
        token: String,
    }
    #[derive(Deserialize)]
    struct Tags {
        #[serde(default)]
        tags: Vec<String>,
    }
    let token: Token = http
        .get(format!("{REGISTRY}/token"))
        .query(&[("scope", format!("repository:{REPOSITORY}:pull"))])
        .send()
        .await
        .context("ghcr.io injoignable")?
        .error_for_status()?
        .json()
        .await?;
    let tags: Tags = http
        .get(format!("{REGISTRY}/v2/{REPOSITORY}/tags/list"))
        .bearer_auth(token.token)
        .query(&[("n", "1000")])
        .send()
        .await
        .context("ghcr.io injoignable")?
        .error_for_status()?
        .json()
        .await?;
    Ok(tags.tags)
}

/// The newer version found by the last check, if still newer than this one.
pub fn available(conn: &Connection) -> Result<Option<String>> {
    let stored: Option<String> =
        conn.query_row("SELECT value FROM instance_meta WHERE key = ?1", [KEY], |r| r.get(0)).optional()?;
    Ok(stored.and_then(|v| newer(crate::VERSION, [v.as_str()])))
}

fn remember(conn: &Connection, version: Option<&str>) -> Result<()> {
    match version {
        Some(v) => conn.execute(
            "INSERT INTO instance_meta (key, value) VALUES (?1, ?2) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            [KEY, v],
        )?,
        None => conn.execute("DELETE FROM instance_meta WHERE key = ?1", [KEY])?,
    };
    Ok(())
}

pub fn spawn_checker(state: AppState) {
    if !state.config.update_check {
        tracing::info!("vérification des nouvelles versions désactivée (PATHOS_UPDATE_CHECK=false)");
        return;
    }
    tokio::spawn(async move {
        tokio::time::sleep(FIRST_DELAY).await;
        loop {
            match published_tags(&state.http).await {
                Ok(tags) => {
                    let found = newer(crate::VERSION, tags.iter().map(String::as_str));
                    if let Some(v) = &found {
                        tracing::info!(version = %v, "nouvelle version de Pathos disponible");
                    }
                    if let Err(err) = db::run(&state.pool, move |conn| remember(conn, found.as_deref())).await {
                        tracing::warn!(error = %err, "enregistrement de la version disponible impossible");
                    }
                }
                Err(err) => {
                    tracing::info!(error = %format!("{err:#}"), "vérification des nouvelles versions impossible")
                }
            }
            tokio::time::sleep(EVERY).await;
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_higher_release_tags_count() {
        let tags = ["latest", "1", "1.2", "1.1.0", "1.2.3", "9ce10e3", "1.10.0", "v1.4.1", "2.0.0-rc1"];
        assert_eq!(newer("1.2.3", tags).as_deref(), Some("1.10.0"));
        assert_eq!(newer("1.10.0", tags), None);
        assert_eq!(newer("1.2.3", ["1.2.3", "1.2.2"]), None);
        assert_eq!(newer("1.2.3", ["v1.3.0"]).as_deref(), Some("1.3.0"));
    }

    #[test]
    fn stored_version_expires_once_installed() {
        let pool = db::test_pool();
        let conn = pool.get().unwrap();
        remember(&conn, Some("99.0.0")).unwrap();
        assert_eq!(available(&conn).unwrap().as_deref(), Some("99.0.0"));
        remember(&conn, Some("0.0.1")).unwrap();
        assert_eq!(available(&conn).unwrap(), None, "older than the running version");
        remember(&conn, None).unwrap();
        assert_eq!(available(&conn).unwrap(), None);
    }
}
