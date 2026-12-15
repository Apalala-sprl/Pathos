//! Vulnerable functions published for a CVE, to pre-fill the usage analysis:
//! OSV.dev (Go vulndb and RustSec list exact symbols) and the GitHub Advisory
//! Database (`vulnerable_functions`, filled for part of Maven, npm and PyPI).
//! Only the CVE id is sent; results are cached a week.
//! `PATHOS_ADVISORY_LOOKUP=false` turns the lookups off.

use std::collections::BTreeSet;
use std::time::Duration;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::db::{self, sql::Connection, sql::OptionalExtension, sql::params};

const OSV: &str = "https://api.osv.dev/v1/vulns";
const GITHUB: &str = "https://api.github.com/advisories";
/// OSV records followed from the CVE (GO-, RUSTSEC-, GHSA-…), at most.
const MAX_RELATED: usize = 6;
const CACHE_DAYS: i64 = 7;
const LOOKUP_TIMEOUT: Duration = Duration::from_secs(12);
/// Hosts contacted, for the network checks.
pub const HOSTS: &[&str] = &["https://api.osv.dev", "https://api.github.com"];

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Suggestion {
    pub symbols: Vec<String>,
    /// Advisories the symbols come from (`GO-2025-3503`, `GHSA-…`).
    pub sources: Vec<String>,
}

/// `golang.org/x/net/html` + `Parse` → `html.Parse`.
fn go_symbol(path: &str, symbol: &str) -> String {
    let package = path.rsplit('/').next().unwrap_or(path);
    format!("{package}.{symbol}")
}

/// `hyper::proto::h1::decode` → `h1::decode`.
fn rust_symbol(path: &str) -> String {
    let parts: Vec<&str> = path.split("::").collect();
    parts[parts.len().saturating_sub(2)..].join("::")
}

/// Symbols of one OSV record (ecosystem-specific fields).
fn osv_symbols(record: &Value) -> Vec<String> {
    let mut out = Vec::new();
    for affected in record["affected"].as_array().into_iter().flatten() {
        let specific = &affected["ecosystem_specific"];
        for import in specific["imports"].as_array().into_iter().flatten() {
            let path = import["path"].as_str().unwrap_or_default();
            for symbol in import["symbols"].as_array().into_iter().flatten().filter_map(Value::as_str) {
                out.push(go_symbol(path, symbol));
            }
        }
        for function in specific["affects"]["functions"].as_array().into_iter().flatten().filter_map(Value::as_str) {
            out.push(rust_symbol(function));
        }
    }
    out
}

/// Ids of the records an OSV record points to.
fn related_ids(record: &Value) -> Vec<String> {
    ["aliases", "related", "upstream"]
        .iter()
        .flat_map(|k| record[k].as_array().into_iter().flatten().filter_map(Value::as_str))
        .filter(|id| !id.starts_with("CVE-"))
        .map(str::to_owned)
        .collect()
}

/// `vulnerable_functions` of GitHub advisories.
fn github_symbols(advisories: &Value) -> Vec<(String, Vec<String>)> {
    advisories
        .as_array()
        .into_iter()
        .flatten()
        .map(|a| {
            let id = a["ghsa_id"].as_str().unwrap_or_default().to_owned();
            let functions = a["vulnerabilities"]
                .as_array()
                .into_iter()
                .flatten()
                .flat_map(|v| v["vulnerable_functions"].as_array().into_iter().flatten().filter_map(Value::as_str))
                .map(str::to_owned)
                .collect();
            (id, functions)
        })
        .collect()
}

async fn get(http: &reqwest::Client, url: &str, query: &[(&str, &str)]) -> Result<Option<Value>> {
    let resp = http
        .get(url)
        .header(reqwest::header::ACCEPT, "application/json")
        .query(query)
        .send()
        .await
        .with_context(|| format!("{url} injoignable"))?;
    if resp.status() == reqwest::StatusCode::NOT_FOUND {
        return Ok(None);
    }
    Ok(Some(resp.error_for_status()?.json().await?))
}

async fn lookup(http: &reqwest::Client, cve: &str) -> Result<Suggestion> {
    let mut symbols = BTreeSet::new();
    let mut sources = BTreeSet::new();
    if let Some(record) = get(http, &format!("{OSV}/{cve}"), &[]).await? {
        let mut ids = related_ids(&record);
        ids.truncate(MAX_RELATED);
        for id in ids {
            if let Some(related) = get(http, &format!("{OSV}/{id}"), &[]).await? {
                let found = osv_symbols(&related);
                if !found.is_empty() {
                    sources.insert(id);
                    symbols.extend(found);
                }
            }
        }
    }
    if let Some(advisories) = get(http, GITHUB, &[("cve_id", cve)]).await? {
        for (id, functions) in github_symbols(&advisories) {
            if !functions.is_empty() {
                sources.insert(id);
                symbols.extend(functions);
            }
        }
    }
    let mut symbols: Vec<String> = symbols.into_iter().collect();
    symbols.truncate(crate::usage::MAX_SYMBOLS);
    Ok(Suggestion { symbols, sources: sources.into_iter().collect() })
}

fn cached(conn: &Connection, cve: &str) -> Result<Option<Suggestion>> {
    let limit = (chrono::Utc::now() - chrono::Duration::days(CACHE_DAYS)).format("%Y-%m-%dT%H:%M:%SZ").to_string();
    let row: Option<String> = conn
        .query_row("SELECT value FROM advisory_symbols WHERE cve = ?1 AND fetched_at >= ?2", params![cve, limit], |r| {
            r.get(0)
        })
        .optional()?;
    Ok(row.and_then(|v| serde_json::from_str(&v).ok()))
}

fn store(conn: &Connection, cve: &str, s: &Suggestion) -> Result<()> {
    conn.execute(
        "INSERT INTO advisory_symbols (cve, value, fetched_at) VALUES (?1, ?2, ?3)
         ON CONFLICT(cve) DO UPDATE SET value = excluded.value, fetched_at = excluded.fetched_at",
        params![cve, serde_json::to_string(s)?, db::now()],
    )?;
    Ok(())
}

/// Vulnerable functions published for `cve`, from the cache or the sources.
/// `None` when the lookups are off or the sources do not answer.
pub async fn suggestion(state: &crate::state::AppState, cve: &str) -> Option<Suggestion> {
    if !state.config.advisory_lookup {
        return None;
    }
    let key = cve.to_owned();
    if let Ok(Some(hit)) = db::run(&state.pool, move |conn| cached(conn, &key)).await {
        return Some(hit);
    }
    match tokio::time::timeout(LOOKUP_TIMEOUT, lookup(&state.http, cve)).await {
        Ok(Ok(found)) => {
            let (key, value) = (cve.to_owned(), found.clone());
            if let Err(err) = db::run(&state.pool, move |conn| store(conn, &key, &value)).await {
                tracing::warn!(error = %err, "cache des fonctions vulnérables impossible");
            }
            Some(found)
        }
        Ok(Err(err)) => {
            tracing::info!(cve, error = %format!("{err:#}"), "fonctions vulnérables : OSV / GitHub indisponibles");
            None
        }
        Err(_) => {
            tracing::info!(cve, "fonctions vulnérables : OSV / GitHub trop lents");
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn osv_go_and_rust_symbols() {
        let go: Value = serde_json::json!({
            "id": "GO-2025-3503",
            "affected": [{ "ecosystem_specific": { "imports": [
                { "path": "golang.org/x/net/html", "symbols": ["Parse", "Tokenizer.Next"] }
            ]}}]
        });
        assert_eq!(osv_symbols(&go), ["html.Parse", "html.Tokenizer.Next"]);
        let rust: Value = serde_json::json!({
            "affected": [{ "ecosystem_specific": { "affects": { "functions": ["hyper::proto::h1::decode"] } } }]
        });
        assert_eq!(osv_symbols(&rust), ["h1::decode"]);
        let cve: Value = serde_json::json!({ "aliases": ["CVE-1", "GHSA-xxxx"], "related": ["GO-2025-1"] });
        assert_eq!(related_ids(&cve), ["GHSA-xxxx", "GO-2025-1"]);
        assert_eq!(crate::usage::symbol_name("html.Tokenizer.Next"), "Next");
    }

    #[test]
    fn github_vulnerable_functions() {
        let body: Value = serde_json::json!([{
            "ghsa_id": "GHSA-abcd",
            "vulnerabilities": [{ "vulnerable_functions": ["org.yaml.snakeyaml.constructor.Constructor"] }, {}]
        }]);
        assert_eq!(
            github_symbols(&body),
            [("GHSA-abcd".to_owned(), vec!["org.yaml.snakeyaml.constructor.Constructor".to_owned()])]
        );
    }

    #[test]
    fn suggestions_are_cached() {
        let pool = db::test_pool();
        let conn = pool.get().unwrap();
        assert_eq!(cached(&conn, "CVE-1").unwrap(), None);
        let s = Suggestion { symbols: vec!["html.Parse".into()], sources: vec!["GO-2025-1".into()] };
        store(&conn, "CVE-1", &s).unwrap();
        store(&conn, "CVE-1", &s).unwrap();
        assert_eq!(cached(&conn, "CVE-1").unwrap(), Some(s));
    }
}
