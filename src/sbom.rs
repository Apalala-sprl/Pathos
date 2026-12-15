//! SBOMs sent by the CI (spec 019): CycloneDX JSON, filed under a named
//! asset (image, application, machine) with their history; components are
//! checked against the organisation's sources (spec 018).

use anyhow::{Result, bail};
use serde_json::Value;

use crate::db::{sql::Connection, sql::params};
use crate::providers::{Advisory, Component};

/// Largest SBOM accepted.
pub const MAX_BYTES: usize = 20 * 1024 * 1024;
const MAX_COMPONENTS: usize = 20_000;
/// Nesting of `components` followed, at most.
const MAX_DEPTH: usize = 16;

#[derive(Debug, PartialEq, Eq)]
pub struct Parsed {
    pub spec_version: String,
    /// (name, version, purl)
    pub components: Vec<(String, String, Option<String>)>,
}

/// Read a CycloneDX JSON document (components nested in components included).
pub fn parse(body: &[u8]) -> Result<Parsed> {
    if body.len() > MAX_BYTES {
        bail!("SBOM trop volumineux ({} Mo au plus)", MAX_BYTES / 1024 / 1024);
    }
    let doc: Value = serde_json::from_slice(body).map_err(|e| anyhow::anyhow!("JSON illisible : {e}"))?;
    if doc.get("bomFormat").and_then(Value::as_str) != Some("CycloneDX") {
        bail!("format attendu : CycloneDX JSON (bomFormat)");
    }
    let spec_version = doc.get("specVersion").and_then(Value::as_str).unwrap_or("?").to_owned();
    let mut components = Vec::new();
    fn walk(list: &Value, depth: usize, out: &mut Vec<(String, String, Option<String>)>) -> Result<()> {
        let Some(items) = list.as_array() else { return Ok(()) };
        if depth > MAX_DEPTH {
            bail!("composants imbriqués trop profondément");
        }
        for c in items {
            if out.len() >= MAX_COMPONENTS {
                bail!("SBOM trop riche ({MAX_COMPONENTS} composants au plus)");
            }
            let text = |k: &str| c.get(k).and_then(Value::as_str).map(str::to_owned);
            let name = match (text("group"), text("name")) {
                (Some(g), Some(n)) if !g.is_empty() => format!("{g}/{n}"),
                (_, Some(n)) => n,
                _ => "(sans nom)".to_owned(),
            };
            out.push((name, text("version").unwrap_or_default(), text("purl").filter(|p| p.starts_with("pkg:"))));
            if let Some(children) = c.get("components") {
                walk(children, depth + 1, out)?;
            }
        }
        Ok(())
    }
    if let Some(list) = doc.get("components") {
        walk(list, 0, &mut components)?;
    }
    Ok(Parsed { spec_version, components })
}

/// File an SBOM; the asset's previous one stays in its history.
pub fn store(
    conn: &Connection,
    asset: &str,
    kind: &str,
    version: Option<&str>,
    by: &str,
    parsed: &Parsed,
) -> Result<i64> {
    let asset = asset.trim();
    if asset.is_empty() || asset.len() > 256 {
        bail!("actif : 1 à 256 caractères");
    }
    if !matches!(kind, "image" | "application" | "machine") {
        bail!("type d'actif : image, application ou machine");
    }
    let tx = conn.transaction()?;
    tx.execute("UPDATE sboms SET current = 0 WHERE kind = ?1 AND asset = ?2", [kind, asset])?;
    let without = parsed.components.iter().filter(|c| c.2.is_none()).count() as i64;
    let id: i64 = tx.query_row(
        "INSERT INTO sboms (asset, kind, version, spec_version, received_at, received_by, components, without_purl)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8) RETURNING id",
        params![
            asset,
            kind,
            version,
            parsed.spec_version,
            crate::db::now(),
            by,
            parsed.components.len() as i64,
            without
        ],
        |r| r.get(0),
    )?;
    for (name, version, purl) in &parsed.components {
        tx.execute(
            "INSERT INTO sbom_components (sbom_id, name, version, purl) VALUES (?1, ?2, ?3, ?4)",
            params![id, name, version, purl],
        )?;
    }
    tx.commit()?;
    Ok(id)
}

/// Check the components of SBOM `id` against the organisation's sources.
pub async fn check(state: &crate::state::AppState, id: i64) -> Result<(i64, Vec<String>)> {
    let wanted: Vec<(String, String)> = crate::db::run(&state.pool, move |conn| {
        let mut stmt = conn.prepare(
            "SELECT DISTINCT purl, version FROM sbom_components WHERE sbom_id = ?1 AND purl IS NOT NULL ORDER BY purl, version",
        )?;
        Ok(stmt.query_map([id], |r| Ok((r.get(0)?, r.get(1)?)))?.collect::<Result<_, _>>()?)
    })
    .await?;
    let mut problems = Vec::new();
    let mut vulnerable = 0;
    for chunk in wanted.chunks(crate::providers::MAX_COMPONENTS) {
        let components: Vec<Component> = chunk
            .iter()
            .map(|(p, v)| Component { purl: p.clone(), version: v.clone(), ..Default::default() })
            .collect();
        let (matches, errs) = crate::providers::check(state, components).await?;
        problems.extend(errs);
        let found: Vec<(String, String, Vec<Advisory>)> =
            matches.into_iter().map(|m| (m.component.purl, m.component.version, m.advisories)).collect();
        vulnerable += found.len() as i64;
        crate::db::run(&state.pool, move |conn| {
            let tx = conn.transaction()?;
            for (purl, version, advisories) in &found {
                tx.execute(
                    "UPDATE sbom_components SET advisories = ?4, vulnerable = 1 WHERE sbom_id = ?1 AND purl = ?2 AND version = ?3",
                    params![id, purl, version, serde_json::to_string(advisories)?],
                )?;
            }
            tx.commit()?;
            Ok(())
        })
        .await?;
    }
    let summary = problems.join(" ; ");
    crate::db::run(&state.pool, move |conn| {
        conn.execute("UPDATE sboms SET checked = 1, problems = ?2 WHERE id = ?1", params![id, summary])?;
        Ok(())
    })
    .await?;
    Ok((vulnerable, problems))
}

pub struct SbomRow {
    pub id: i64,
    pub asset: String,
    pub kind: String,
    pub version: String,
    pub received_at: String,
    pub received_by: String,
    pub components: i64,
    pub vulnerable: i64,
    pub advisories: i64,
    pub checked: bool,
    pub problems: String,
}

/// Current SBOM of every asset (or the history of one asset).
pub fn list(conn: &Connection, history_of: Option<(&str, &str)>) -> Result<Vec<SbomRow>> {
    let (filter, args): (&str, Vec<String>) = match history_of {
        Some((kind, asset)) => ("s.kind = ?1 AND s.asset = ?2", vec![kind.to_owned(), asset.to_owned()]),
        None => ("s.current = 1 AND ?1 = '' AND ?2 = ''", vec![String::new(), String::new()]),
    };
    let mut stmt = conn.prepare(&format!(
        "SELECT s.id, s.asset, s.kind, COALESCE(s.version, ''), s.received_at, s.received_by, s.components,
                (SELECT COUNT(*) FROM sbom_components c WHERE c.sbom_id = s.id AND c.vulnerable = 1),
                (SELECT COALESCE(sum(json_array_length(c.advisories::json)), 0)::bigint FROM sbom_components c WHERE c.sbom_id = s.id),
                s.checked = 1, s.problems
           FROM sboms s WHERE {filter} ORDER BY s.kind, s.asset, s.id DESC"
    ))?;
    let rows = stmt.query_map(params![args[0], args[1]], |r| {
        Ok(SbomRow {
            id: r.get(0)?,
            asset: r.get(1)?,
            kind: r.get(2)?,
            version: r.get(3)?,
            received_at: crate::views::fmt_dt(Some(&r.get::<_, String>(4)?)),
            received_by: r.get(5)?,
            components: r.get(6)?,
            vulnerable: r.get(7)?,
            advisories: r.get(8)?,
            checked: r.get(9)?,
            problems: r.get(10)?,
        })
    })?;
    Ok(rows.collect::<Result<_, _>>()?)
}

pub struct ComponentRow {
    pub name: String,
    pub version: String,
    pub purl: String,
    pub advisories: Vec<Advisory>,
}

/// Components of an SBOM, vulnerable ones first.
pub fn components(conn: &Connection, id: i64) -> Result<Vec<ComponentRow>> {
    let mut stmt = conn.prepare(
        "SELECT name, version, COALESCE(purl, ''), advisories FROM sbom_components WHERE sbom_id = ?1
          ORDER BY vulnerable DESC, name, version LIMIT 5000",
    )?;
    let rows = stmt.query_map([id], |r| {
        Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?, r.get::<_, String>(3)?))
    })?;
    let mut out = Vec::new();
    for row in rows {
        let (name, version, purl, advisories) = row?;
        out.push(ComponentRow { name, version, purl, advisories: parse_advisories(&advisories) });
    }
    Ok(out)
}

fn parse_advisories(json: &str) -> Vec<Advisory> {
    let values: Vec<Value> = serde_json::from_str(json).unwrap_or_default();
    values
        .into_iter()
        .map(|v| {
            let s = |k: &str| v.get(k).and_then(Value::as_str).map(str::to_owned);
            let list = |k: &str| {
                v.get(k)
                    .and_then(Value::as_array)
                    .map(|a| a.iter().filter_map(|x| x.as_str().map(str::to_owned)).collect())
                    .unwrap_or_default()
            };
            Advisory {
                id: s("id").unwrap_or_default(),
                provider: s("provider").unwrap_or_default(),
                aliases: list("aliases"),
                summary: s("summary"),
                severity: s("severity"),
                score: s("score"),
                fixed: list("fixed"),
                published: s("published"),
                modified: s("modified"),
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db;

    const BOM: &str = r#"{
      "bomFormat": "CycloneDX", "specVersion": "1.5",
      "components": [
        { "type": "library", "name": "lodash", "version": "4.17.20", "purl": "pkg:npm/lodash@4.17.20" },
        { "type": "library", "group": "org.apache.logging.log4j", "name": "log4j-core", "version": "2.14.1",
          "purl": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
          "components": [ { "type": "file", "name": "inside.txt" } ] }
      ]
    }"#;

    #[test]
    fn cyclonedx_is_read_and_filed() {
        let parsed = parse(BOM.as_bytes()).unwrap();
        assert_eq!(parsed.spec_version, "1.5");
        assert_eq!(parsed.components.len(), 3);
        assert_eq!(parsed.components[1].0, "org.apache.logging.log4j/log4j-core");
        assert!(parsed.components[2].2.is_none());
        assert!(parse(br#"{"spdxVersion": "SPDX-2.3"}"#).is_err());
        assert!(parse(b"pas du json").is_err());

        let pool = db::test_pool();
        let conn = pool.get().unwrap();
        let first = store(&conn, "acme/api", "image", Some("1.0.0"), "ci", &parsed).unwrap();
        let second = store(&conn, "acme/api", "image", Some("1.1.0"), "ci", &parsed).unwrap();
        assert!(store(&conn, "acme/api", "serveur", None, "ci", &parsed).is_err());
        let current = list(&conn, None).unwrap();
        assert_eq!(current.iter().map(|s| s.id).collect::<Vec<_>>(), [second]);
        assert_eq!(current[0].components, 3);
        assert_eq!(list(&conn, Some(("image", "acme/api"))).unwrap().len(), 2);
        conn.execute(
            "UPDATE sbom_components SET vulnerable = 1, advisories = ?2 WHERE sbom_id = ?1 AND name = 'lodash'",
            params![
                first,
                r#"[{"id":"GHSA-35jh-r3h4-6jhm","provider":"osv","aliases":["CVE-2021-23337"],"fixed":["4.17.21"]}]"#
            ],
        )
        .unwrap();
        let comps = components(&conn, first).unwrap();
        assert_eq!(comps[0].name, "lodash");
        assert_eq!(comps[0].advisories[0].cve(), Some("CVE-2021-23337"));
    }
}
