//! Entities of an organisation (spec 016, US5): a tree of departments,
//! teams, projects…, with assets attached to them (image repositories,
//! code projects), by name or by prefix (`acme/*`). A member limited to
//! entities sees only the assets of those entities and their sub-entities.

use std::collections::BTreeSet;

use anyhow::{Result, bail};

use crate::db::{sql::Connection, sql::OptionalExtension, sql::params};

/// Deepest level of the tree (root = 1).
pub const MAX_DEPTH: i64 = 5;

pub struct EntityRow {
    pub id: i64,
    pub kind: String,
    pub name: String,
    pub depth: i64,
    /// Attached assets (`repository` / `project`), `*` ending a prefix rule.
    pub assets: Vec<(String, String)>,
}

/// The tree in display order (parents before their children).
pub fn list(conn: &Connection, org: i64) -> Result<Vec<EntityRow>> {
    let mut stmt = conn.prepare(
        "WITH RECURSIVE tree AS (
             SELECT id, parent_id, kind, name, 1::bigint AS depth, name::text AS path
               FROM entities WHERE org_id = ?1 AND parent_id IS NULL
             UNION ALL
             SELECT e.id, e.parent_id, e.kind, e.name, t.depth + 1, t.path || chr(1) || e.name
               FROM entities e JOIN tree t ON e.parent_id = t.id
         )
         SELECT id, kind, name, depth FROM tree ORDER BY path",
    )?;
    let rows: Vec<EntityRow> = stmt
        .query_map([org], |r| {
            Ok(EntityRow { id: r.get(0)?, kind: r.get(1)?, name: r.get(2)?, depth: r.get(3)?, assets: Vec::new() })
        })?
        .collect::<Result<_, _>>()?;
    let mut stmt = conn.prepare("SELECT entity_id, kind, asset_key FROM entity_assets ORDER BY kind, asset_key")?;
    let assets: Vec<(i64, String, String)> =
        stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?.collect::<Result<_, _>>()?;
    Ok(rows
        .into_iter()
        .map(|mut e| {
            e.assets = assets.iter().filter(|a| a.0 == e.id).map(|a| (a.1.clone(), a.2.clone())).collect();
            e
        })
        .collect())
}

/// Entities a repository is attached to, by name or by prefix.
pub fn owners<'a>(list: &'a [EntityRow], repo: &str) -> Vec<&'a str> {
    list.iter()
        .filter(|e| {
            e.assets.iter().any(|(kind, key)| {
                kind == "repository"
                    && match key.strip_suffix('*') {
                        Some(prefix) => repo.starts_with(prefix),
                        None => key == repo,
                    }
            })
        })
        .map(|e| e.name.as_str())
        .collect()
}

/// Depth of entity `id` in `org`'s tree, `None` when it is not one of `org`'s.
pub(crate) fn depth(conn: &Connection, org: i64, id: i64) -> Result<Option<i64>> {
    Ok(conn
        .query_row(
            "WITH RECURSIVE up AS (
                 SELECT id, parent_id, 1::bigint AS d FROM entities WHERE id = ?1 AND org_id = ?2
                 UNION ALL
                 SELECT e.id, e.parent_id, up.d + 1 FROM entities e JOIN up ON e.id = up.parent_id
             )
             SELECT max(d) FROM up",
            [id, org],
            |r| r.get::<_, Option<i64>>(0),
        )
        .optional()?
        .flatten())
}

pub fn add(conn: &Connection, org: i64, parent: Option<i64>, kind: &str, name: &str) -> Result<()> {
    let (kind, name) = (kind.trim(), name.trim());
    if name.is_empty() || name.chars().count() > 80 || kind.is_empty() || kind.chars().count() > 40 {
        bail!("nom (1 à 80 caractères) et type (1 à 40) requis");
    }
    if let Some(p) = parent {
        let Some(d) = depth(conn, org, p)? else { bail!("entité parente inconnue") };
        if d >= MAX_DEPTH {
            bail!("profondeur maximale : {MAX_DEPTH} niveaux");
        }
    }
    let n = conn.execute(
        "INSERT INTO entities (org_id, parent_id, kind, name) VALUES (?1, ?2, ?3, ?4) ON CONFLICT DO NOTHING",
        params![org, parent, kind, name],
    )?;
    if n == 0 {
        bail!("« {name} » existe déjà à cet endroit");
    }
    Ok(())
}

pub fn delete(conn: &Connection, org: i64, id: i64) -> Result<()> {
    let children: i64 = conn.query_row("SELECT COUNT(*) FROM entities WHERE parent_id = ?1", [id], |r| r.get(0))?;
    let assets: i64 = conn.query_row("SELECT COUNT(*) FROM entity_assets WHERE entity_id = ?1", [id], |r| r.get(0))?;
    if children > 0 || assets > 0 {
        bail!("entité non vide ({children} sous-entité(s), {assets} actif(s)) : videz-la d'abord");
    }
    if conn.execute("DELETE FROM entities WHERE id = ?1 AND org_id = ?2", [id, org])? == 0 {
        bail!("entité inconnue");
    }
    Ok(())
}

/// Attach an asset (or a prefix rule `name*`) to an entity; an asset
/// belongs to one entity at most, so attaching it again moves it.
pub fn attach(conn: &Connection, org: i64, entity: i64, kind: &str, key: &str) -> Result<()> {
    let key = key.trim();
    if !matches!(kind, "repository" | "project") || key.is_empty() || key.len() > 256 {
        bail!("actif invalide");
    }
    if depth(conn, org, entity)?.is_none() {
        bail!("entité inconnue");
    }
    conn.execute(
        "INSERT INTO entity_assets (kind, asset_key, entity_id, rule) VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT (org_id, kind, asset_key) DO UPDATE SET entity_id = excluded.entity_id, rule = excluded.rule",
        params![kind, key, entity, key.ends_with('*').then_some("prefix")],
    )?;
    Ok(())
}

pub fn detach(conn: &Connection, kind: &str, key: &str) -> Result<()> {
    conn.execute("DELETE FROM entity_assets WHERE kind = ?1 AND asset_key = ?2", [kind, key])?;
    Ok(())
}

/// Repositories an entity set allows: exact names and prefixes.
#[derive(Debug, Default)]
pub struct Scope {
    exact: BTreeSet<String>,
    prefixes: Vec<String>,
}

impl Scope {
    pub fn allows(&self, repo: &str) -> bool {
        self.exact.contains(repo) || self.prefixes.iter().any(|p| repo.starts_with(p.as_str()))
    }
}

/// Repositories of `roots` and their sub-entities.
pub fn scope(conn: &Connection, roots: &[i64]) -> Result<Scope> {
    let mut out = Scope::default();
    if roots.is_empty() {
        return Ok(out);
    }
    // Integers only: safe to inline.
    let ids = roots.iter().map(i64::to_string).collect::<Vec<_>>().join(",");
    let mut stmt = conn.prepare(&format!(
        "WITH RECURSIVE sub AS (
             SELECT id FROM entities WHERE id IN ({ids})
             UNION SELECT e.id FROM entities e JOIN sub ON e.parent_id = sub.id
         )
         SELECT asset_key FROM entity_assets WHERE kind = 'repository' AND entity_id IN (SELECT id FROM sub)"
    ))?;
    for key in stmt.query_map([], |r| r.get::<_, String>(0))? {
        let key = key?;
        match key.strip_suffix('*') {
            Some(prefix) => out.prefixes.push(prefix.to_owned()),
            None => {
                out.exact.insert(key);
            }
        }
    }
    Ok(out)
}

/// Entities a member is limited to in `org`; `None` when one of its
/// memberships is not limited (it sees everything).
pub fn member_limit(conn: &Connection, username: &str, org: i64) -> Result<Option<Vec<i64>>> {
    let mut stmt = conn.prepare(
        "SELECT m.entity_id FROM memberships m JOIN users u ON u.id = m.user_id WHERE u.username = ?1 AND m.org_id = ?2",
    )?;
    let rows: Vec<Option<i64>> = stmt.query_map(params![username, org], |r| r.get(0))?.collect::<Result<_, _>>()?;
    if rows.is_empty() || rows.iter().any(Option::is_none) {
        return Ok(None);
    }
    Ok(Some(rows.into_iter().flatten().collect()))
}

/// What a page may show: the member's limit, narrowed by a chosen entity.
pub fn visible(conn: &Connection, username: &str, org: i64, chosen: Option<i64>) -> Result<Option<Scope>> {
    let limit = member_limit(conn, username, org)?;
    let roots = match (limit, chosen) {
        (None, None) => return Ok(None),
        (None, Some(c)) => vec![c],
        (Some(l), None) => l,
        // A chosen entity outside the limit shows nothing beyond the limit.
        (Some(l), Some(c)) => {
            let allowed = scope(conn, &l)?;
            let picked = scope(conn, &[c])?;
            return Ok(Some(Scope {
                exact: picked.exact.into_iter().filter(|r| allowed.allows(r)).collect(),
                prefixes: picked.prefixes.into_iter().filter(|p| allowed.allows(p)).collect(),
            }));
        }
    };
    Ok(Some(scope(conn, &roots)?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db;

    #[test]
    fn tree_assets_and_scope() {
        let pool = db::test_pool();
        let conn = pool.get().unwrap();
        add(&conn, 1, None, "département", "Finance").unwrap();
        let finance: i64 = conn.query_row("SELECT id FROM entities WHERE name = 'Finance'", [], |r| r.get(0)).unwrap();
        add(&conn, 1, Some(finance), "équipe", "Paiement").unwrap();
        let pay: i64 = conn.query_row("SELECT id FROM entities WHERE name = 'Paiement'", [], |r| r.get(0)).unwrap();
        assert!(add(&conn, 1, Some(finance), "équipe", "Paiement").is_err(), "doublon entre frères");
        attach(&conn, 1, pay, "repository", "pay/api").unwrap();
        attach(&conn, 1, finance, "repository", "fin/*").unwrap();
        let tree = list(&conn, 1).unwrap();
        assert_eq!(
            tree.iter().map(|e| (e.name.as_str(), e.depth)).collect::<Vec<_>>(),
            [("Finance", 1), ("Paiement", 2)]
        );
        assert_eq!(owners(&tree, "pay/api"), ["Paiement"]);
        assert_eq!(owners(&tree, "fin/ledger"), ["Finance"]);
        assert!(owners(&tree, "hr/app").is_empty());
        let s = scope(&conn, &[finance]).unwrap();
        assert!(s.allows("pay/api") && s.allows("fin/ledger") && !s.allows("hr/app"));
        let s = scope(&conn, &[pay]).unwrap();
        assert!(s.allows("pay/api") && !s.allows("fin/ledger"));
        assert!(delete(&conn, 1, finance).is_err(), "entité non vide");
        // A member limited to Paiement.
        crate::auth::set_password(&conn, "eve", "un mot de passe assez long").unwrap();
        conn.execute(
            "UPDATE memberships SET entity_id = ?1 WHERE user_id = (SELECT id FROM users WHERE username = 'eve')",
            [pay],
        )
        .unwrap();
        let v = visible(&conn, "eve", 1, None).unwrap().unwrap();
        assert!(v.allows("pay/api") && !v.allows("fin/ledger"));
        let v = visible(&conn, "eve", 1, Some(finance)).unwrap().unwrap();
        assert!(v.allows("pay/api") && !v.allows("fin/ledger"), "pas au-delà de la limite");
        assert!(visible(&conn, "personne", 1, None).unwrap().is_none());
    }

    /// Row-level security on `entities` (migration 0010, model C29): an
    /// organisation neither sees nor reaches another's tree, even by id.
    #[test]
    fn entities_are_isolated() {
        let pool = db::test_pool();
        let conn = pool.get().unwrap();
        conn.execute("INSERT INTO organisations (id, slug, name, created_at) VALUES (2, 'autre', 'Autre', 'x')", [])
            .unwrap();
        add(&conn, 1, None, "département", "Finance").unwrap();
        let finance: i64 = conn.query_row("SELECT id FROM entities WHERE name = 'Finance'", [], |r| r.get(0)).unwrap();
        attach(&conn, 1, finance, "repository", "fin/*").unwrap();

        db::set_org(&conn, Some(2)).unwrap();
        // The organisation comes from the connection when not given.
        conn.execute("INSERT INTO entities (kind, name) VALUES ('équipe', 'Achats')", []).unwrap();
        let achats: i64 = conn.query_row("SELECT id FROM entities WHERE name = 'Achats'", [], |r| r.get(0)).unwrap();
        let org: i64 = conn.query_row("SELECT org_id FROM entities WHERE id = ?1", [achats], |r| r.get(0)).unwrap();
        assert_eq!(org, 2);
        attach(&conn, 2, achats, "repository", "buy/api").unwrap();
        let names: Vec<String> = list(&conn, 2).unwrap().into_iter().map(|e| e.name).collect();
        assert_eq!(names, ["Achats"]);
        assert!(list(&conn, 1).unwrap().is_empty(), "l'arbre de l'organisation 1 ne se lit pas depuis la 2");
        let s = scope(&conn, &[finance, achats]).unwrap();
        assert!(s.allows("buy/api") && !s.allows("fin/ledger"), "racine d'une autre organisation ignorée");
        assert!(attach(&conn, 2, finance, "repository", "x/y").is_err(), "entité d'une autre organisation");
        assert!(add(&conn, 2, Some(finance), "équipe", "Intrus").is_err());
        assert!(delete(&conn, 1, finance).is_err());
        assert!(
            conn.execute("INSERT INTO entities (org_id, kind, name) VALUES (1, 'équipe', 'Intrus')", []).is_err(),
            "écriture dans une autre organisation"
        );

        db::set_org(&conn, Some(1)).unwrap();
        let s = scope(&conn, &[finance, achats]).unwrap();
        assert!(s.allows("fin/ledger") && !s.allows("buy/api"));
        // Without an organisation on the connection, no entity is visible.
        conn.execute_batch("SET pathos.org = ''").unwrap();
        let n: i64 = conn.query_row("SELECT COUNT(*) FROM entities", [], |r| r.get(0)).unwrap();
        assert_eq!(n, 0);
    }
}
