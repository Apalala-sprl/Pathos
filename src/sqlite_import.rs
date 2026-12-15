//! `pathos migrate-sqlite`: copy a Pathos 1.x SQLite database into the
//! PostgreSQL base, in one transaction, then compare both sides table by
//! table (row count and SHA-256 of the rows in primary-key order) before
//! committing. The source file is only ever opened read-only.

use std::path::Path;
use std::time::Instant;

use rusqlite::types::Value as Lite;
use sha2::{Digest, Sha256};

use crate::crypto::SecretBox;
use crate::db::{self, sql::Connection, sql::Value};

/// Rows per INSERT; also bounded by PostgreSQL's 65 535 parameters.
const BATCH_ROWS: usize = 500;
/// Rows fetched at a time when reading the copy back.
const FETCH_ROWS: usize = 2000;
/// Tables the source does not have, or whose rows are not the source's.
const NOT_COPIED: &[&str] = &[
    "migration_reports",
    "code_catalog",
    "organisations",
    "instance_meta",
    "profiles",
    "entities",
    "memberships",
    "directories",
    "group_mappings",
    "entity_assets",
];
/// Columns renamed since 1.x: (table, 1.x name, 2.x name).
const RENAMED: &[(&str, &str, &str)] = &[("users", "is_admin", "platform_admin")];
/// Columns 2.x added that a complete 1.9.x database does not have.
const NEW_IN_2: &[(&str, &str)] = &[
    ("*", "org_id"),
    ("users", "source"),
    ("users", "source_org"),
    ("users", "subject"),
    ("users", "display_name"),
    ("users", "email"),
];

#[derive(Debug)]
pub enum Error {
    /// Nothing written: target not empty, key, unknown source schema (code 1).
    Refused(String),
    /// Failed while copying or checking; the transaction is rolled back (code 2).
    Failed(String),
}

impl Error {
    pub fn code(&self) -> i32 {
        match self {
            Error::Refused(_) => 1,
            Error::Failed(_) => 2,
        }
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Refused(m) => write!(f, "refus, rien n'a été écrit : {m}"),
            Error::Failed(m) => write!(f, "échec, transaction annulée (cible inchangée) : {m}"),
        }
    }
}

fn refused(m: impl std::fmt::Display) -> Error {
    Error::Refused(m.to_string())
}

fn failed(m: impl std::fmt::Display) -> Error {
    Error::Failed(m.to_string())
}

#[derive(Debug, serde::Serialize)]
pub struct TableReport {
    pub name: String,
    pub read: u64,
    pub written: u64,
    pub identical: bool,
}

#[derive(Debug)]
pub struct Summary {
    pub tables: Vec<TableReport>,
    pub rows: u64,
    pub seconds: f64,
}

struct Column {
    /// Name in the target.
    name: String,
    /// Name in the source (differs for renamed columns).
    source: String,
    /// `text`, `bigint` or `double precision`.
    kind: String,
}

struct Table {
    name: &'static str,
    /// Target columns the source also has, in target order.
    columns: Vec<Column>,
    /// Primary-key columns, in key order.
    key: Vec<String>,
    identity: Option<String>,
}

fn ident_ok(name: &str) -> bool {
    !name.is_empty() && name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

/// Copy `source` into the base reached by `conn`. With `replace`, the
/// target's rows are dropped first (same transaction); otherwise it must be
/// empty. `out` receives the progress lines of the CLI contract.
pub fn migrate(
    conn: &Connection,
    source: &Path,
    secrets: &SecretBox,
    replace: bool,
    out: &mut dyn FnMut(&str),
) -> Result<Summary, Error> {
    let started = Instant::now();
    let started_at = db::now();
    if !source.is_file() {
        return Err(refused(format!("{} introuvable", source.display())));
    }
    let lite = rusqlite::Connection::open_with_flags(
        source,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|e| refused(format!("ouverture de {} : {e}", source.display())))?;
    lite.busy_timeout(std::time::Duration::from_secs(5)).map_err(refused)?;
    // One read transaction: every table is read from the same snapshot.
    lite.execute_batch("BEGIN").map_err(refused)?;

    let (tables, version) = plan(conn, &lite)?;
    out(&format!("source   {} (Pathos {version})", source.display()));

    match lite_meta(&lite, "key_check").map_err(refused)? {
        Some(sealed) => {
            secrets.open(crate::crypto::KEY_CHECK, &sealed).map_err(|_| {
                refused("la clé d'instance ne déchiffre pas les secrets de la source (PATHOS_SECRET_KEY ou secret.key)")
            })?;
            out("clé      les secrets de la source se déchiffrent");
        }
        None => out("clé      la source n'a pas de secret scellé"),
    }

    let occupied = target_rows(conn)?;
    if occupied > 0 && !replace {
        return Err(refused(format!(
            "la base cible contient déjà {occupied} ligne(s) : migrez vers une base vide, ou --replace pour l'écraser"
        )));
    }

    let tx = conn.transaction().map_err(failed)?;
    if replace {
        // The whole instance is replaced: meant for a 2.x started empty, never for a shared one.
        let all: Vec<&str> = tables.iter().map(|t| t.name).collect();
        tx.execute_batch(&format!("TRUNCATE {} CASCADE", all.join(", "))).map_err(failed)?;
        out(&format!("cible    {} ligne(s) remplacée(s)", occupied));
    } else {
        // Rows written at the first start (instance key canary) give way to the source's.
        tx.execute("DELETE FROM meta", []).map_err(failed)?;
        out("cible    vide");
    }
    out(&format!("{:<24} {:>10} {:>10}   empreinte", "table", "lues", "écrites"));

    let mut reports = Vec::new();
    let mut total = 0u64;
    for table in &tables {
        let (read, source_hash) = copy_table(&tx, &lite, table)?;
        let (written, target_hash) = hash_target(&tx, table)?;
        let identical = read == written && source_hash == target_hash;
        out(&format!(
            "{:<24} {:>10} {:>10}   {}",
            table.name,
            read,
            written,
            if identical { "identique" } else { "DIFFÉRENTE" }
        ));
        if !identical {
            return Err(failed(format!("{} : la copie ne correspond pas à la source", table.name)));
        }
        total += read;
        reports.push(TableReport { name: table.name.to_owned(), read, written, identical });
    }

    // 1.x accounts join the default organisation (administrators run it); their sessions too.
    tx.execute(
        "INSERT INTO memberships (user_id, org_id, profile_id)
         SELECT u.id, ?1, CASE WHEN u.platform_admin = 1 THEN 3 ELSE 2 END FROM users u
          WHERE NOT EXISTS (SELECT FROM memberships m WHERE m.user_id = u.id)",
        [crate::tenant::DEFAULT_ORG],
    )
    .map_err(failed)?;
    tx.execute("UPDATE sessions SET org_id = ?1 WHERE org_id IS NULL", [crate::tenant::DEFAULT_ORG]).map_err(failed)?;
    tx.execute(
        "INSERT INTO migration_reports (source_path, source_version, started_at, finished_at, tables, result)
         VALUES (?1, ?2, ?3, ?4, ?5, 'validée')",
        (
            source.display().to_string(),
            version,
            started_at,
            db::now(),
            serde_json::to_string(&reports).map_err(failed)?,
        ),
    )
    .map_err(failed)?;
    tx.commit().map_err(failed)?;
    Ok(Summary { tables: reports, rows: total, seconds: started.elapsed().as_secs_f64() })
}

/// Rows already in the target, outside the tables a first start fills by itself.
fn target_rows(conn: &Connection) -> Result<i64, Error> {
    let mut n = 0;
    for table in db::schema_tables() {
        if table == "meta" || NOT_COPIED.contains(&table) {
            continue;
        }
        n += conn.query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r.get::<_, i64>(0)).map_err(refused)?;
    }
    Ok(n)
}

fn lite_meta(lite: &rusqlite::Connection, key: &str) -> rusqlite::Result<Option<String>> {
    let has_meta: bool =
        lite.query_row("SELECT COUNT(*) > 0 FROM sqlite_master WHERE type = 'table' AND name = 'meta'", [], |r| {
            r.get(0)
        })?;
    if !has_meta {
        return Ok(None);
    }
    match lite.query_row("SELECT value FROM meta WHERE key = ?1", [key], |r| r.get(0)) {
        Ok(v) => Ok(Some(v)),
        Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
        Err(e) => Err(e),
    }
}

/// Match the source schema against the target; refuse what is not known.
fn plan(conn: &Connection, lite: &rusqlite::Connection) -> Result<(Vec<Table>, String), Error> {
    let target: Vec<&'static str> = db::schema_tables();
    let mut stmt = lite
        .prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name")
        .map_err(refused)?;
    let source_tables: Vec<String> =
        stmt.query_map([], |r| r.get(0)).map_err(refused)?.collect::<Result<_, _>>().map_err(refused)?;
    if source_tables.is_empty() {
        return Err(refused("la source n'est pas une base Pathos (aucune table)"));
    }
    if let Some(unknown) = source_tables.iter().find(|t| !target.contains(&t.as_str())) {
        return Err(refused(format!("schéma source inconnu : table « {unknown} »")));
    }
    let mut tables = Vec::new();
    let mut missing_columns = 0;
    for name in target {
        if NOT_COPIED.contains(&name) || !source_tables.iter().any(|t| t == name) {
            continue;
        }
        let source_columns: Vec<String> = lite
            .prepare(&format!("SELECT name FROM pragma_table_info('{name}')"))
            .and_then(|mut s| s.query_map([], |r| r.get::<_, String>(0))?.collect())
            .map_err(refused)?;
        // Target name of each source column.
        let renamed = |c: &str| -> String {
            RENAMED
                .iter()
                .find(|(t, old, _)| *t == name && *old == c)
                .map_or_else(|| c.to_owned(), |(_, _, new)| (*new).to_owned())
        };
        let source_columns: Vec<(String, String)> = source_columns.into_iter().map(|c| (renamed(&c), c)).collect();
        let mut stmt = conn
            .prepare(
                "SELECT column_name, data_type FROM information_schema.columns
                  WHERE table_schema = current_schema() AND table_name = ?1 ORDER BY ordinal_position",
            )
            .map_err(refused)?;
        let all: Vec<(String, String)> = stmt
            .query_map([name], |r| Ok((r.get(0)?, r.get(1)?)))
            .map_err(refused)?
            .collect::<Result<_, _>>()
            .map_err(refused)?;
        if let Some((_, extra)) = source_columns.iter().find(|(t, _)| !all.iter().any(|(n, _)| n == t)) {
            return Err(refused(format!("schéma source inconnu : colonne « {name}.{extra} »")));
        }
        missing_columns += all
            .iter()
            .filter(|(n, _)| !source_columns.iter().any(|(t, _)| t == n))
            .filter(|(n, _)| !NEW_IN_2.iter().any(|(t, c)| (*t == "*" || *t == name) && c == n))
            .count();
        let columns: Vec<Column> = all
            .into_iter()
            .filter_map(|(n, kind)| {
                let source = source_columns.iter().find(|(t, _)| *t == n)?.1.clone();
                Some(Column { name: n, source, kind })
            })
            .collect();
        let key: Vec<String> = conn
            .prepare(
                "SELECT a.attname::text FROM pg_index i
                   JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = ANY(i.indkey)
                  WHERE i.indrelid = to_regclass(?1) AND i.indisprimary
                  ORDER BY array_position(i.indkey::int2[], a.attnum)",
            )
            .and_then(|mut s| s.query_map([name], |r| r.get(0))?.collect())
            .map_err(refused)?;
        let identity: Option<String> = conn
            .prepare(
                "SELECT column_name FROM information_schema.columns
                  WHERE table_schema = current_schema() AND table_name = ?1 AND is_identity = 'YES'",
            )
            .and_then(|mut s| s.query_map([name], |r| r.get(0))?.next().transpose())
            .map_err(refused)?;
        if !columns.iter().all(|c| ident_ok(&c.name)) || !ident_ok(name) {
            return Err(refused(format!("nom inattendu dans la table « {name} »")));
        }
        // org_id leads 2.x keys but is constant here: order on the copied columns.
        let key: Vec<String> = key.into_iter().filter(|k| columns.iter().any(|c| &c.name == k)).collect();
        let key = if key.is_empty() { columns.iter().map(|c| c.name.clone()).collect() } else { key };
        tables.push(Table { name, columns, key, identity });
    }
    let version = if missing_columns == 0 {
        "1.9.x, schéma complet".to_owned()
    } else {
        format!("1.x antérieure, {missing_columns} colonne(s) ajoutée(s) avec leur valeur par défaut")
    };
    Ok((tables, version))
}

/// The value written for `v` in a column of type `kind`, or why it cannot be.
fn convert(kind: &str, v: Lite) -> Result<Value, String> {
    Ok(match (kind, v) {
        (_, Lite::Null) => Value::Null,
        ("bigint", Lite::Integer(i)) => Value::Integer(i),
        ("double precision", Lite::Real(r)) => Value::Real(r),
        ("double precision", Lite::Integer(i)) if i.unsigned_abs() <= 1 << 53 => Value::Real(i as f64),
        ("text", Lite::Text(s)) => Value::Text(s),
        // SQLite stores numbers given to a column without affinity as numbers.
        ("text", Lite::Integer(i)) => Value::Text(i.to_string()),
        (kind, Lite::Integer(i)) => return Err(format!("entier {i} pour une colonne {kind}")),
        (kind, Lite::Real(r)) => return Err(format!("réel {r} pour une colonne {kind}")),
        (kind, Lite::Text(s)) => {
            return Err(format!("texte « {} » pour une colonne {kind}", s.chars().take(40).collect::<String>()));
        }
        (kind, Lite::Blob(b)) => return Err(format!("binaire de {} octets pour une colonne {kind}", b.len())),
    })
}

/// Canonical bytes of a value: tag, then fixed-size or length-prefixed data.
fn feed(hash: &mut Sha256, v: &Value) {
    match v {
        Value::Null => hash.update([0]),
        Value::Integer(i) => {
            hash.update([1]);
            hash.update(i.to_be_bytes());
        }
        Value::Real(r) => {
            hash.update([2]);
            hash.update(r.to_bits().to_be_bytes());
        }
        Value::Text(s) => {
            hash.update([3]);
            hash.update((s.len() as u64).to_be_bytes());
            hash.update(s.as_bytes());
        }
        Value::Blob(b) => {
            hash.update([4]);
            hash.update((b.len() as u64).to_be_bytes());
            hash.update(b);
        }
    }
}

/// Rows in key order, with the target names (`source`: the source's names).
fn select(table: &Table, source: bool) -> String {
    let name = |target: &str| -> String {
        let c = table.columns.iter().find(|c| c.name == target);
        match c {
            Some(c) if source => c.source.clone(),
            _ => target.to_owned(),
        }
    };
    let cols: Vec<String> = table.columns.iter().map(|c| name(&c.name)).collect();
    let key: Vec<String> = table.key.iter().map(|k| name(k)).collect();
    format!("SELECT {} FROM {} ORDER BY {}", cols.join(", "), table.name, key.join(", "))
}

fn copy_table(tx: &Connection, lite: &rusqlite::Connection, table: &Table) -> Result<(u64, [u8; 32]), Error> {
    let n = table.columns.len();
    let per_batch = BATCH_ROWS.min(60_000 / n.max(1)).max(1);
    let names: Vec<&str> = table.columns.iter().map(|c| c.name.as_str()).collect();
    let mut stmt = lite.prepare(&select(table, true)).map_err(|e| failed(format!("{} : lecture : {e}", table.name)))?;
    let mut rows = stmt.query([]).map_err(|e| failed(format!("{} : lecture : {e}", table.name)))?;
    let mut hash = Sha256::new();
    let mut batch: Vec<Value> = Vec::with_capacity(per_batch * n);
    let mut read = 0u64;
    let key_at: Vec<usize> = table.key.iter().filter_map(|k| table.columns.iter().position(|c| &c.name == k)).collect();
    while let Some(row) = rows.next().map_err(|e| failed(format!("{} : lecture : {e}", table.name)))? {
        let mut values = Vec::with_capacity(n);
        for (i, col) in table.columns.iter().enumerate() {
            let raw: Lite = row.get(i).map_err(|e| failed(format!("{} : lecture : {e}", table.name)))?;
            let v = convert(&col.kind, raw).map_err(|why| {
                let id: Vec<String> = key_at
                    .iter()
                    .map(|&k| match row.get::<_, Lite>(k) {
                        Ok(Lite::Integer(i)) => i.to_string(),
                        Ok(Lite::Text(s)) => s,
                        _ => "?".into(),
                    })
                    .collect();
                failed(format!("{} [{}] colonne {} : {why}", table.name, id.join(", "), col.name))
            })?;
            values.push(v);
        }
        values.iter().for_each(|v| feed(&mut hash, v));
        batch.extend(values);
        read += 1;
        if batch.len() >= per_batch * n {
            insert(tx, table.name, &names, std::mem::take(&mut batch))?;
        }
    }
    if !batch.is_empty() {
        insert(tx, table.name, &names, batch)?;
    }
    if let Some(id) = &table.identity {
        tx.execute_batch(&format!(
            "SELECT setval(pg_get_serial_sequence('{t}', '{id}'), max({id})) FROM {t} HAVING max({id}) IS NOT NULL",
            t = table.name
        ))
        .map_err(|e| failed(format!("{} : séquence : {e}", table.name)))?;
    }
    Ok((read, hash.finalize().into()))
}

fn insert(tx: &Connection, table: &str, names: &[&str], values: Vec<Value>) -> Result<(), Error> {
    let n = names.len();
    let rows: Vec<String> = (0..values.len() / n)
        .map(|r| {
            let slots: Vec<String> = (1..=n).map(|c| format!("?{}", r * n + c)).collect();
            format!("({})", slots.join(", "))
        })
        .collect();
    let sql = format!("INSERT INTO {table} ({}) VALUES {}", names.join(", "), rows.join(", "));
    tx.execute(&sql, values).map_err(|e| failed(format!("{table} : écriture : {e}")))?;
    Ok(())
}

/// Count and hash the copy, read back in the same transaction.
fn hash_target(tx: &Connection, table: &Table) -> Result<(u64, [u8; 32]), Error> {
    let err = |e: crate::db::sql::Error| failed(format!("{} : relecture : {e}", table.name));
    let mut hash = Sha256::new();
    let mut written = 0u64;
    let n = table.columns.len();
    // Pages in key order: memory stays bounded whatever the table size.
    let sql = format!("{} LIMIT {FETCH_ROWS} OFFSET ?1", select(table, false));
    loop {
        let rows: Vec<Vec<Value>> = tx
            .prepare(&sql)
            .map_err(err)?
            .query_map([written as i64], |r| (0..n).map(|i| r.get::<_, Value>(i)).collect())
            .map_err(err)?
            .collect::<Result<_, _>>()
            .map_err(err)?;
        for row in &rows {
            row.iter().for_each(|v| feed(&mut hash, v));
        }
        written += rows.len() as u64;
        if rows.len() < FETCH_ROWS {
            break;
        }
    }
    Ok((written, hash.finalize().into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    const SCHEMA_1_9_3: &str = include_str!("testdata/sqlite-1.9.3-schema.sql");

    fn key() -> SecretBox {
        SecretBox::from_key([7; 32])
    }

    /// A 1.9.3 database with a scan, findings, a triage, a user and a sealed secret.
    fn source(dir: &Path, secrets: &SecretBox) -> std::path::PathBuf {
        let path = dir.join("pathos.db");
        let lite = rusqlite::Connection::open(&path).unwrap();
        lite.execute_batch(SCHEMA_1_9_3).unwrap();
        lite.execute(
            "INSERT INTO meta (key, value) VALUES ('key_check', ?1), ('aws_region', 'eu-west-3')",
            [secrets.seal(crate::crypto::KEY_CHECK, crate::crypto::KEY_CHECK.as_bytes())],
        )
        .unwrap();
        lite.execute_batch(
            "INSERT INTO scans (id, started_at, status) VALUES (1, '2026-10-01T10:00:00Z', 'success'), (7, '2026-10-02T10:00:00Z', 'success');
             INSERT INTO findings (id, scan_id, finding_arn, cve, severity, repository_name, image_hash, image_tags, epss_score)
               VALUES (1, 1, 'arn:1', 'CVE-2024-1', 'HIGH', 'acme/api', 'sha256:a', 'v1', 0.125),
                      (2, 7, 'arn:2', 'CVE-2024-2', 'CRITICAL', 'acme/web', 'sha256:b', 'v2', NULL);
             INSERT INTO triage (cve, status, note, decided_at, changed_at, changed_by)
               VALUES ('CVE-2024-1', 'false_positive', 'pas atteignable — « é »', '2026-10-03T09:00:00Z', '2026-10-03T09:00:00Z', 'admin');",
        )
        .unwrap();
        path
    }

    fn quiet() -> impl FnMut(&str) {
        |_: &str| {}
    }

    #[test]
    fn migrates_a_1_9_3_database_identically() {
        let dir = tempdir();
        let secrets = key();
        let path = source(&dir, &secrets);
        let before = std::fs::read(&path).unwrap();
        let pool = db::test_pool();
        let conn = pool.get().unwrap();
        let summary = migrate(&conn, &path, &secrets, false, &mut quiet()).unwrap();
        assert!(summary.tables.iter().all(|t| t.identical));
        assert_eq!(summary.tables.iter().find(|t| t.name == "findings").unwrap().written, 2);
        let comment: String =
            conn.query_row("SELECT note FROM triage WHERE cve = 'CVE-2024-1'", [], |r| r.get(0)).unwrap();
        assert_eq!(comment, "pas atteignable — « é »");
        // Identity sequences continue after the copied ids.
        conn.execute("INSERT INTO scans (started_at, status) VALUES ('x', 'success')", []).unwrap();
        assert_eq!(conn.last_insert_rowid().unwrap(), 8);
        let reports: i64 = conn.query_row("SELECT COUNT(*) FROM migration_reports", [], |r| r.get(0)).unwrap();
        assert_eq!(reports, 1);
        assert_eq!(std::fs::read(&path).unwrap(), before, "la source ne doit pas changer");
        // A second run finds the target occupied.
        assert_eq!(migrate(&conn, &path, &secrets, false, &mut quiet()).unwrap_err().code(), 1);
        // --replace starts over from the source.
        migrate(&conn, &path, &secrets, true, &mut quiet()).unwrap();
        let scans: i64 = conn.query_row("SELECT COUNT(*) FROM scans", [], |r| r.get(0)).unwrap();
        assert_eq!(scans, 2);
    }

    #[test]
    fn refuses_another_key_and_rolls_back_bad_values() {
        let dir = tempdir();
        let path = source(&dir, &key());
        let pool = db::test_pool();
        let conn = pool.get().unwrap();
        let other = SecretBox::from_key([8; 32]);
        assert_eq!(migrate(&conn, &path, &other, false, &mut quiet()).unwrap_err().code(), 1);

        let lite = rusqlite::Connection::open(&path).unwrap();
        lite.execute("UPDATE findings SET epss_score = 'pas un nombre' WHERE id = 2", []).unwrap();
        drop(lite);
        let err = migrate(&conn, &path, &key(), false, &mut quiet()).unwrap_err();
        assert_eq!(err.code(), 2);
        assert!(err.to_string().contains("findings [2] colonne epss_score"), "{err}");
        let rows: i64 = conn.query_row("SELECT COUNT(*) FROM scans", [], |r| r.get(0)).unwrap();
        assert_eq!(rows, 0, "transaction annulée");
    }

    #[test]
    fn refuses_unknown_tables() {
        let dir = tempdir();
        let path = source(&dir, &key());
        rusqlite::Connection::open(&path).unwrap().execute_batch("CREATE TABLE autre (x)").unwrap();
        let pool = db::test_pool();
        let conn = pool.get().unwrap();
        let err = migrate(&conn, &path, &key(), false, &mut quiet()).unwrap_err();
        assert_eq!(err.code(), 1);
        assert!(err.to_string().contains("autre"));
    }

    fn tempdir() -> std::path::PathBuf {
        let suffix: String = crate::crypto::random_bytes::<6>().iter().map(|b| format!("{b:02x}")).collect();
        let dir = std::env::temp_dir().join(format!("pathos-migrate-{suffix}"));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }
}
