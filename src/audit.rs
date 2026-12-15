//! Signed audit log (spec 017). Every line carries the hash of the previous
//! line of its chain (one chain per organisation, 0 for the platform) and
//! an Ed25519 signature of its own hash. The signing key is generated at
//! the first start and sealed by the instance key; the public key is in
//! clear, so that an export can be checked outside Pathos.
//!
//! Canonical form (version 1): `v1|` then, for each field in the order of
//! `FIELDS`, its length in bytes, `:`, its value, `|`. `hash` is the hex
//! SHA-256 of it; `signature` the base64 Ed25519 signature of `hash`.

use std::sync::OnceLock;

use anyhow::{Context, Result, anyhow, bail};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use ed25519_dalek::{Signer, Verifier};
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::crypto::SecretBox;
use crate::db::{sql::Connection, sql::OptionalExtension, sql::params};

/// Chain of the platform (logins, organisations, instance).
pub const PLATFORM: i64 = 0;
const KEY_CONTEXT: &str = "audit-signing-key";
/// Hash before the first line of a chain.
pub const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";
const MAX_DETAIL: usize = 1000;

static KEY: OnceLock<ed25519_dalek::SigningKey> = OnceLock::new();

/// Load the signing key, creating it at the first start.
pub fn init(conn: &Connection, secrets: &SecretBox) -> Result<()> {
    let sealed: Option<String> =
        conn.query_row("SELECT value FROM instance_meta WHERE key = 'audit_key'", [], |r| r.get(0)).optional()?;
    let key = match sealed {
        Some(s) => {
            let raw = secrets
                .open(KEY_CONTEXT, &s)
                .context("clé de signature de l'audit illisible avec la clé d'instance actuelle")?;
            let seed: [u8; 32] = raw.try_into().map_err(|_| anyhow!("clé de signature de l'audit tronquée"))?;
            ed25519_dalek::SigningKey::from_bytes(&seed)
        }
        None => {
            let key = ed25519_dalek::SigningKey::from_bytes(&crate::crypto::random_bytes::<32>());
            conn.execute(
                "INSERT INTO instance_meta (key, value) VALUES ('audit_key', ?1), ('audit_public_key', ?2)",
                params![secrets.seal(KEY_CONTEXT, key.as_bytes()), STANDARD.encode(key.verifying_key().as_bytes())],
            )?;
            tracing::info!("clé de signature du journal d'audit créée");
            key
        }
    };
    let _ = KEY.set(key);
    Ok(())
}

pub fn public_key(conn: &Connection) -> Result<Option<String>> {
    Ok(conn.query_row("SELECT value FROM instance_meta WHERE key = 'audit_public_key'", [], |r| r.get(0)).optional()?)
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct Entry {
    pub actor: String,
    pub ip: String,
    /// `login`, `access`, `action`, `denied` or `system`.
    pub kind: &'static str,
    pub method: String,
    pub path: String,
    pub status: i64,
    pub detail: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct Line {
    pub chain: i64,
    pub seq: i64,
    pub at: String,
    pub actor: String,
    pub ip: String,
    pub kind: String,
    pub method: String,
    pub path: String,
    pub status: i64,
    pub detail: String,
    pub prev_hash: String,
    pub hash: String,
    pub signature: String,
}

impl Line {
    pub fn canonical(&self) -> String {
        let fields: [String; 11] = [
            self.chain.to_string(),
            self.seq.to_string(),
            self.at.clone(),
            self.actor.clone(),
            self.ip.clone(),
            self.kind.clone(),
            self.method.clone(),
            self.path.clone(),
            self.status.to_string(),
            self.detail.clone(),
            self.prev_hash.clone(),
        ];
        let mut out = String::from("v1|");
        for f in &fields {
            out.push_str(&format!("{}:{}|", f.len(), f));
        }
        out
    }

    pub fn compute_hash(&self) -> String {
        Sha256::digest(self.canonical().as_bytes()).iter().map(|b| format!("{b:02x}")).collect()
    }
}

fn clip(text: &str, max: usize) -> String {
    if text.len() <= max {
        return text.to_owned();
    }
    let mut end = max;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &text[..end])
}

/// Append `entry` to `chain`; appends to one chain are serialised by the
/// row lock on its head.
pub fn append(conn: &Connection, chain: i64, entry: &Entry) -> Result<i64> {
    let Some(key) = KEY.get() else { bail!("journal d'audit non initialisé") };
    let tx = conn.transaction()?;
    tx.execute(
        "INSERT INTO audit_heads (chain, seq, hash) VALUES (?1, 0, ?2) ON CONFLICT DO NOTHING",
        params![chain, GENESIS],
    )?;
    let (seq, prev): (i64, String) =
        tx.query_row("SELECT seq, hash FROM audit_heads WHERE chain = ?1 FOR UPDATE", [chain], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })?;
    let mut line = Line {
        chain,
        seq: seq + 1,
        at: crate::db::now(),
        actor: clip(&entry.actor, 200),
        ip: clip(&entry.ip, 64),
        kind: entry.kind.to_owned(),
        method: clip(&entry.method, 16),
        path: clip(&entry.path, 500),
        status: entry.status,
        detail: clip(&entry.detail, MAX_DETAIL),
        prev_hash: prev,
        hash: String::new(),
        signature: String::new(),
    };
    line.hash = line.compute_hash();
    line.signature = STANDARD.encode(key.sign(line.hash.as_bytes()).to_bytes());
    tx.execute(
        "INSERT INTO audit_log (chain, seq, at, actor, ip, kind, method, path, status, detail, prev_hash, hash, signature)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
        params![
            line.chain,
            line.seq,
            line.at,
            line.actor,
            line.ip,
            line.kind,
            line.method,
            line.path,
            line.status,
            line.detail,
            line.prev_hash,
            line.hash,
            line.signature
        ],
    )?;
    tx.execute("UPDATE audit_heads SET seq = ?2, hash = ?3 WHERE chain = ?1", params![chain, line.seq, line.hash])?;
    tx.commit()?;
    Ok(line.seq)
}

/// Record without failing the caller: an audit write error is logged.
pub async fn record(pool: &crate::db::DbPool, chain: i64, entry: Entry) {
    if let Err(err) = crate::db::run(pool, move |conn| append(conn, chain, &entry)).await {
        tracing::error!(chain, error = %format!("{err:#}"), "écriture du journal d'audit impossible");
    }
}

const COLUMNS: &str = "chain, seq, at, actor, ip, kind, method, path, status, detail, prev_hash, hash, signature";

fn line(r: &crate::db::sql::Row<'_>) -> crate::db::sql::Result<Line> {
    Ok(Line {
        chain: r.get(0)?,
        seq: r.get(1)?,
        at: r.get(2)?,
        actor: r.get(3)?,
        ip: r.get(4)?,
        kind: r.get(5)?,
        method: r.get(6)?,
        path: r.get(7)?,
        status: r.get(8)?,
        detail: r.get(9)?,
        prev_hash: r.get(10)?,
        hash: r.get(11)?,
        signature: r.get(12)?,
    })
}

#[derive(Debug, PartialEq, Eq)]
pub struct Verdict {
    pub checked: i64,
    pub last_hash: String,
    /// First line in fault and why.
    pub fault: Option<(i64, String)>,
}

/// Check the hashes, signatures and sequence of `chain` from its start.
pub fn verify(conn: &Connection, chain: i64, public_key: &str) -> Result<Verdict> {
    let raw = STANDARD.decode(public_key.trim()).context("clé publique illisible")?;
    let raw: [u8; 32] = raw.try_into().map_err(|_| anyhow!("clé publique de taille inattendue"))?;
    let vk = ed25519_dalek::VerifyingKey::from_bytes(&raw)?;
    let mut prev = GENESIS.to_owned();
    let mut expected = 1;
    let mut checked = 0;
    let page = 5000;
    loop {
        let mut stmt = conn.prepare(&format!(
            "SELECT {COLUMNS} FROM audit_log WHERE chain = ?1 AND seq >= ?2 ORDER BY seq LIMIT {page}"
        ))?;
        let rows: Vec<Line> = stmt.query_map(params![chain, expected], line)?.collect::<Result<_, _>>()?;
        for l in &rows {
            let fault = if l.seq != expected {
                Some(format!("ligne {expected} manquante (suivante : {})", l.seq))
            } else if l.prev_hash != prev {
                Some("empreinte précédente différente : ligne supprimée, insérée ou réordonnée".to_owned())
            } else if l.compute_hash() != l.hash {
                Some("empreinte recalculée différente : ligne modifiée".to_owned())
            } else {
                let sig = STANDARD.decode(&l.signature).ok().and_then(|s| <[u8; 64]>::try_from(s).ok());
                match sig.map(|s| vk.verify(l.hash.as_bytes(), &ed25519_dalek::Signature::from_bytes(&s))) {
                    Some(Ok(())) => None,
                    _ => Some("signature invalide".to_owned()),
                }
            };
            if let Some(why) = fault {
                return Ok(Verdict { checked, last_hash: prev, fault: Some((l.seq, why)) });
            }
            prev = l.hash.clone();
            expected += 1;
            checked += 1;
        }
        if rows.len() < page {
            break;
        }
    }
    // Lines removed at the end: the head remembers how far the chain went.
    let head: Option<(i64, String)> = conn
        .query_row("SELECT seq, hash FROM audit_heads WHERE chain = ?1", [chain], |r| Ok((r.get(0)?, r.get(1)?)))
        .optional()?;
    if let Some((seq, hash)) = head
        && (seq != checked || hash != prev)
    {
        return Ok(Verdict {
            checked,
            last_hash: prev,
            fault: Some((checked + 1, format!("la chaîne s'arrête à {checked} ligne(s), la tête en annonce {seq}"))),
        });
    }
    Ok(Verdict { checked, last_hash: prev, fault: None })
}

#[derive(Default)]
pub struct Filter {
    pub actor: String,
    pub kind: String,
    pub text: String,
}

/// Newest lines first, `limit` at most, from `before` (exclusive) if given.
pub fn lines(conn: &Connection, chain: i64, f: &Filter, before: Option<i64>, limit: i64) -> Result<Vec<Line>> {
    let mut stmt = conn.prepare(&format!(
        "SELECT {COLUMNS} FROM audit_log
          WHERE chain = ?1 AND (?2 = '' OR actor = ?2) AND (?3 = '' OR kind = ?3)
            AND (?4 = '' OR strpos(lower(path || ' ' || detail), lower(?4)) > 0)
            AND seq < ?5
          ORDER BY seq DESC LIMIT ?6"
    ))?;
    let rows = stmt.query_map(params![chain, f.actor, f.kind, f.text, before.unwrap_or(i64::MAX), limit], line)?;
    Ok(rows.collect::<Result<_, _>>()?)
}

/// The whole chain in order, as JSON lines, preceded by the public key.
pub fn export(conn: &Connection, chain: i64) -> Result<String> {
    let mut out =
        serde_json::json!({ "format": "pathos-audit-v1", "chain": chain, "public_key": public_key(conn)? }).to_string();
    out.push('\n');
    let mut stmt = conn.prepare(&format!("SELECT {COLUMNS} FROM audit_log WHERE chain = ?1 ORDER BY seq"))?;
    for l in stmt.query_map([chain], line)? {
        out.push_str(&serde_json::to_string(&l?)?);
        out.push('\n');
    }
    Ok(out)
}

// ── Page, verification, export ───────────────────────────────────────────

use askama::Template;
use axum::extract::{Query, State};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};

use crate::auth::CurrentUser;
use crate::state::AppState;
use crate::views::{AppError, Layout, PageResult, layout, render};

#[derive(serde::Deserialize, Default)]
pub struct AuditQuery {
    #[serde(default)]
    chain: Option<i64>,
    #[serde(default)]
    actor: String,
    #[serde(default)]
    kind: String,
    #[serde(default)]
    q: String,
    #[serde(default)]
    before: Option<i64>,
}

/// The chain a user may read: its organisation's, or the platform's for a
/// platform administrator who asks for it.
fn readable(user: &CurrentUser, wanted: Option<i64>) -> Option<i64> {
    match wanted {
        Some(PLATFORM) if user.admin => Some(PLATFORM),
        Some(c) if c == user.org => Some(c),
        None => Some(user.org),
        _ => None,
    }
}

#[derive(Template)]
#[template(path = "audit.html")]
pub struct AuditPage {
    pub layout: Layout,
    pub chain: i64,
    pub lines: Vec<Line>,
    pub actor: String,
    pub kind: String,
    pub q: String,
    pub older: Option<i64>,
    pub public_key: String,
    pub platform: bool,
}

const PAGE: i64 = 100;

pub async fn page(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Query(q): Query<AuditQuery>,
) -> PageResult {
    let Some(chain) = readable(&user, q.chain) else {
        return Ok((StatusCode::FORBIDDEN, "journal non autorisé").into_response());
    };
    let filter =
        Filter { actor: q.actor.trim().to_owned(), kind: q.kind.trim().to_owned(), text: q.q.trim().to_owned() };
    let before = q.before;
    let (lines, public_key) = crate::db::run(&state.pool, move |conn| {
        Ok((lines(conn, chain, &filter, before, PAGE)?, public_key(conn)?.unwrap_or_default()))
    })
    .await?;
    let older = (lines.len() as i64 == PAGE).then(|| lines.last().map(|l| l.seq)).flatten();
    render(&AuditPage {
        layout: layout(&state, &user, "Journal d'audit", "admin").await?,
        chain,
        lines,
        actor: q.actor,
        kind: q.kind,
        q: q.q,
        older,
        public_key,
        platform: user.admin,
    })
}

pub async fn api_verify(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Query(q): Query<AuditQuery>,
) -> Result<Response, AppError> {
    let Some(chain) = readable(&user, q.chain) else {
        return Ok(
            (StatusCode::FORBIDDEN, Json(serde_json::json!({ "error": "journal non autorisé" }))).into_response()
        );
    };
    let verdict = crate::db::run(&state.pool, move |conn| {
        let public = public_key(conn)?.unwrap_or_default();
        if public.is_empty() {
            return Ok(Verdict { checked: 0, last_hash: GENESIS.to_owned(), fault: None });
        }
        verify(conn, chain, &public)
    })
    .await?;
    Ok(Json(serde_json::json!({
        "chain": chain,
        "checked": verdict.checked,
        "last_hash": verdict.last_hash,
        "fault": verdict.fault.map(|(seq, why)| serde_json::json!({ "seq": seq, "reason": why })),
    }))
    .into_response())
}

pub async fn export_page(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Query(q): Query<AuditQuery>,
) -> Result<Response, AppError> {
    let Some(chain) = readable(&user, q.chain) else {
        return Ok((StatusCode::FORBIDDEN, "journal non autorisé").into_response());
    };
    let body = crate::db::run(&state.pool, move |conn| export(conn, chain)).await?;
    Ok((
        [
            (header::CONTENT_TYPE, "application/x-ndjson; charset=utf-8".to_owned()),
            (header::CONTENT_DISPOSITION, format!("attachment; filename=\"pathos-audit-{chain}.jsonl\"")),
        ],
        body,
    )
        .into_response())
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::db;

    pub fn ready(conn: &Connection) -> String {
        init(conn, &SecretBox::from_key([9; 32])).unwrap();
        // The key is process-wide: tests share it, each base stores its own public key.
        let key = KEY.get().unwrap();
        let public = STANDARD.encode(key.verifying_key().as_bytes());
        conn.execute(
            "INSERT INTO instance_meta (key, value) VALUES ('audit_public_key', ?1)
             ON CONFLICT (key) DO UPDATE SET value = excluded.value",
            [&public],
        )
        .unwrap();
        public
    }

    fn entry(path: &str) -> Entry {
        Entry {
            actor: "alice".into(),
            ip: "10.0.0.1".into(),
            kind: "action",
            method: "POST".into(),
            path: path.into(),
            status: 204,
            detail: String::new(),
        }
    }

    #[test]
    fn chain_detects_tampering() {
        let pool = db::test_pool();
        let conn = pool.get().unwrap();
        let public = ready(&conn);
        for i in 0..5 {
            append(&conn, 1, &entry(&format!("/api/v1/triage/CVE-{i}"))).unwrap();
        }
        append(&conn, 2, &entry("/autre")).unwrap();
        let ok = verify(&conn, 1, &public).unwrap();
        assert_eq!((ok.checked, ok.fault), (5, None));
        assert_eq!(verify(&conn, 2, &public).unwrap().checked, 1, "chaînes séparées");

        conn.execute("UPDATE audit_log SET actor = 'mallory' WHERE chain = 1 AND seq = 3", []).unwrap();
        assert_eq!(verify(&conn, 1, &public).unwrap().fault.unwrap().0, 3, "ligne modifiée");
        conn.execute("UPDATE audit_log SET actor = 'alice' WHERE chain = 1 AND seq = 3", []).unwrap();
        assert!(verify(&conn, 1, &public).unwrap().fault.is_none());

        conn.execute("DELETE FROM audit_log WHERE chain = 1 AND seq = 2", []).unwrap();
        assert_eq!(verify(&conn, 1, &public).unwrap().fault.unwrap().0, 3, "ligne supprimée");
    }

    #[test]
    fn truncation_and_forged_lines_are_detected() {
        let pool = db::test_pool();
        let conn = pool.get().unwrap();
        let public = ready(&conn);
        for _ in 0..3 {
            append(&conn, 1, &entry("/x")).unwrap();
        }
        conn.execute("DELETE FROM audit_log WHERE chain = 1 AND seq = 3", []).unwrap();
        assert!(verify(&conn, 1, &public).unwrap().fault.is_some(), "fin de chaîne supprimée");
        // A forged line with a correct hash but without the key.
        conn.execute("UPDATE audit_heads SET seq = 2, hash = (SELECT hash FROM audit_log WHERE chain = 1 AND seq = 2) WHERE chain = 1", [])
            .unwrap();
        let last: Line =
            conn.query_row(&format!("SELECT {COLUMNS} FROM audit_log WHERE chain = 1 AND seq = 2"), [], line).unwrap();
        let mut forged = Line { seq: 3, prev_hash: last.hash.clone(), actor: "mallory".into(), ..last };
        forged.hash = forged.compute_hash();
        forged.signature = STANDARD.encode([0u8; 64]);
        conn.execute(
            "INSERT INTO audit_log (chain, seq, at, actor, ip, kind, method, path, status, detail, prev_hash, hash, signature)
             VALUES (1, 3, ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            params![forged.at, forged.actor, forged.ip, forged.kind, forged.method, forged.path, forged.status, forged.detail, forged.prev_hash, forged.hash, forged.signature],
        )
        .unwrap();
        conn.execute("UPDATE audit_heads SET seq = 3, hash = ?1 WHERE chain = 1", [&forged.hash]).unwrap();
        let v = verify(&conn, 1, &public).unwrap();
        assert_eq!(v.fault.unwrap(), (3, "signature invalide".to_owned()));
        assert!(export(&conn, 1).unwrap().starts_with("{\"chain\":1"));
    }
}
