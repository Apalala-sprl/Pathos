//! Remote debugging support: an in-memory journal of recent log lines and a
//! redacted diagnostic report the client can download, copy, or mail to
//! support — nothing leaves the instance unless a person sends it.

use std::collections::VecDeque;
use std::fmt::Write as _;
use std::io;
use std::sync::{LazyLock, Mutex};

use anyhow::Result;
use regex::Regex;

use crate::config::Config;
use crate::db::{self, sql::Connection};
use crate::queries;
use crate::settings;

/// Log lines kept in memory for the report (the full log stays on stdout).
const JOURNAL_LINES: usize = 2000;
/// Log lines included in a report.
pub const REPORT_LINES: usize = 400;

static JOURNAL: LazyLock<Mutex<VecDeque<String>>> = LazyLock::new(|| Mutex::new(VecDeque::new()));

fn push_line(line: &str) {
    let line = line.trim_end();
    if line.is_empty() {
        return;
    }
    let mut journal = JOURNAL.lock().unwrap_or_else(|e| e.into_inner());
    if journal.len() == JOURNAL_LINES {
        journal.pop_front();
    }
    journal.push_back(line.to_owned());
}

/// The last `n` journal lines, oldest first.
pub fn recent_lines(n: usize) -> Vec<String> {
    let journal = JOURNAL.lock().unwrap_or_else(|e| e.into_inner());
    journal.iter().skip(journal.len().saturating_sub(n)).cloned().collect()
}

/// `MakeWriter` for a tracing layer that feeds the journal.
#[derive(Clone, Copy, Default)]
pub struct JournalWriter;

pub struct JournalLine(Vec<u8>);

impl io::Write for JournalLine {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Drop for JournalLine {
    fn drop(&mut self) {
        for line in String::from_utf8_lossy(&self.0).lines() {
            push_line(line);
        }
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for JournalWriter {
    type Writer = JournalLine;

    fn make_writer(&'a self) -> Self::Writer {
        JournalLine(Vec::with_capacity(256))
    }
}

static REDACTIONS: LazyLock<Vec<(Regex, &'static str)>> = LazyLock::new(|| {
    [
        // AWS access key ids: keep the last four characters, like the UI.
        (r"\b(?:AKIA|ASIA|AROA|AIDA)[A-Z0-9]{8,}([A-Z0-9]{4})\b", "[clé …${1}]"),
        // Long opaque blobs: session tokens, secret keys, signatures.
        (r"[A-Za-z0-9/+=_-]{40,}", "[masqué]"),
        // AWS account ids.
        (r"\b\d{8}(\d{4})\b", "********${1}"),
        (r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", "[e-mail]"),
    ]
    .into_iter()
    .map(|(re, rep)| (Regex::new(re).expect("redaction regex"), rep))
    .collect()
});

static BEARER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)(bearer\s+)[A-Za-z0-9._~+/=-]+").expect("redaction regex"));

/// `key=value` / `"key": "value"` pairs whose name says secret.
static SECRET_PAIR: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)((?:secret|token|password|passwd|authorization|cookie|session|csrf|api[_-]?key)[A-Za-z_-]*"?\s*[:=]\s*"?)([^\s",}]+)"#,
    )
    .expect("redaction regex")
});

/// Remove what must not leave the client: secrets, key ids, tokens,
/// account ids and e-mail addresses. Applied to the whole report.
pub fn redact(text: &str) -> String {
    let text = BEARER.replace_all(text, "${1}[masqué]");
    let text = SECRET_PAIR.replace_all(&text, |c: &regex::Captures| {
        // Flags and numbers (`cookie_secure: true`, `session_hours: 12`) say nothing secret.
        let value = &c[2];
        let harmless = matches!(value, "true" | "false" | "None") || value.parse::<f64>().is_ok();
        format!("{}{}", &c[1], if harmless { value } else { "[masqué]" })
    });
    REDACTIONS.iter().fold(text.into_owned(), |acc, (re, rep)| re.replace_all(&acc, *rep).into_owned())
}

/// Part of the report that only needs the database and the configuration
/// (also used by `pathos diagnostic` when the web UI is unreachable).
pub fn base_report(conn: &Connection, config: &Config) -> Result<String> {
    let mut out = String::new();
    let now = db::now();
    writeln!(out, "Rapport de diagnostic Pathos {}", crate::VERSION)?;
    writeln!(out, "Généré le {now} (UTC)")?;
    writeln!(out)?;

    writeln!(out, "== Configuration ==")?;
    writeln!(out, "{config:#?}")?;
    let current = settings::load(conn, &config.aws_region)?;
    writeln!(out, "Région des scans : {}", current.region)?;
    writeln!(out, "Images importées : {}", current.scope.label())?;
    writeln!(out, "Proxy : {}", proxy_summary())?;
    writeln!(out)?;

    writeln!(out, "== Base de données ==")?;
    for table in ["scans", "findings", "finding_packages", "triage", "users", "sessions"] {
        let n: i64 = conn.query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r.get(0))?;
        writeln!(out, "{table:<17} {n}")?;
    }
    let (server, schema) = db::versions(conn)?;
    let size: i64 = conn.query_row("SELECT pg_database_size(current_database())", [], |r| r.get(0))?;
    writeln!(out, "connexion          {}", config.database.label())?;
    writeln!(out, "serveur            PostgreSQL {server}")?;
    writeln!(out, "schéma             version {schema} (binaire : {})", db::schema_target())?;
    writeln!(out, "connexions         {} au plus", config.database.pool)?;
    writeln!(out, "taille             {} Ko", size / 1024)?;
    writeln!(out, "fallback_credentials {}", count(conn, "fallback_credentials")?)?;
    writeln!(out, "sso_session        {}", count(conn, "sso_session")?)?;
    writeln!(out)?;

    writeln!(out, "== Derniers scans ==")?;
    for s in queries::scan_history(conn, 15)? {
        writeln!(
            out,
            "#{} {} {} région={} périmètre={} identifiants={} findings={} cve={} fin={}",
            s.id,
            s.started_at.as_deref().unwrap_or("—"),
            s.status,
            s.region.as_deref().unwrap_or("—"),
            s.scope.as_deref().unwrap_or("—"),
            s.credentials.as_deref().unwrap_or("—"),
            s.findings_count.map_or("—".into(), |n| n.to_string()),
            s.cve_count.map_or("—".into(), |n| n.to_string()),
            s.finished_at.as_deref().unwrap_or("—"),
        )?;
        if let Some(error) = s.error.filter(|e| !e.is_empty()) {
            writeln!(out, "    erreur : {error}")?;
        }
        if let Some(warning) = s.warning.filter(|w| !w.is_empty()) {
            writeln!(out, "    avertissement : {warning}")?;
        }
    }
    Ok(out)
}

fn count(conn: &Connection, table: &str) -> Result<i64> {
    Ok(conn.query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r.get(0))?)
}

/// Which proxy variables are set, without their values (they may hold credentials).
fn proxy_summary() -> String {
    let set: Vec<&str> = ["HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "NO_PROXY", "no_proxy"]
        .into_iter()
        .filter(|name| std::env::var_os(name).is_some())
        .collect();
    if set.is_empty() { "aucun".into() } else { format!("défini ({})", set.join(", ")) }
}

/// Complete report: base part, live state and the recent journal, redacted.
pub fn full_report(base: &str, live: &[(&str, String)], lines: &[String]) -> String {
    let mut out = base.to_owned();
    out.push_str("\n== État courant ==\n");
    for (name, value) in live {
        let _ = writeln!(out, "{name} : {value}");
    }
    let _ = writeln!(out, "\n== Journal ({} dernières lignes) ==", lines.len());
    for line in lines {
        out.push_str(line);
        out.push('\n');
    }
    redact(&out)
}

/// `mailto:` link with a short summary; the report itself goes as an
/// attachment (a URL cannot carry a file, and mail clients cap its length).
pub fn mailto(to: &str, summary: &str) -> String {
    let enc = |s: &str| percent_encoding::utf8_percent_encode(s, percent_encoding::NON_ALPHANUMERIC).to_string();
    let subject = format!("Pathos {} — demande de support", crate::VERSION);
    let body = format!(
        "Bonjour,\n\nDescription du problème :\n\n\n\nLe rapport de diagnostic (pathos-diagnostic.txt) est joint.\n\n{summary}\n"
    );
    // `to` is validated at startup (PATHOS_SUPPORT_EMAIL): no `?`, `&` or spaces.
    format!("mailto:{to}?subject={}&body={}", enc(&subject), enc(&body))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_secrets_ids_and_addresses() {
        let text = "AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY \
                    key ASIAIOSFODNN7EXAMPLE account 111122223333 \
                    Authorization: Bearer abc.def.ghi password=hunter2hunter2 \
                    {\"session_token\": \"IQoJb3JpZ2luX2VjEJr//////////wEaCWV1LXdlc3QtMyJHMEUCIQ\"} \
                    contact jean.dupont@exemple.be region eu-west-3 scan #12";
        let out = redact(text);
        for secret in
            ["wJalrXUtnFEMI", "ASIAIOSFODNN7", "111122223333", "abc.def.ghi", "hunter2", "IQoJb3JpZ2lu", "jean.dupont"]
        {
            assert!(!out.contains(secret), "{secret} encore présent dans : {out}");
        }
        assert!(out.contains("[clé …MPLE]"), "{out}");
        assert!(out.contains("********3333"), "{out}");
        assert!(out.contains("eu-west-3") && out.contains("scan #12"), "{out}");
        assert_eq!(redact("session_hours: 12, cookie_secure: true"), "session_hours: 12, cookie_secure: true");
    }

    #[test]
    fn journal_keeps_the_last_lines() {
        for i in 0..(JOURNAL_LINES + 5) {
            push_line(&format!("ligne {i}"));
        }
        let lines = recent_lines(3);
        assert_eq!(lines.len(), 3);
        assert_eq!(lines[2], format!("ligne {}", JOURNAL_LINES + 4));
    }

    #[test]
    fn mailto_is_encoded() {
        let link = mailto("support@exemple.be", "version 1.1.0 & co");
        assert!(link.starts_with("mailto:support@exemple.be?subject=Pathos"));
        assert!(!link.contains(' ') && !link.contains('\n') && link.contains("%26"));
    }
}
