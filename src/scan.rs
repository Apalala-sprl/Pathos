//! Scan runner and scheduler: one scan at a time, a stale-run sweep after a
//! crash, a catch-up scan at boot and a periodic scan.

use std::time::Duration;

use anyhow::Result;
use chrono::Utc;

use crate::aws::{self, Origin};
use crate::db::{self, sql::Connection, sql::params};
use crate::settings::{self, ScanSettings, Scope};
use crate::state::AppState;
use crate::transform::{FindingRow, RawPackage, attach_lambdas, collect_rows, merge_findings};

pub const STALE_MESSAGE: &str = "interrompu au redémarrage ou crash";
const STALE_AFTER_HOURS: i64 = 2;

#[derive(Debug, PartialEq, Eq)]
pub enum Trigger {
    Accepted(i64),
    Busy,
}

/// Start a scan in the background unless one is already running.
pub async fn trigger(state: &AppState) -> Result<Trigger> {
    let Ok(guard) = state.scan_lock.clone().try_lock_owned() else {
        return Ok(Trigger::Busy);
    };
    let origin = state.credentials.planned_origin().await;
    let default_region = state.config.aws_region.clone();
    let started = db::run(&state.pool, move |conn| {
        let running: bool =
            conn.query_row("SELECT EXISTS(SELECT 1 FROM scans WHERE status = 'running')", [], |r| r.get(0))?;
        if running {
            return Ok(None);
        }
        let settings = settings::load(conn, &default_region)?;
        conn.execute(
            "INSERT INTO scans (status, started_at, credentials, region, scope) VALUES ('running', ?1, ?2, ?3, ?4)",
            params![db::now(), origin.as_str(), settings.region, settings.scope.as_str()],
        )?;
        Ok(Some((conn.last_insert_rowid()?, settings)))
    })
    .await?;
    let Some((scan_id, settings)) = started else { return Ok(Trigger::Busy) };

    let state = state.clone();
    crate::tenant::spawn(async move {
        let _guard = guard;
        let outcome = execute(&state, scan_id, &settings).await;
        let pool = state.pool.clone();
        let result = db::run(&pool, move |conn| {
            match outcome {
                Ok(done) => {
                    store_success(conn, scan_id, done)?;
                    match crate::pretriage::apply_all(conn) {
                        Ok(0) => {}
                        Ok(n) => tracing::info!(scan_id, decisions = n, "pré-traitement appliqué"),
                        Err(err) => tracing::warn!(scan_id, error = %err, "pré-traitement en échec"),
                    }
                }
                Err((origin, message)) => {
                    tracing::warn!(scan_id, origin = origin.as_str(), error = %message, "scan en échec");
                    conn.execute(
                        "UPDATE scans SET status = 'failed', error = ?1, finished_at = ?2, credentials = ?3 WHERE id = ?4",
                        params![message, db::now(), origin.as_str(), scan_id],
                    )?;
                }
            }
            Ok(())
        })
        .await;
        match result {
            Ok(()) => {
                tracing::info!(scan_id, "scan terminé");
                // Microsoft Defender findings into the new scan (or the current one if this scan failed).
                crate::defender::after_scan(&state).await;
                // CVSS / EPSS of ENISA, cve.org and FIRST for the CVEs never looked up.
                if let Err(err) = crate::scores::start_refresh(&state, true, "scan").await {
                    tracing::warn!(scan_id, error = %format!("{err:#}"), "recherche des scores impossible");
                }
                // Origins of the image layers, for the layer of each package.
                if crate::layers::try_start_refresh() {
                    match crate::layers::refresh_origins(&state).await {
                        Ok((n, problems)) => {
                            tracing::info!(scan_id, images = n, problemes = problems.len(), "origine des couches lue");
                            for p in problems.iter().take(5) {
                                tracing::warn!(scan_id, probleme = %p, "origine des couches");
                            }
                        }
                        Err(err) => tracing::warn!(scan_id, error = %format!("{err:#}"), "origine des couches non lue"),
                    }
                }
            }
            Err(err) => {
                tracing::error!(scan_id, error = %err, "écriture du scan impossible");
                let message = format!("écriture impossible : {err}");
                let _ = db::run(&state.pool, move |conn| {
                    conn.execute(
                        "UPDATE scans SET status = 'failed', error = ?1, finished_at = ?2 WHERE id = ?3 AND status = 'running'",
                        params![message, db::now(), scan_id],
                    )?;
                    Ok(())
                })
                .await;
            }
        }
    });
    Ok(Trigger::Accepted(scan_id))
}

type Rows = Vec<(FindingRow, Vec<RawPackage>)>;

/// A successful scan, ready to be stored.
pub struct Completed {
    pub origin: Origin,
    pub rows: Rows,
    /// Non-fatal problem (Lambda inventory unavailable), shown in the history.
    pub warning: Option<String>,
    /// Containers running on ECS, by image digest.
    pub containers: Vec<crate::aws::RunningContainer>,
}

async fn execute(state: &AppState, scan_id: i64, settings: &ScanSettings) -> Result<Completed, (Origin, String)> {
    let (origin, keys) = state.credentials.select().await.map_err(|e| (Origin::Ambient, e.to_string()))?;
    let region = settings.region.as_str();
    tracing::info!(scan_id, origin = origin.as_str(), region, scope = settings.scope.as_str(), "scan démarré");
    let fail = |e: anyhow::Error| (origin, error_message(&e.to_string(), origin));

    // Lambda is not part of Inspector's usage count: list the images it runs.
    // Missing `lambda:*` rights only cost the Lambda part, not the scan.
    let lambda = aws::lambda_client(state.credentials.base(), keys.as_ref(), region);
    let (lambdas, warning) = match aws::lambda_images(&lambda).await {
        Ok(map) => (map, None),
        Err(err) => {
            tracing::warn!(scan_id, error = %err, "inventaire Lambda indisponible");
            let text: String = err.to_string().chars().take(300).collect();
            (Default::default(), Some(format!("Images des fonctions Lambda non résolues : {text}")))
        }
    };

    // Which ECS containers run each image: missing `ecs:*` rights only
    // cost this list, like Lambda.
    let ecs = aws::ecs_client(state.credentials.base(), keys.as_ref(), region);
    let (containers, ecs_warning) = match aws::ecs_containers(&ecs).await {
        Ok(list) => (list, None),
        Err(err) => {
            tracing::warn!(scan_id, error = %err, "inventaire ECS indisponible");
            let text: String = err.to_string().chars().take(300).collect();
            (Vec::new(), Some(format!("Conteneurs ECS non listés : {text}")))
        }
    };
    let warning = match (warning, ecs_warning) {
        (Some(a), Some(b)) => Some(format!("{a} · {b}")),
        (a, b) => a.or(b),
    };

    let inspector = aws::inspector_client(state.credentials.base(), keys.as_ref(), region);
    let findings = match settings.scope {
        Scope::All => aws::fetch_findings(&inspector, aws::all_images()).await.map_err(fail)?,
        Scope::InUse => {
            let mut found = aws::fetch_findings(&inspector, aws::images_in_use()).await.map_err(fail)?;
            for criteria in aws::images_by_hash(lambdas.keys()) {
                found = merge_findings(found, aws::fetch_findings(&inspector, criteria).await.map_err(fail)?);
            }
            found
        }
    };
    let zipped = aws::fetch_findings(&inspector, aws::lambda_functions()).await.map_err(fail)?;
    let findings = merge_findings(findings, zipped);
    let mut rows = collect_rows(findings);
    attach_lambdas(&mut rows, &lambdas);
    Ok(Completed { origin, rows, warning, containers })
}

/// Human message for a failed scan; expired credentials get an actionable text.
pub fn error_message(raw: &str, origin: Origin) -> String {
    let lower = raw.to_ascii_lowercase();
    let expired = [
        "expiredtoken",
        "token included in the request is expired",
        "unrecognizedclientexception",
        "invalidclienttokenid",
    ]
    .iter()
    .any(|m| lower.contains(m));
    let missing = [
        "no credentials",
        "credentialsnotloaded",
        "failed to load credentials",
        "credentials provider was not enabled",
    ]
    .iter()
    .any(|m| lower.contains(m));
    match (expired, missing, origin) {
        (true, _, Origin::Sso) => "Session SSO expirée — reconnectez le SSO depuis l'onglet AWS.".into(),
        (true, _, Origin::Fallback) => {
            "Clés de secours expirées — recollez des clés dans l'onglet AWS ou reconnectez le SSO.".into()
        }
        (true, _, Origin::Ambient) => "Identifiants AWS de l'environnement expirés.".into(),
        (false, true, _) => "Aucun identifiant AWS : connectez le SSO, collez des clés de secours \
                              ou fournissez un rôle IAM au conteneur."
            .into(),
        _ if raw.is_empty() => "erreur inconnue".into(),
        _ => raw.chars().take(2000).collect(),
    }
}

/// Persist the payload and mark the scan successful, in one transaction.
pub fn store_success(conn: &mut Connection, scan_id: i64, done: Completed) -> Result<()> {
    let Completed { origin, rows, warning, containers } = done;
    let tx = conn.transaction()?;
    {
        let mut container_stmt = tx.prepare(
            "INSERT INTO running_containers (scan_id, image_hash, cluster, task_group, task, container,
               launch_type, started_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        )?;
        for c in &containers {
            container_stmt.execute(params![
                scan_id,
                c.image_hash,
                c.cluster,
                c.group,
                c.task,
                c.container,
                c.launch_type,
                c.started_at
            ])?;
        }
    }
    {
        let mut finding_stmt = tx.prepare(
            "INSERT INTO findings (scan_id, cve, severity, status, title, description, exploit_available,
               fix_available, inspector_score, epss_score, repository_name, image_hash, image_tags,
               in_use_count, last_in_use_at, resource_arn, finding_arn, lambda_functions)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18)",
        )?;
        let mut package_stmt = tx.prepare(
            "INSERT INTO finding_packages (finding_id, name, version, package_manager, file_path,
               fixed_in_version, source_layer_hash, remediation)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        )?;
        for (row, packages) in &rows {
            finding_stmt.execute(params![
                scan_id,
                row.cve,
                row.severity,
                row.status,
                row.title,
                row.description,
                row.exploit_available,
                row.fix_available,
                row.inspector_score,
                row.epss_score,
                row.repository_name,
                row.image_hash,
                row.image_tags,
                row.in_use_count,
                row.last_in_use_at,
                row.resource_arn,
                row.finding_arn,
                row.lambda_functions,
            ])?;
            let finding_id = tx.last_insert_rowid()?;
            for p in packages {
                package_stmt.execute(params![
                    finding_id,
                    p.name,
                    p.version,
                    p.package_manager,
                    p.file_path,
                    p.fixed_in_version,
                    p.source_layer_hash,
                    p.remediation,
                ])?;
            }
        }
    }
    let cves: std::collections::HashSet<_> = rows.iter().filter_map(|(r, _)| r.cve.as_deref()).collect();
    tx.execute(
        "UPDATE scans SET status = 'success', finished_at = ?1, findings_count = ?2, cve_count = ?3,
           credentials = ?4, error = NULL, warning = ?5 WHERE id = ?6",
        params![db::now(), rows.len() as i64, cves.len() as i64, origin.as_str(), warning, scan_id],
    )?;
    tx.commit()?;
    Ok(())
}

/// Fail scans still `running` after a crash or restart.
pub fn sweep_stale(conn: &Connection, startup: bool) -> Result<usize> {
    let mut stmt = conn.prepare("SELECT id, started_at FROM scans WHERE status = 'running'")?;
    let rows: Vec<(i64, Option<String>)> =
        stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?.collect::<Result<_, _>>()?;
    let now = Utc::now();
    let mut swept = 0;
    for (id, started) in rows {
        let stale = startup
            || started
                .as_deref()
                .and_then(db::parse_ts)
                .is_none_or(|s| now - s > chrono::Duration::hours(STALE_AFTER_HOURS));
        if stale {
            swept += conn.execute(
                "UPDATE scans SET status = 'failed', error = ?1, finished_at = ?2 WHERE id = ?3 AND status = 'running'",
                params![STALE_MESSAGE, db::now(), id],
            )?;
        }
    }
    Ok(swept)
}

pub fn last_success(conn: &Connection) -> Result<Option<chrono::DateTime<Utc>>> {
    let last: Option<String> =
        conn.query_row("SELECT MAX(COALESCE(finished_at, started_at)) FROM scans WHERE status = 'success'", [], |r| {
            r.get(0)
        })?;
    Ok(last.as_deref().and_then(db::parse_ts))
}

pub fn catchup_needed(conn: &Connection, interval_h: f64) -> Result<bool> {
    if interval_h <= 0.0 {
        return Ok(false);
    }
    Ok(match last_success(conn)? {
        None => true,
        Some(last) => (Utc::now() - last).num_seconds() as f64 > interval_h * 3600.0,
    })
}

/// Active organisations, oldest first: scheduled work runs for each.
async fn active_orgs(state: &AppState) -> Vec<i64> {
    db::run(&state.pool, |conn| {
        let mut stmt = conn.prepare("SELECT id FROM organisations WHERE status = 'active' ORDER BY id")?;
        Ok(stmt.query_map([], |r| r.get(0))?.collect::<Result<Vec<i64>, _>>()?)
    })
    .await
    .unwrap_or_else(|err| {
        tracing::error!(error = %err, "liste des organisations");
        Vec::new()
    })
}

/// Start a scan for `org`, waiting while another organisation's scan runs
/// (one scan at a time on the instance), then until it is finished.
async fn scheduled_scan(state: &AppState, org: i64, why: &str) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(6 * 3600);
    loop {
        match crate::tenant::scope(org, trigger(state)).await {
            Ok(Trigger::Busy) if tokio::time::Instant::now() < deadline => {
                tokio::time::sleep(Duration::from_secs(60)).await;
            }
            Ok(Trigger::Busy) => {
                tracing::warn!(org, "{why} abandonné : un scan occupe l'instance depuis 6 h");
                return;
            }
            Ok(Trigger::Accepted(id)) => {
                tracing::info!(org, scan_id = id, "{why} lancé");
                // The lock is free again once this scan is stored.
                let _ = state.scan_lock.lock().await;
                return;
            }
            Err(err) => {
                tracing::error!(org, error = %err, "{why}");
                return;
            }
        }
    }
}

/// Background loop: startup sweep + catch-up, then periodic scans and an
/// hourly stale sweep, for every active organisation.
pub fn spawn_scheduler(state: AppState) {
    tokio::spawn(async move {
        // Nothing can be running at boot: every `running` row is a leftover.
        for org in active_orgs(&state).await {
            match crate::tenant::scope(org, db::run(&state.pool, |conn| sweep_stale(conn, true))).await {
                Ok(n) if n > 0 => tracing::warn!(org, swept = n, "scans interrompus marqués en échec"),
                Ok(_) => {}
                Err(err) => tracing::error!(org, error = %err, "balayage des scans interrompus"),
            }
        }
        let interval_h = state.config.scan_interval_hours;
        if interval_h <= 0.0 {
            tracing::info!("planification désactivée (PATHOS_SCAN_INTERVAL_HOURS=0)");
        }
        let interval = Duration::from_secs_f64((interval_h * 3600.0).max(60.0));

        if interval_h > 0.0 {
            for org in active_orgs(&state).await {
                let needed =
                    crate::tenant::scope(org, db::run(&state.pool, move |conn| catchup_needed(conn, interval_h))).await;
                if matches!(needed, Ok(true)) {
                    scheduled_scan(&state, org, "scan de rattrapage").await;
                }
            }
        }

        let mut next_scan = tokio::time::Instant::now() + interval;
        let mut sweep = tokio::time::interval(Duration::from_secs(3600));
        sweep.tick().await;
        loop {
            if interval_h > 0.0 {
                let at = Utc::now()
                    + chrono::Duration::from_std(next_scan - tokio::time::Instant::now()).unwrap_or_default();
                *state.next_scan.lock().expect("next_scan") = Some(at);
            }
            tokio::select! {
                _ = tokio::time::sleep_until(next_scan), if interval_h > 0.0 => {
                    next_scan = tokio::time::Instant::now() + interval;
                    for org in active_orgs(&state).await {
                        scheduled_scan(&state, org, "scan planifié").await;
                        // Then the organisation's machines (spec 021).
                        crate::tenant::scope(org, crate::machines_pages::scan_all(&state)).await;
                    }
                }
                _ = sweep.tick() => {
                    for org in active_orgs(&state).await {
                        let _ = crate::tenant::scope(org, db::run(&state.pool, |conn| sweep_stale(conn, false))).await;
                    }
                    let _ = db::run(&state.pool, |conn| {
                        conn.execute("DELETE FROM sessions WHERE expires_at < ?1", [db::now()])?;
                        Ok(())
                    }).await;
                }
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expired_messages_depend_on_origin() {
        let raw = "service error: ExpiredTokenException: The security token included in the request is expired";
        assert!(error_message(raw, Origin::Sso).contains("SSO"));
        assert!(error_message(raw, Origin::Fallback).contains("Clés de secours"));
        assert!(error_message("failed to load credentials", Origin::Ambient).contains("Aucun identifiant"));
        assert_eq!(error_message("boom", Origin::Ambient), "boom");
    }

    #[test]
    fn sweep_and_catchup() {
        let pool = db::test_pool();
        let conn = pool.get().unwrap();
        assert!(catchup_needed(&conn, 24.0).unwrap());
        assert!(!catchup_needed(&conn, 0.0).unwrap());
        conn.execute("INSERT INTO scans (status, started_at) VALUES ('running', ?1)", [db::now()]).unwrap();
        assert_eq!(sweep_stale(&conn, false).unwrap(), 0, "a fresh running scan is not stale");
        assert_eq!(sweep_stale(&conn, true).unwrap(), 1, "at startup every running scan is stale");
        conn.execute("INSERT INTO scans (status, started_at, finished_at) VALUES ('success', ?1, ?1)", [db::now()])
            .unwrap();
        assert!(!catchup_needed(&conn, 24.0).unwrap());
    }
}
