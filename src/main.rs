//! Pathos — vulnérabilités AWS Inspector des images ECR réellement déployées.

mod admin;
mod advisories;
mod api;
mod applications;
mod applications_pages;
mod audit;
mod auth;
mod aws;
mod binary;
mod classfile;
mod code;
mod code_pages;
mod config;
mod context;
mod context_pages;
mod credentials;
mod crypto;
mod db;
mod defender;
mod demo;
mod diagnostic;
mod directory;
mod discovery;
mod entities;
mod fingerprints;
mod fixes;
mod gitea;
mod gitlab;
mod kpi;
mod layers;
mod machines;
mod machines_pages;
mod netcheck;
mod orgs;
mod platform;
mod pretriage;
mod providers;
mod quality_gate;
mod queries;
mod risk;
mod sbom;
mod scan;
mod scores;
mod settings;
mod sonar;
mod sql;
mod sqlite_import;
mod ssh;
mod state;
mod tenant;
mod tls;
mod tokens;
mod transform;
mod update;
mod usage;
mod views;

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex as StdMutex};

use anyhow::{Context, Result, bail};
use axum::Router;
use axum::extract::{DefaultBodyLimit, Path, Request, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use tokio::sync::Mutex;

use crate::config::Config;
use crate::state::{AppState, Inner};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
/// Public image the client pulls; `pathos env-example` pins it to this build's version.
pub const PUBLIC_IMAGE: &str = "ghcr.io/apalala-sprl/pathos";

const COMPOSE: &str = include_str!("../docker-compose.yml");
const ENV_EXAMPLE: &str = include_str!("../.env.example");
const UPGRADE: &str = include_str!("../deploy/upgrade-2.sh");

/// The 1.x → 2.x upgrade script, pinned to this version's public image.
fn upgrade_script() -> String {
    UPGRADE.replace("@IMAGE@", &format!("{PUBLIC_IMAGE}:{VERSION}"))
}

fn env_example() -> String {
    ENV_EXAMPLE
        .lines()
        .map(
            |l| {
                if l.starts_with("PATHOS_IMAGE=") { format!("PATHOS_IMAGE={PUBLIC_IMAGE}:{VERSION}") } else { l.into() }
            },
        )
        .collect::<Vec<_>>()
        .join("\n")
        + "\n"
}

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match args.as_slice() {
        [] | ["serve"] => serve(),
        ["healthcheck"] => healthcheck(),
        ["gen-key"] => {
            use base64::Engine;
            println!("{}", base64::engine::general_purpose::STANDARD.encode(crypto::random_bytes::<32>()));
            Ok(())
        }
        ["user", rest @ ..] => user_command(rest),
        ["demo-seed"] => {
            let config = Config::from_env()?;
            let pool = db::open(&config.database)?;
            let mut conn = pool.get()?;
            db::set_org(&conn, Some(tenant::DEFAULT_ORG))?;
            demo::seed(&mut conn)?;
            println!("données de démonstration chargées dans {}", config.database.label());
            Ok(())
        }
        ["version" | "--version" | "-V"] => {
            println!("pathos {VERSION}");
            Ok(())
        }
        ["diagnostic"] => {
            let config = Config::from_env()?;
            let pool = db::open(&config.database)?;
            let conn = pool.get()?;
            db::set_org(&conn, Some(tenant::DEFAULT_ORG))?;
            print!("{}", diagnostic::redact(&diagnostic::base_report(&conn, &config)?));
            Ok(())
        }
        ["net-check", targets @ ..] => net_check(targets),
        ["migrate-sqlite", rest @ ..] => migrate_sqlite(rest),
        ["audit-verify", rest @ ..] => audit_verify(rest),
        ["compose"] => {
            print!("{COMPOSE}");
            Ok(())
        }
        ["env-example"] => {
            print!("{}", env_example());
            Ok(())
        }
        ["upgrade"] => {
            print!("{}", upgrade_script());
            Ok(())
        }
        _ => {
            eprintln!(
                "usage : pathos [serve]\n       pathos healthcheck\n       pathos gen-key\n       \
                 pathos user list | set-password <nom> | set-admin <nom> on|off | delete <nom>\n       \
                 pathos demo-seed\n       \
                 pathos migrate-sqlite [--from <fichier>] [--replace]   (base 1.x vers PostgreSQL)\n       \
                 pathos compose | env-example   (fichiers de déploiement)\n       \
                 pathos upgrade   (script de passage 1.x → 2.x, à lancer avec sh)\n       \
                 pathos diagnostic              (rapport expurgé, sans le journal)\n       \
                 pathos net-check [url…]        (proxy, DNS, TCP, HTTP vers AWS, SonarQube ou les URL données)\n\n\
                 set-password lit le mot de passe sur l'entrée standard."
            );
            std::process::exit(2);
        }
    }
}

/// Logs go to stdout (text or JSON) and, as plain text, to the in-memory
/// journal that the diagnostic report includes.
fn init_tracing() {
    use tracing_subscriber::layer::SubscriberExt;
    use tracing_subscriber::util::SubscriberInitExt;
    use tracing_subscriber::{EnvFilter, fmt};
    let filter = EnvFilter::try_from_env("PATHOS_LOG").unwrap_or_else(|_| EnvFilter::new("info"));
    let json = std::env::var("PATHOS_LOG_FORMAT").is_ok_and(|v| v == "json");
    let ansi = std::io::IsTerminal::is_terminal(&std::io::stdout());
    tracing_subscriber::registry()
        .with(filter)
        .with(json.then(|| fmt::layer().json().with_target(false)))
        .with((!json).then(|| fmt::layer().with_target(false).with_ansi(ansi)))
        .with(fmt::layer().with_target(false).with_ansi(false).with_writer(diagnostic::JournalWriter))
        .init();
}

/// SonarQube, GitLab and Gitea URLs, for the default network checks.
pub fn code_urls(conn: &db::sql::Connection) -> Vec<String> {
    [
        sonar::summary(conn).ok().and_then(|s| s.url),
        gitlab::summary(conn).ok().and_then(|s| s.url),
        gitea::summary(conn).ok().and_then(|s| s.url),
    ]
    .into_iter()
    .flatten()
    .chain(advisories::HOSTS.iter().map(|h| (*h).to_owned()))
    .chain(scores::HOSTS.iter().map(|h| (*h).to_owned()))
    .collect()
}

/// Network checks from inside the container, which has no curl:
/// `docker compose exec pathos pathos net-check [url…]`.
fn net_check(args: &[&str]) -> Result<()> {
    let config = Config::from_env()?;
    let code_urls = db::open(&config.database)
        .ok()
        .and_then(|pool| pool.get().ok())
        .map(|conn| code_urls(&conn))
        .unwrap_or_default();
    let raw: Vec<String> = if args.is_empty() {
        netcheck::default_targets(&config, &code_urls)
    } else {
        args.iter().map(|s| (*s).to_owned()).collect()
    };
    let targets = raw.iter().map(|t| netcheck::parse_target(t)).collect::<Result<Vec<_>>>()?;
    let report = tokio::runtime::Builder::new_current_thread().enable_all().build()?.block_on(netcheck::run(
        config.extra_ca_file.as_deref(),
        Some(&config.database),
        targets,
    ));
    print!("{}", netcheck::render_text(&report));
    if report.failures() > 0 {
        std::process::exit(1);
    }
    Ok(())
}

/// `pathos migrate-sqlite [--from <file>] [--replace]`: exit 0, 1 (refused) or 2 (failed).
fn migrate_sqlite(args: &[&str]) -> Result<()> {
    let config = Config::from_env()?;
    let (mut from, mut replace) = (config.db_path.clone(), false);
    let mut rest = args.iter();
    while let Some(arg) = rest.next() {
        match *arg {
            "--from" => from = rest.next().context("--from attend un fichier")?.into(),
            "--replace" => replace = true,
            other => bail!("argument inconnu : {other}"),
        }
    }
    let pool = db::open(&config.database)?;
    let conn = pool.get()?;
    // A 1.x database becomes the default organisation.
    db::set_org(&conn, Some(tenant::DEFAULT_ORG))?;
    let secrets = crypto::SecretBox::load(config.secret_key.as_deref(), &config.data_dir)?;
    println!("cible    {}", config.database.label());
    match sqlite_import::migrate(&conn, &from, &secrets, replace, &mut |line| println!("{line}")) {
        Ok(s) => {
            println!("migration terminée : {} tables, {} lignes, {:.0} s", s.tables.len(), s.rows, s.seconds);
            Ok(())
        }
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(e.code());
        }
    }
}

/// `pathos audit-verify [<chain>…]`: every chain by default; exit 1 on a fault.
fn audit_verify(args: &[&str]) -> Result<()> {
    let config = Config::from_env()?;
    let pool = db::open(&config.database)?;
    let conn = pool.get()?;
    let public = audit::public_key(&conn)?.context("aucune clé de signature : le journal n'a jamais été écrit")?;
    let chains: Vec<i64> = if args.is_empty() {
        let mut stmt = conn.prepare("SELECT chain FROM audit_heads ORDER BY chain")?;
        stmt.query_map([], |r| r.get(0))?.collect::<Result<_, _>>()?
    } else {
        args.iter()
            .map(|a| a.parse::<i64>().with_context(|| format!("chaîne invalide : {a}")))
            .collect::<Result<_>>()?
    };
    println!("clé publique {public}");
    let mut faults = 0;
    for chain in chains {
        let v = audit::verify(&conn, chain, &public)?;
        match v.fault {
            None => println!("chaîne {chain:>4} : {} ligne(s) intactes, dernière empreinte {}", v.checked, v.last_hash),
            Some((seq, why)) => {
                faults += 1;
                println!("chaîne {chain:>4} : ROMPUE à la ligne {seq} ({why}) après {} ligne(s) intactes", v.checked);
            }
        }
    }
    if faults > 0 {
        std::process::exit(1);
    }
    Ok(())
}

/// Refuse to start on an empty base next to a 1.x database (FR-025).
/// A 1.x installation started on a 2.x image with its old compose: no PostgreSQL to wait for.
fn guard_missing_database(config: &Config) -> Result<()> {
    if std::env::var_os("PATHOS_DATABASE_URL").is_none() && config.db_path.is_file() {
        bail!("{}", missing_database_help(&config.db_path));
    }
    Ok(())
}

fn missing_database_help(db_path: &std::path::Path) -> String {
    format!(
        "Pathos {VERSION} utilise PostgreSQL, mais cette installation est encore en 1.x (base SQLite {}) \
         et son docker-compose.yml ne déclare pas de base. Passage en une commande, dans le dossier du \
         docker-compose.yml : docker run --rm {PUBLIC_IMAGE}:{VERSION} upgrade > upgrade.sh && sh upgrade.sh \
         (copie de sécurité, nouveau compose avec PostgreSQL, migration vérifiée des données ; la base 1.x \
         n'est pas modifiée). Pour rester en 1.x d'ici là : remettez l'image 1.9.3 dans PATHOS_IMAGE.",
        db_path.display()
    )
}

fn guard_legacy_database(conn: &db::sql::Connection, config: &Config) -> Result<()> {
    let users: i64 = conn.query_row("SELECT COUNT(*) FROM users", [], |r| r.get(0))?;
    let start_empty = std::env::var("PATHOS_START_EMPTY").is_ok_and(|v| v.eq_ignore_ascii_case("true"));
    if users == 0 && config.db_path.is_file() && !start_empty {
        bail!(
            "une base Pathos 1.x est présente ({}) : lancez `pathos migrate-sqlite`, \
             ou PATHOS_START_EMPTY=true pour démarrer à vide",
            config.db_path.display()
        );
    }
    Ok(())
}

fn user_command(args: &[&str]) -> Result<()> {
    let config = Config::from_env()?;
    let pool = db::open(&config.database)?;
    let conn = pool.get()?;
    match args {
        ["list"] => {
            for u in admin::list_users(&conn)? {
                let role = if u.admin { "admin" } else { "utilisateur" };
                println!(
                    "{}\t{role}\tcréé {}\tmot de passe changé {}",
                    u.username, u.created_at, u.password_changed_at
                );
            }
        }
        ["set-password", name] => {
            let mut password = String::new();
            std::io::stdin().read_to_string(&mut password)?;
            let password = password.trim_end_matches(['\r', '\n']);
            auth::set_password(&conn, name, password)?;
            println!("mot de passe de « {name} » enregistré ; ses sessions ouvertes sont fermées");
        }
        ["set-admin", name, flag @ ("on" | "off")] => {
            // Run as the container's operator: no self-demotion rule, the last admin stays protected.
            admin::set_admin(&conn, "", name, *flag == "on")?;
            println!("rôle administrateur de « {name} » : {flag}");
        }
        ["delete", name] => {
            let n = conn.execute("DELETE FROM users WHERE username = ?1", [name])?;
            if n == 0 {
                bail!("utilisateur inconnu : {name}");
            }
            println!("utilisateur « {name} » supprimé");
        }
        _ => bail!("usage : pathos user list | set-password <nom> | set-admin <nom> on|off | delete <nom>"),
    }
    Ok(())
}

/// Container HEALTHCHECK without curl in the image: plain HTTP/1.0 to /healthz.
fn healthcheck() -> Result<()> {
    let listen: SocketAddr =
        std::env::var("PATHOS_LISTEN").unwrap_or_else(|_| "0.0.0.0:8090".into()).parse().context("PATHOS_LISTEN")?;
    let target = SocketAddr::from(([127, 0, 0, 1], listen.port()));
    let mut stream = std::net::TcpStream::connect_timeout(&target, std::time::Duration::from_secs(3))?;
    stream.set_read_timeout(Some(std::time::Duration::from_secs(3)))?;
    stream.write_all(b"GET /healthz HTTP/1.0\r\nHost: localhost\r\n\r\n")?;
    let mut buf = String::new();
    stream.read_to_string(&mut buf)?;
    if buf.starts_with("HTTP/1.0 200") || buf.starts_with("HTTP/1.1 200") {
        Ok(())
    } else {
        bail!("healthz : {}", buf.lines().next().unwrap_or("pas de réponse"))
    }
}

fn serve() -> Result<()> {
    init_tracing();
    let config = Config::from_env()?;
    tracing::info!(version = VERSION, ?config, "démarrage de Pathos");
    tokio::runtime::Builder::new_multi_thread().enable_all().build()?.block_on(run(config))
}

async fn run(config: Config) -> Result<()> {
    guard_missing_database(&config)?;
    let pool = db::open(&config.database)?;
    let secrets = crypto::SecretBox::load(config.secret_key.as_deref(), &config.data_dir)?;
    {
        let conn = pool.get()?;
        guard_legacy_database(&conn, &config)?;
        secrets.verify_against(&conn)?;
        audit::init(&conn, &secrets)?;
        auth::bootstrap_admin(&conn, &config)?;
    }
    let http = aws::http_client(config.extra_ca_file.as_deref())?;
    let base = aws::base_config(&config.aws_region, http).await;
    let credentials = credentials::Credentials::new(pool.clone(), secrets.clone(), base, config.sso.clone());
    let sonar_http = sonar::http_client(config.extra_ca_file.as_deref())?;

    let state = AppState {
        inner: Arc::new(Inner {
            api_token_hash: config.api_token.as_deref().map(crypto::sha256_hex),
            config: config.clone(),
            pool,
            credentials,
            scan_lock: Arc::new(Mutex::new(())),
            next_scan: StdMutex::new(None),
            login_failures: StdMutex::new(HashMap::new()),
            secrets,
            http: sonar_http,
        }),
    };
    scan::spawn_scheduler(state.clone());
    update::spawn_checker(state.clone());

    let app = router(state);
    let listener =
        tokio::net::TcpListener::bind(config.listen).await.with_context(|| format!("écoute sur {}", config.listen))?;
    tracing::info!(addr = %config.listen, "Pathos à l'écoute");
    axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>())
        .with_graceful_shutdown(shutdown())
        .await?;
    Ok(())
}

async fn shutdown() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let term = async {
        if let Ok(mut s) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            s.recv().await;
        }
    };
    #[cfg(not(unix))]
    let term = std::future::pending::<()>();
    tokio::select! { _ = ctrl_c => {}, _ = term => {} }
    tracing::info!("arrêt demandé");
}

pub fn router(state: AppState) -> Router {
    let protected = Router::new()
        .route("/", get(views::cves_page))
        .route("/images", get(views::images_page))
        .route("/images/print", get(views::images_print))
        .route("/reports/triage", get(views::triage_report))
        .route("/paths", get(views::paths_page))
        .route("/diff", get(views::diff_page))
        .route("/debt", get(views::debt_page))
        .route("/scans", get(views::scans_page))
        .route("/aws", get(|| async { axum::response::Redirect::permanent("/admin/aws") }))
        .route("/projects", get(views::projects_page))
        .route("/code", get(code_pages::home))
        .route("/code/tree", get(code_pages::tree))
        .route("/code/file", get(code_pages::file))
        .route("/code/raw", get(code_pages::raw))
        .route("/code/search", get(code_pages::search))
        .route("/api/v1/code/index", post(code_pages::start_index))
        .route("/api/v1/code/quality-gate", get(quality_gate::api_get).put(quality_gate::api_set))
        .route("/admin/aws", get(views::aws_page))
        .route("/admin/sonarqube", get(views::sonar_page))
        .route("/admin/network", get(views::network_page))
        .route("/admin/gitlab", get(views::gitlab_page))
        .route("/admin/gitea", get(views::gitea_page))
        .route("/admin/defender", get(views::defender_page))
        .route("/admin/layers", get(views::layers_page))
        .route("/diagnostic", get(views::diagnostic_page))
        .route("/admin", get(views::admin_page))
        .route("/api/v1/admin/users", get(api::admin_users).post(api::admin_create_user))
        .route("/api/v1/admin/users/{name}", axum::routing::put(api::admin_update_user).delete(api::admin_delete_user))
        .route("/api/v1/admin/options", get(api::admin_options).put(api::admin_save_options))
        .route("/api/v1/admin/sonarqube", get(api::sonar_summary).put(api::put_sonar).delete(api::delete_sonar))
        .route("/api/v1/admin/sonarqube/test", post(api::test_sonar))
        .route("/api/v1/admin/gitlab", get(api::gitlab_summary).put(api::put_gitlab).delete(api::delete_gitlab))
        .route("/api/v1/admin/gitlab/test", post(api::test_gitlab))
        .route("/api/v1/gitlab/projects", get(api::gitlab_projects))
        .route("/api/v1/admin/gitea", get(api::gitea_summary).put(api::put_gitea).delete(api::delete_gitea))
        .route("/api/v1/admin/gitea/test", post(api::test_gitea))
        .route("/api/v1/gitea/projects", get(api::gitea_projects))
        .route("/api/v1/admin/defender", get(api::defender_summary).put(api::put_defender).delete(api::delete_defender))
        .route("/api/v1/admin/defender/test", post(api::test_defender))
        .route("/api/v1/admin/defender/preview", post(api::preview_defender))
        .route("/api/v1/admin/defender/sync", post(api::sync_defender))
        .route("/api/v1/admin/network/check", post(api::network_check))
        .route("/api/v1/sonarqube/projects", get(api::sonar_projects))
        .route("/api/v1/links", get(api::links).post(api::add_link))
        .route("/api/v1/links/{id}", axum::routing::delete(api::delete_link))
        .route("/diagnostic/pathos-diagnostic.txt", get(views::diagnostic_download))
        .route("/api/v1/diagnostic", get(views::diagnostic_download))
        .route("/logout", post(views::logout))
        .route("/export/cves.csv", get(views::export_cves))
        .route("/api/v1/summary", get(api::summary))
        .route("/api/v1/cves", get(api::cves))
        .route("/api/v1/cves/{cve}", get(api::cve_detail))
        .route("/api/v1/cves/{cve}/usage", get(api::usage).post(api::start_usage))
        .route("/api/v1/cves/{cve}/binary", get(api::binary).post(api::start_binary))
        .route("/api/v1/cves/{cve}/scores", post(api::refresh_scores))
        .route("/api/v1/cves/{cve}/fixes", get(api::fixes))
        .route("/api/v1/scores/refresh", get(api::scores_status).post(api::start_scores_refresh))
        .route("/api/v1/images", get(api::images))
        .route("/api/v1/link-suggestions", get(api::link_suggestions))
        .route("/api/v1/link-suggestions/status", get(api::link_suggestions_status))
        .route("/api/v1/link-suggestions/refresh", post(api::refresh_link_suggestions))
        .route("/api/v1/link-suggestions/decide", post(api::decide_link_suggestion))
        .route("/api/v1/image-layers", get(api::image_layers).post(api::refresh_image_layers))
        .route("/api/v1/admin/layer-rules", get(api::layer_rules).post(api::add_layer_rule))
        .route("/api/v1/admin/layer-rules/{id}", axum::routing::delete(api::delete_layer_rule))
        .route("/api/v1/triage/{cve}", post(api::decide).delete(api::undecide))
        .route("/api/v1/triage/{cve}/occurrences", post(api::decide_occurrences))
        .route("/api/v1/export/triage.csv", get(api::export_triage_csv))
        .route("/api/v1/export/triage.json", get(api::export_triage_json))
        .route("/api/v1/scans", get(api::scans).post(api::start_scan))
        .route("/api/v1/settings", get(api::get_settings).put(api::put_settings))
        .route("/api/v1/sso", get(api::sso_status).delete(api::sso_logout))
        .route("/api/v1/session/org", post(auth::switch_org))
        .route("/admin/org", get(orgs::org_page))
        .route("/admin/audit", get(audit::page))
        .route("/admin/sources", get(providers::page))
        .route("/admin/tokens", get(tokens_page::page))
        .route("/api/v1/org/tokens", post(tokens_page::api_create))
        .route("/api/v1/org/tokens/{id}", axum::routing::delete(tokens_page::api_revoke))
        .route("/dashboard", get(kpi::page))
        .route("/admin/indicators", get(kpi::admin_page))
        .route("/applications", get(applications_pages::page))
        .route("/applications/{id}", get(applications_pages::detail))
        .route("/api/v1/applications", get(applications_pages::api_list).post(applications_pages::api_create))
        .route("/api/v1/applications/candidates", get(applications_pages::api_candidates))
        .route(
            "/api/v1/applications/{id}",
            get(applications_pages::api_get).put(applications_pages::api_update).delete(applications_pages::api_delete),
        )
        .route("/api/v1/applications/{id}/links", post(applications_pages::api_link))
        .route("/api/v1/applications/{id}/links/{level}/{key}", axum::routing::delete(applications_pages::api_unlink))
        .route("/api/v1/context/{level}/{key}", get(context_pages::api_get).put(context_pages::api_put))
        .route(
            "/api/v1/org/context-defaults",
            get(context_pages::api_get_defaults).put(context_pages::api_put_defaults),
        )
        .route("/api/v1/org/risk", get(risk::api_get).put(risk::api_put))
        .route("/api/v1/org/risk/preview", get(risk::api_preview))
        .route("/machines", get(machines_pages::page))
        .route("/machines/{id}", get(machines_pages::detail))
        .route("/api/v1/machines", post(machines_pages::api_add))
        .route("/api/v1/machines/discover", post(machines_pages::api_discover))
        .route(
            "/api/v1/machines/{id}",
            axum::routing::put(machines_pages::api_update).delete(machines_pages::api_delete),
        )
        .route("/api/v1/machines/{id}/scan", post(machines_pages::api_scan))
        .route("/api/v1/machines/{id}/forget-key", post(machines_pages::api_forget_key))
        .route("/api/v1/machine-accounts", post(machines_pages::api_add_account))
        .route("/api/v1/machine-accounts/{id}", axum::routing::delete(machines_pages::api_delete_account))
        .route("/api/v1/kpis", get(kpi::api_list).post(kpi::api_add))
        .route("/api/v1/kpis/{id}", axum::routing::delete(kpi::api_remove))
        .route("/api/v1/kpis/{id}/move", post(kpi::api_move))
        .route("/api/v1/labels", post(kpi::api_set_label).delete(kpi::api_remove_label))
        .route("/sbom", get(sbom_page::list_page))
        .route("/sbom/{id}", get(sbom_page::detail_page))
        .route("/api/v1/sbom", post(sbom_page::api_upload).layer(axum::extract::DefaultBodyLimit::max(sbom::MAX_BYTES)))
        .route("/api/v1/openapi.json", get(openapi))
        .route("/api/v1/sources/{id}", axum::routing::put(providers::api_choose))
        .route("/api/v1/sources/{id}/test", post(providers::api_test))
        .route("/api/v1/components/check", post(providers::api_check))
        .route("/api/v1/platform/providers", post(providers::api_add))
        .route("/api/v1/platform/providers/{id}", axum::routing::delete(providers::api_remove))
        .route("/admin/audit/export.jsonl", get(audit::export_page))
        .route("/api/v1/audit/verify", post(audit::api_verify))
        .route("/admin/platform", get(platform::page))
        .route("/api/v1/platform/orgs", post(platform::api_create))
        .route("/api/v1/platform/orgs/{id}", axum::routing::put(platform::api_update).delete(platform::api_delete))
        .route("/api/v1/org/members", post(orgs::api_add_member))
        .route("/api/v1/org/members/{id}", axum::routing::put(orgs::api_update_member).delete(orgs::api_remove_member))
        .route("/api/v1/org/profiles", post(orgs::api_add_profile))
        .route("/api/v1/org/profiles/{id}", axum::routing::delete(orgs::api_delete_profile))
        .route("/api/v1/org/entities", post(orgs::api_add_entity))
        .route("/api/v1/org/entities/{id}", axum::routing::delete(orgs::api_delete_entity))
        .route("/api/v1/org/assets", post(orgs::api_attach_asset))
        .route(
            "/api/v1/org/directory/{kind}",
            axum::routing::put(orgs::api_save_directory).delete(orgs::api_delete_directory),
        )
        .route("/api/v1/org/directory/ldap/test", post(orgs::api_test_ldap))
        .route("/api/v1/org/mappings", post(orgs::api_add_mapping))
        .route("/api/v1/org/mappings/{id}", axum::routing::delete(orgs::api_delete_mapping))
        .route("/api/v1/sso/login", post(api::sso_login))
        .route(
            "/api/v1/fallback-credentials",
            put(api::put_fallback).get(api::get_fallback).delete(api::delete_fallback),
        )
        .route_layer(middleware::from_fn_with_state(state.clone(), auth::require_auth));

    Router::new()
        .merge(protected)
        .route("/login", get(views::login_form).post(views::login_submit))
        .route("/auth/oidc/callback", get(views::oidc_callback))
        .route("/auth/oidc/{org}", get(views::oidc_start))
        .route("/healthz", get(healthz))
        .route("/static/{*file}", get(static_file))
        .fallback(|| async { (StatusCode::NOT_FOUND, "introuvable") })
        .layer(DefaultBodyLimit::max(64 * 1024))
        .layer(middleware::from_fn_with_state(state.clone(), security_headers))
        .with_state(state)
}

/// Strict CSP (no inline script or style), no framing, no sniffing, no
/// referrer, and no caching of authenticated pages.
/// Healthy only when the database answers (FR-006); the cause stays in the journal.
async fn healthz(State(state): State<AppState>) -> Response {
    match db::run(&state.pool, |conn| Ok(db::versions(conn)?)).await {
        Ok(_) => "ok".into_response(),
        Err(e) => {
            tracing::warn!("contrôle de santé : base indisponible : {e:#}");
            (StatusCode::SERVICE_UNAVAILABLE, "base indisponible").into_response()
        }
    }
}

async fn security_headers(State(state): State<AppState>, req: Request, next: Next) -> Response {
    let is_static = req.uri().path().starts_with("/static/");
    // Mermaid styles the diagrams it draws with inline <style>: allowed on the pages that draw
    // some (machines, Markdown of the repositories).
    let diagram = matches!(req.uri().path(), "/machines" | "/code/tree" | "/code/file");
    // Files of a repository (/code/raw) may be SVG: nothing in them runs. A PDF keeps the
    // browser's viewer, which a sandbox would block.
    let raw = req.uri().path() == "/code/raw";
    let mut resp = next.run(req).await;
    let h = resp.headers_mut();
    let set = |h: &mut axum::http::HeaderMap, k: &'static str, v: &'static str| {
        h.insert(k, HeaderValue::from_static(v));
    };
    let pdf = h.get(header::CONTENT_TYPE).is_some_and(|v| v == "application/pdf");
    set(
        h,
        "content-security-policy",
        if raw && pdf {
            "default-src 'none'; frame-ancestors 'none'; base-uri 'none'"
        } else if raw {
            "default-src 'none'; img-src 'self' data:; media-src 'self'; style-src 'unsafe-inline'; \
             frame-ancestors 'none'; base-uri 'none'; sandbox"
        } else if diagram {
            "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; \
             font-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
        } else {
            "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; media-src 'self'; \
             font-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
        },
    );
    set(h, "x-content-type-options", "nosniff");
    set(h, "x-frame-options", "DENY");
    set(h, "referrer-policy", "no-referrer");
    set(h, "cross-origin-opener-policy", "same-origin");
    set(h, "cross-origin-resource-policy", "same-origin");
    set(h, "permissions-policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()");
    if state.config.hsts {
        set(h, "strict-transport-security", "max-age=31536000; includeSubDomains");
    }
    if !is_static {
        set(h, "cache-control", "no-store");
    }
    resp
}

struct Asset {
    body: &'static [u8],
    mime: &'static str,
}

fn asset(name: &str) -> Option<Asset> {
    macro_rules! a {
        ($path:literal, $mime:literal) => {
            Some(Asset { body: include_bytes!(concat!("../static/", $path)), mime: $mime })
        };
    }
    match name {
        "app.css" => a!("app.css", "text/css; charset=utf-8"),
        "print.css" => a!("print.css", "text/css; charset=utf-8"),
        "app.js" => a!("app.js", "text/javascript; charset=utf-8"),
        "theme.js" => a!("theme.js", "text/javascript; charset=utf-8"),
        "highlight.min.js" => a!("highlight.min.js", "text/javascript; charset=utf-8"),
        // Mermaid 11.4.1 (npm, sha512 of the package checked), pages with a diagram only.
        "mermaid.min.js" => a!("mermaid.min.js", "text/javascript; charset=utf-8"),
        "favicon.svg" => a!("favicon.svg", "image/svg+xml"),
        "fonts/poppins-400-latin.woff2" => a!("fonts/poppins-400-latin.woff2", "font/woff2"),
        "fonts/poppins-500-latin.woff2" => a!("fonts/poppins-500-latin.woff2", "font/woff2"),
        "fonts/poppins-600-latin.woff2" => a!("fonts/poppins-600-latin.woff2", "font/woff2"),
        "fonts/roboto-flex-300-700-latin.woff2" => a!("fonts/roboto-flex-300-700-latin.woff2", "font/woff2"),
        "fonts/ibm-plex-mono-400-latin.woff2" => a!("fonts/ibm-plex-mono-400-latin.woff2", "font/woff2"),
        "fonts/ibm-plex-mono-500-latin.woff2" => a!("fonts/ibm-plex-mono-500-latin.woff2", "font/woff2"),
        "fonts/ibm-plex-mono-600-latin.woff2" => a!("fonts/ibm-plex-mono-600-latin.woff2", "font/woff2"),
        _ => None,
    }
}

/// OpenAPI 3.1 description of the public API (spec 019).
async fn openapi() -> Response {
    ([(header::CONTENT_TYPE, "application/json; charset=utf-8")], include_str!("../static/openapi.json"))
        .into_response()
}

/// Embedded assets; URLs carry `?v=<version>`, so they are cached for a year.
async fn static_file(Path(file): Path<String>) -> Response {
    match asset(&file) {
        Some(a) => {
            ([(header::CONTENT_TYPE, a.mime), (header::CACHE_CONTROL, "public, max-age=31536000, immutable")], a.body)
                .into_response()
        }
        None => (StatusCode::NOT_FOUND, "introuvable").into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    async fn test_state() -> AppState {
        // Handler errors reach the test output instead of a bare 500.
        let _ = tracing_subscriber::fmt().with_test_writer().with_env_filter("warn").try_init();
        let pool = db::test_pool();
        let mut config = Config::from_env().unwrap();
        config.api_token = Some("t".repeat(40));
        config.advisory_lookup = false;
        {
            let conn = pool.get().unwrap();
            auth::set_password(&conn, "admin", "mot de passe de test").unwrap();
            auth::ensure_admin(&conn, "admin").unwrap();
            audit::tests::ready(&conn);
        }
        let http = aws::http_client(None).unwrap();
        let base = aws::base_config("eu-west-3", http).await;
        let secrets = crypto::SecretBox::from_key([9u8; 32]);
        AppState {
            inner: Arc::new(Inner {
                api_token_hash: config.api_token.as_deref().map(crypto::sha256_hex),
                credentials: credentials::Credentials::new(pool.clone(), secrets, base, None),
                config,
                pool,
                scan_lock: Arc::new(Mutex::new(())),
                next_scan: StdMutex::new(None),
                login_failures: StdMutex::new(HashMap::new()),
                secrets: crypto::SecretBox::from_key([9u8; 32]),
                http: sonar::http_client(None).unwrap(),
            }),
        }
    }

    async fn call(app: &Router, req: axum::http::Request<Body>) -> (StatusCode, axum::http::HeaderMap, String) {
        let resp = app.clone().oneshot(req).await.unwrap();
        let status = resp.status();
        let headers = resp.headers().clone();
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        (status, headers, String::from_utf8_lossy(&body).into_owned())
    }

    fn get(uri: &str) -> axum::http::Request<Body> {
        axum::http::Request::get(uri).body(Body::empty()).unwrap()
    }

    #[test]
    fn upgrade_script_pins_this_version() {
        let script = upgrade_script();
        assert!(!script.contains("@IMAGE@"));
        assert!(script.contains(&format!("{PUBLIC_IMAGE}:{VERSION} upgrade > upgrade.sh")));
        assert!(script.starts_with("#!/bin/sh\n"));
        let help = missing_database_help(std::path::Path::new("/data/pathos.db"));
        assert!(help.contains(&format!("{PUBLIC_IMAGE}:{VERSION} upgrade")));
    }

    #[test]
    fn env_example_pins_this_version() {
        let env = env_example();
        let line = env.lines().find(|l| l.starts_with("PATHOS_IMAGE=")).unwrap();
        assert_eq!(line, format!("PATHOS_IMAGE={PUBLIC_IMAGE}:{VERSION}"));
        assert_eq!(env.lines().count(), ENV_EXAMPLE.lines().count());
    }

    #[tokio::test]
    async fn pages_require_login_and_carry_security_headers() {
        let app = router(test_state().await);
        let (status, headers, _) = call(&app, get("/images")).await;
        assert_eq!(status, StatusCode::SEE_OTHER);
        assert_eq!(headers[header::LOCATION], "/login?next=%2Fimages");
        assert!(headers["content-security-policy"].to_str().unwrap().contains("script-src 'self'"));
        let (status, _, _) = call(&app, get("/api/v1/summary")).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        let (status, _, body) = call(&app, get("/healthz")).await;
        assert_eq!((status, body.as_str()), (StatusCode::OK, "ok"));
    }

    #[tokio::test]
    async fn login_session_csrf_flow() {
        let state = test_state().await;
        let application: i64 = state
            .pool
            .get()
            .unwrap()
            .query_row(
                "INSERT INTO applications (name, importance, created_by, created_at, changed_by, changed_at)
                 VALUES ('Portail client', 9, 'admin', 'x', 'admin', 'x') RETURNING id",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let sheet = format!("/applications/{application}");
        let app = router(state);
        let (status, _, body) = call(&app, get("/login")).await;
        assert_eq!(status, StatusCode::OK);
        assert!(body.contains("Pathos"));

        let form = |pw: &str| {
            axum::http::Request::post("/login")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(format!("username=admin&password={pw}&next=%2Fdebt")))
                .unwrap()
        };
        let (status, _, _) = call(&app, form("faux")).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        let (status, headers, _) = call(&app, form("mot+de+passe+de+test")).await;
        assert_eq!(status, StatusCode::SEE_OTHER);
        assert_eq!(headers[header::LOCATION], "/debt");
        let cookie = headers[header::SET_COOKIE].to_str().unwrap().split(';').next().unwrap().to_owned();
        assert!(headers[header::SET_COOKIE].to_str().unwrap().contains("HttpOnly; SameSite=Strict"));

        for page in [
            "/",
            "/images",
            "/paths",
            "/diff",
            "/debt",
            "/scans",
            "/projects",
            "/code",
            "/code/search?text=x",
            "/admin",
            "/admin/aws",
            "/admin/sonarqube",
            "/admin/network",
            "/admin/gitlab",
            "/admin/gitea",
            "/admin/layers",
            "/images/print",
            "/reports/triage",
            "/reports/triage?from=2026-01-31&to=2026-01-01",
            "/dashboard",
            "/sbom",
            "/admin/org",
            "/admin/audit",
            "/admin/audit?chain=0",
            "/admin/sources",
            "/admin/tokens",
            "/admin/indicators",
            "/admin/platform",
            "/machines",
            "/applications",
            sheet.as_str(),
        ] {
            let (status, _, body) =
                call(&app, axum::http::Request::get(page).header(header::COOKIE, &cookie).body(Body::empty()).unwrap())
                    .await;
            assert_eq!(status, StatusCode::OK, "{page} {body}");
            assert!(!body.contains("<script>"), "no inline script on {page}");
        }

        // A state-changing call without the CSRF token is refused…
        let triage = |csrf: Option<&str>| {
            let mut b = axum::http::Request::post("/api/v1/triage/CVE-2024-1")
                .header(header::COOKIE, &cookie)
                .header(header::CONTENT_TYPE, "application/json");
            if let Some(c) = csrf {
                b = b.header("x-csrf-token", c);
            }
            b.body(Body::from(r#"{"status":"mitigated","note":"WAF"}"#)).unwrap()
        };
        let (status, _, _) = call(&app, triage(None)).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        // …and accepted with the token the page embeds.
        let (_, _, page) =
            call(&app, axum::http::Request::get("/").header(header::COOKIE, &cookie).body(Body::empty()).unwrap())
                .await;
        let csrf = page.split("name=\"csrf-token\" content=\"").nth(1).unwrap().split('"').next().unwrap().to_owned();
        let (status, _, body) = call(&app, triage(Some(&csrf))).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert!(body.contains("\"changed_by\":\"admin\""));
    }

    /// Spec 027: the applications API through the router (CSRF, 422, 404), the audit
    /// `action` lines with old → new values (FR-026), and the read-only profile (403).
    #[tokio::test]
    async fn applications_api_flow() {
        let state = test_state().await;
        let app = router(state.clone());
        let login = axum::http::Request::post("/login")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from("username=admin&password=mot+de+passe+de+test&next=%2Fapplications"))
            .unwrap();
        let (_, headers, _) = call(&app, login).await;
        let cookie = headers[header::SET_COOKIE].to_str().unwrap().split(';').next().unwrap().to_owned();
        let (status, _, page) = call(
            &app,
            axum::http::Request::get("/applications").header(header::COOKIE, &cookie).body(Body::empty()).unwrap(),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert!(page.contains("data-form=\"new-application\""), "formulaire de création");
        let csrf = page.split("name=\"csrf-token\" content=\"").nth(1).unwrap().split('"').next().unwrap().to_owned();
        let send = |method: &str, uri: &str, body: Option<&str>| {
            let b = axum::http::Request::builder()
                .method(method)
                .uri(uri)
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .header(header::CONTENT_TYPE, "application/json");
            b.body(body.map_or_else(Body::empty, |s| Body::from(s.to_owned()))).unwrap()
        };

        let (status, _, body) = call(
            &app,
            send(
                "POST",
                "/api/v1/applications",
                Some(r#"{"name":"Portail client","importance":9,"exposure":"internet"}"#),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        let created: serde_json::Value = serde_json::from_str(&body).unwrap();
        let id = created["result"]["id"].as_i64().unwrap();
        let (status, _, body) =
            call(&app, send("POST", "/api/v1/applications", Some(r#"{"name":"Portail client"}"#))).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
        assert!(body.contains("nom : une application porte déjà"), "{body}");
        let (status, _, body) =
            call(&app, send("POST", "/api/v1/applications", Some(r#"{"name":"X","importance":11}"#))).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
        assert!(body.contains("importance"), "{body}");

        let link = format!("/api/v1/applications/{id}/links");
        let (status, _, body) = call(&app, send("POST", &link, Some(r#"{"level":"image","key":"portal/*"}"#))).await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        let (status, _, body) =
            call(&app, send("POST", &link, Some(r#"{"level":"image","key":"portal/front"}"#))).await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        let (status, _, body) =
            call(&app, send("POST", &link, Some(r#"{"level":"container","key":"portal/*"}"#))).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
        // The key is percent-encoded in the path, slash included.
        let (status, _, body) = call(&app, send("DELETE", &format!("{link}/image/portal%2Ffront"), None)).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let (status, _, _) = call(&app, send("DELETE", &format!("{link}/image/portal%2Ffront"), None)).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "déjà détaché");
        let (status, _, body) = call(&app, send("GET", "/api/v1/applications/candidates?level=code&q=", None)).await;
        assert_eq!(status, StatusCode::OK, "{body}");

        let (status, _, body) = call(
            &app,
            send(
                "PUT",
                &format!("/api/v1/applications/{id}"),
                Some(r#"{"name":"Portail client","importance":null,"exposure":"air_gap"}"#),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let (status, _, body) = call(&app, send("GET", &format!("/api/v1/applications/{id}"), None)).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert!(body.contains("\"kind\":\"default\""), "importance revenue au défaut : {body}");
        let (status, _, body) = call(&app, send("GET", "/api/v1/applications", None)).await;
        assert_eq!(status, StatusCode::OK);
        assert!(body.contains("\"name\":\"Portail client\"") && body.contains("\"counts\""), "{body}");
        let (status, _, page) = call(
            &app,
            axum::http::Request::get(format!("/applications/{id}"))
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert!(page.contains("portal/*") && page.contains("data-action=\"application-unlink\""), "{page}");
        assert!(!page.contains("<script>"));

        let (status, _, _) = call(&app, send("DELETE", &format!("/api/v1/applications/{id}"), None)).await;
        assert_eq!(status, StatusCode::OK);
        for (method, uri) in [
            ("GET", format!("/api/v1/applications/{id}")),
            ("DELETE", format!("/api/v1/applications/{id}")),
            ("DELETE", format!("{link}/image/portal%2A")),
        ] {
            assert_eq!(call(&app, send(method, &uri, None)).await.0, StatusCode::NOT_FOUND, "{method} {uri}");
        }
        let (status, _, _) = call(
            &app,
            axum::http::Request::get(format!("/applications/{id}"))
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);

        // The signed journal reads who classified what, old → new.
        let details: Vec<String> = {
            let conn = state.pool.get().unwrap();
            conn.prepare(
                "SELECT detail FROM audit_log WHERE chain = 1 AND kind = 'action' AND detail <> '' ORDER BY seq",
            )
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap()
        };
        assert_eq!(
            details,
            [
                "application Portail client : créée (importance 9, exposition internet)",
                "application Portail client : lien image portal/* (règle de préfixe) ajouté",
                "application Portail client : lien image portal/front ajouté",
                "application Portail client : lien image portal/front retiré",
                "application Portail client : importance 9 → défaut ; exposition internet → air_gap",
                "application Portail client : supprimée (importance défaut, exposition air_gap, 1 lien(s))",
            ]
        );
        let path: String = state
            .pool
            .get()
            .unwrap()
            .query_row("SELECT path FROM audit_log WHERE detail LIKE '%portal/front retiré'", [], |r| r.get(0))
            .unwrap();
        assert_eq!(path, format!("{link}/image/portal%2Ffront"), "clé encodée dans la ligne d'audit");

        // A read-only profile sees the list but cannot write (403).
        {
            let conn = state.pool.get().unwrap();
            auth::set_password(&conn, "lea", "un mot de passe assez long").unwrap();
            conn.execute(
                "UPDATE memberships SET profile_id = 1 WHERE user_id = (SELECT id FROM users WHERE username = 'lea')",
                [],
            )
            .unwrap();
        }
        let login = axum::http::Request::post("/login")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from("username=lea&password=un+mot+de+passe+assez+long&next=%2Fapplications"))
            .unwrap();
        let (_, headers, _) = call(&app, login).await;
        let reader = headers[header::SET_COOKIE].to_str().unwrap().split(';').next().unwrap().to_owned();
        let (status, _, page) = call(
            &app,
            axum::http::Request::get("/applications").header(header::COOKIE, &reader).body(Body::empty()).unwrap(),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert!(!page.contains("data-form=\"new-application\""), "pas de contrôle d'écriture en lecture seule");
        let token = page.split("name=\"csrf-token\" content=\"").nth(1).unwrap().split('"').next().unwrap().to_owned();
        let post = axum::http::Request::post("/api/v1/applications")
            .header(header::COOKIE, &reader)
            .header("x-csrf-token", &token)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(r#"{"name":"Intrus"}"#))
            .unwrap();
        assert_eq!(call(&app, post).await.0, StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn bearer_token_reaches_api_only() {
        let app = router(test_state().await);
        let auth = format!("Bearer {}", "t".repeat(40));
        let req =
            |uri: &str| axum::http::Request::get(uri).header(header::AUTHORIZATION, &auth).body(Body::empty()).unwrap();
        let (status, _, body) = call(&app, req("/api/v1/export/triage.json")).await;
        assert_eq!((status, body.trim()), (StatusCode::OK, "[]"));
        let (status, _, _) = call(&app, req("/")).await;
        assert_ne!(status, StatusCode::OK, "the bearer token does not open the pages");
        let bad = axum::http::Request::get("/api/v1/summary")
            .header(header::AUTHORIZATION, "Bearer nope")
            .body(Body::empty())
            .unwrap();
        assert_eq!(call(&app, bad).await.0, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn requests_are_audited() {
        let state = test_state().await;
        let app = router(state.clone());
        let auth = format!("Bearer {}", "t".repeat(40));
        let req =
            |uri: &str| axum::http::Request::get(uri).header(header::AUTHORIZATION, &auth).body(Body::empty()).unwrap();
        assert_eq!(call(&app, req("/api/v1/export/triage.json")).await.0, StatusCode::OK);
        assert_eq!(call(&app, req("/api/v1/admin/org")).await.0, StatusCode::NOT_FOUND);
        let bad = axum::http::Request::get("/api/v1/summary")
            .header(header::AUTHORIZATION, "Bearer nope")
            .body(Body::empty())
            .unwrap();
        call(&app, bad).await;
        let conn = state.pool.get().unwrap();
        let rows: Vec<(i64, String, String, i64)> = conn
            .prepare("SELECT chain, kind, path, status FROM audit_log ORDER BY chain, seq")
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert!(rows.contains(&(1, "access".into(), "/api/v1/export/triage.json".into(), 200)), "{rows:?}");
        assert!(rows.contains(&(0, "denied".into(), "/api/v1/summary".into(), 401)), "{rows:?}");
        let public = audit::public_key(&conn).unwrap().unwrap();
        assert!(audit::verify(&conn, 1, &public).unwrap().fault.is_none());
    }

    #[tokio::test]
    async fn organisation_token_sends_an_sbom_and_nothing_else() {
        let state = test_state().await;
        let token = {
            let conn = state.pool.get().unwrap();
            tokens::create(&conn, 1, "CI", &["sbom:write".into()], None, "admin").unwrap()
        };
        let app = router(state.clone());
        let auth = format!("Bearer {token}");
        let bom = r#"{"bomFormat":"CycloneDX","specVersion":"1.5","components":[{"name":"lodash","version":"4.17.20","purl":"pkg:npm/lodash@4.17.20"}]}"#;
        let post = axum::http::Request::post("/api/v1/sbom?asset=acme/api&kind=image&version=1.0")
            .header(header::AUTHORIZATION, &auth)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(bom))
            .unwrap();
        let (status, _, body) = call(&app, post).await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        assert!(body.contains("\"components\":1"));
        let get =
            |uri: &str| axum::http::Request::get(uri).header(header::AUTHORIZATION, &auth).body(Body::empty()).unwrap();
        assert_eq!(call(&app, get("/api/v1/cves")).await.0, StatusCode::FORBIDDEN, "portée sbom:write seulement");
        {
            let conn = state.pool.get().unwrap();
            conn.execute("UPDATE api_tokens SET revoked_at = 'x'", []).unwrap();
            let actor: String = conn
                .query_row(
                    "SELECT actor FROM audit_log WHERE path = '/api/v1/sbom' ORDER BY seq DESC LIMIT 1",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(actor, "jeton:CI");
        }
        assert_eq!(call(&app, get("/api/v1/sbom")).await.0, StatusCode::UNAUTHORIZED, "révoqué");
    }

    #[tokio::test]
    async fn fallback_endpoint_never_returns_secrets() {
        let app = router(test_state().await);
        let auth = format!("Bearer {}", "t".repeat(40));
        let req = axum::http::Request::get("/api/v1/fallback-credentials")
            .header(header::AUTHORIZATION, &auth)
            .body(Body::empty())
            .unwrap();
        let (status, _, body) = call(&app, req).await;
        assert_eq!(status, StatusCode::OK);
        assert!(body.contains("\"present\":false"));
        assert!(!body.contains("secret_access_key"));
    }

    /// Spec 023 T026-T028: risk settings through the router (422 with the faulty field,
    /// per organisation, audit old → new), the preview agrees with `risk::score`, the card on
    /// `/admin/org`, and an analyst cannot change them.
    #[tokio::test]
    async fn risk_settings_flow() {
        let state = test_state().await;
        let app = router(state.clone());
        let login = axum::http::Request::post("/login")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from("username=admin&password=mot+de+passe+de+test&next=%2F"))
            .unwrap();
        let (_, headers, _) = call(&app, login).await;
        let cookie = headers[header::SET_COOKIE].to_str().unwrap().split(';').next().unwrap().to_owned();
        let page =
            |uri: String| axum::http::Request::get(uri).header(header::COOKIE, &cookie).body(Body::empty()).unwrap();
        let (status, _, org) = call(&app, page("/admin/org".into())).await;
        assert_eq!(status, StatusCode::OK);
        assert!(org.contains("data-form=\"risk-settings\"") && org.contains("Facteur de risque"), "carte");
        assert!(org.contains("name=\"coefficients.air_gap\"") && org.contains("href=\"#classification-par-defaut\""));
        assert!(!org.contains("<script>"), "pas de script en ligne");
        let csrf = org.split("name=\"csrf-token\" content=\"").nth(1).unwrap().split('"').next().unwrap().to_owned();
        let send = |method: &str, uri: &str, body: Option<&str>| {
            axum::http::Request::builder()
                .method(method)
                .uri(uri)
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(body.map_or_else(Body::empty, |s| Body::from(s.to_owned())))
                .unwrap()
        };

        let (status, _, body) = call(&app, send("GET", "/api/v1/org/risk", None)).await;
        assert_eq!(status, StatusCode::OK);
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["result"]["formula"], "produit");
        assert_eq!(v["result"]["coefficients"]["internet"], 5.0);

        // Out of bounds: 422 naming the field, nothing changed.
        for (body, field) in [
            (r#"{"coefficients":{"internet":11}}"#, "coefficients.internet"),
            (r#"{"importance_weight":4}"#, "importance_weight"),
            (r#"{"default_sort":"epss"}"#, "default_sort"),
        ] {
            let (status, _, answer) = call(&app, send("PUT", "/api/v1/org/risk", Some(body))).await;
            assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
            assert!(answer.contains(field), "{answer}");
        }
        let (_, _, body) = call(&app, send("GET", "/api/v1/org/risk", None)).await;
        assert!(body.contains("\"internet\":5.0"), "{body}");

        let saved = r#"{"formula":"produit","importance_weight":1,"exposure_weight":1.5,
            "coefficients":{"internet":0,"internet_restreint":4,"intranet":3,"reseau_restreint":2,"air_gap":1},
            "severity":"cvss","default_sort":"risk"}"#;
        let (status, _, body) = call(&app, send("PUT", "/api/v1/org/risk", Some(saved))).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let (_, _, body) = call(&app, send("GET", "/api/v1/org/risk", None)).await;
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["result"]["default_sort"], "risk");
        assert_eq!(v["result"]["exposure_weight"], 1.5);

        // The preview: stored settings without parameters, typed values otherwise, same score.
        let (status, _, body) = call(&app, send("GET", "/api/v1/org/risk/preview", None)).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        let settings: risk::RiskSettings = serde_json::from_value(v["result"]["settings"].clone()).unwrap();
        assert_eq!(settings.coefficients.internet, 0.0);
        let cases = v["result"]["cases"].as_array().unwrap();
        assert_eq!(cases.len(), 4);
        for case in cases {
            let exposure = context::Exposure::parse(case["exposure"].as_str().unwrap()).unwrap();
            let importance = u8::try_from(case["importance"].as_u64().unwrap()).unwrap();
            let expected = risk::score(
                risk::context(importance, exposure, &settings),
                case["cvss"].as_f64(),
                case["severity"].as_str().unwrap(),
                &settings,
            );
            assert_eq!(case["score"].as_f64().unwrap(), expected, "{case}");
        }
        let (status, _, body) = call(
            &app,
            send("GET", "/api/v1/org/risk/preview?formula=produit&coefficients.internet=5&exposure_weight=1", None),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["result"]["cases"][0]["score"], 55.0, "SC-001 dans l'aperçu");
        let (status, _, body) =
            call(&app, send("GET", "/api/v1/org/risk/preview?coefficients.intranet=12", None)).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
        assert!(body.contains("coefficients.intranet"), "{body}");

        // The audit line, old → new; the other organisation keeps its own settings.
        let (details, theirs) = {
            let conn = state.pool.get().unwrap();
            let details: Vec<String> = conn
                .prepare(
                    "SELECT detail FROM audit_log WHERE chain = 1 AND kind = 'action' AND path = '/api/v1/org/risk' AND detail <> ''",
                )
                .unwrap()
                .query_map([], |r| r.get(0))
                .unwrap()
                .collect::<Result<_, _>>()
                .unwrap();
            conn.execute(
                "INSERT INTO organisations (id, slug, name, created_at) VALUES (2, 'autre', 'Autre', 'x')",
                [],
            )
            .unwrap();
            db::set_org(&conn, Some(2)).unwrap();
            let theirs = risk::load(&conn).unwrap();
            db::set_org(&conn, Some(1)).unwrap();
            (details, theirs)
        };
        assert_eq!(
            details,
            [
                "facteur de risque : exposure_weight 1 → 1.5 ; coefficients.internet 5 → 0 ; default_sort severity → risk"
            ]
        );
        assert_eq!(theirs, risk::RiskSettings::standard());

        // A body that is not an object: 422, the saved settings stay.
        for body in ["[]", "null", "5", "\"x\""] {
            let (status, _, answer) = call(&app, send("PUT", "/api/v1/org/risk", Some(body))).await;
            assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body} : {answer}");
        }
        let (_, _, body) = call(&app, send("GET", "/api/v1/org/risk", None)).await;
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["result"]["exposure_weight"], 1.5, "réglages enregistrés intacts");
        assert_eq!(v["result"]["default_sort"], "risk");

        // An analyst (profile 2, no organisation administration) with their own CSRF token: 403.
        {
            let conn = state.pool.get().unwrap();
            auth::set_password(&conn, "lea", "un mot de passe assez long").unwrap();
            conn.execute(
                "UPDATE memberships SET profile_id = 2 WHERE user_id = (SELECT id FROM users WHERE username = 'lea')",
                [],
            )
            .unwrap();
        }
        let login = axum::http::Request::post("/login")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from("username=lea&password=un+mot+de+passe+assez+long&next=%2F"))
            .unwrap();
        let (_, headers, _) = call(&app, login).await;
        let analyst = headers[header::SET_COOKIE].to_str().unwrap().split(';').next().unwrap().to_owned();
        let (status, _, home) =
            call(&app, axum::http::Request::get("/").header(header::COOKIE, &analyst).body(Body::empty()).unwrap())
                .await;
        assert_eq!(status, StatusCode::OK);
        let token = home.split("name=\"csrf-token\" content=\"").nth(1).unwrap().split('"').next().unwrap().to_owned();
        assert_ne!(token, csrf, "jeton propre à la session de l'analyste");
        let put = axum::http::Request::put("/api/v1/org/risk")
            .header(header::COOKIE, &analyst)
            .header("x-csrf-token", &token)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from("{}"))
            .unwrap();
        let (status, _, answer) = call(&app, put).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{answer}");
        assert!(answer.contains("droits insuffisants") && !answer.contains("CSRF"), "{answer}");
        let (_, _, body) = call(&app, send("GET", "/api/v1/org/risk", None)).await;
        assert!(body.contains("\"exposure_weight\":1.5"), "rien d'écrit par l'analyste : {body}");
    }

    /// Spec 027 T019, T020, T026, T036: values entered on an element and the organisation's
    /// defaults through the router (422, audit old → new), the « Surcharger » buttons and the
    /// cap on the machine sheet, `?application=` on the list and the export.
    #[tokio::test]
    async fn context_api_flow() {
        let state = test_state().await;
        let (application, machine) = {
            let conn = state.pool.get().unwrap();
            let scan: i64 = conn
                .query_row(
                    "INSERT INTO scans (status, started_at, finished_at, scope) VALUES ('success', 'a', 'a', 'in_use') RETURNING id",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            for (cve, repository) in [("CVE-2026-1001", "portal/front"), ("CVE-2026-1002", "batch/reporting")] {
                conn.execute(
                    "INSERT INTO findings (scan_id, cve, severity, status, repository_name, image_hash, resource_arn)
                     VALUES (?1, ?2, 'HIGH', 'ACTIVE', ?3, 'sha256:1', ?4)",
                    db::sql::params![scan, cve, repository, format!("arn:{repository}")],
                )
                .unwrap();
            }
            let app = applications::create(
                &conn,
                &applications::Input { name: "Portail client".into(), importance: Some(9), ..Default::default() },
                "admin",
            )
            .unwrap();
            applications::link(&conn, app.id, "image", "portal/front", "manuel", "admin").unwrap();
            let machine = machines::add(&conn, "srv-12", "10.0.0.12", "").unwrap();
            conn.execute(
                "INSERT INTO machine_containers (machine_id, container_id, name, image, state)
                 VALUES (?1, 'c1', 'web-1', 'registry.local:5000/portal/front:1.0', 'running')",
                [machine],
            )
            .unwrap();
            (app.id, machine)
        };
        let app = router(state.clone());
        let login = axum::http::Request::post("/login")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from("username=admin&password=mot+de+passe+de+test&next=%2F"))
            .unwrap();
        let (_, headers, _) = call(&app, login).await;
        let cookie = headers[header::SET_COOKIE].to_str().unwrap().split(';').next().unwrap().to_owned();
        let page =
            |uri: String| axum::http::Request::get(uri).header(header::COOKIE, &cookie).body(Body::empty()).unwrap();
        let (status, _, sheet) = call(&app, page(format!("/applications/{application}"))).await;
        assert_eq!(status, StatusCode::OK);
        assert!(sheet.contains("data-action=\"context-override\"") && sheet.contains(">Surcharger<"), "{sheet}");
        assert!(sheet.contains(&format!("href=\"/?application={application}\"")), "lien vers la liste");
        assert!(sheet.contains("CVE-2026-1001") && !sheet.contains("CVE-2026-1002"), "table des CVE");
        let csrf = sheet.split("name=\"csrf-token\" content=\"").nth(1).unwrap().split('"').next().unwrap().to_owned();
        let send = |method: &str, uri: &str, body: Option<&str>| {
            axum::http::Request::builder()
                .method(method)
                .uri(uri)
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(body.map_or_else(Body::empty, |s| Body::from(s.to_owned())))
                .unwrap()
        };

        // Overrides: the key percent-encoded in the path, 422 on a bad level or value.
        let image = "/api/v1/context/image/portal%2Ffront";
        let (status, _, body) =
            call(&app, send("PUT", image, Some(r#"{"importance":null,"exposure":"air_gap"}"#))).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["result"]["effective"]["exposure"]["value"], "air_gap");
        assert_eq!(v["result"]["effective"]["importance"]["value"], 9);
        assert_eq!(v["result"]["applications"][0]["name"], "Portail client");
        let (status, _, body) = call(&app, send("GET", image, None)).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["result"]["entered"], serde_json::json!({ "importance": null, "exposure": "air_gap" }), "{body}");
        for (uri, body) in [
            ("/api/v1/context/application/1", r#"{"importance":3}"#),
            ("/api/v1/context/inconnu/x", r#"{"importance":3}"#),
            (image, r#"{"importance":0}"#),
            (image, r#"{"exposure":"dmz"}"#),
            ("/api/v1/context/machine/ssh%3A999999", r#"{"exposure":"air_gap"}"#),
        ] {
            let (status, _, answer) = call(&app, send("PUT", uri, Some(body))).await;
            assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{uri} {body} {answer}");
        }
        let (status, _, body) = call(&app, send("PUT", image, Some(r#"{"importance":null,"exposure":null}"#))).await;
        assert_eq!(status, StatusCode::OK, "{body}");

        // The machine in air gap caps its container; the sheet says so.
        let (status, _, body) = call(
            &app,
            send("PUT", &format!("/api/v1/context/machine/ssh%3A{machine}"), Some(r#"{"exposure":"air_gap"}"#)),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let (status, _, body) =
            call(&app, send("GET", &format!("/api/v1/context/container/ssh%3A{machine}%2Fweb-1"), None)).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert!(body.contains("plafonnée par la machine srv-12"), "{body}");
        let (status, _, sheet) = call(&app, page(format!("/machines/{machine}"))).await;
        assert_eq!(status, StatusCode::OK);
        assert!(sheet.contains("plafonne celle de ses conteneurs") && sheet.contains(">Surcharger<"), "{sheet}");
        assert!(!sheet.contains("<script>"));
        let (status, _, list) = call(&app, page("/machines".into())).await;
        assert_eq!(status, StatusCode::OK);
        assert!(list.contains("Portail client") && !list.contains("SBOM / application"), "{list}");

        // The organisation's defaults: 422 with the faulty field, then saved.
        let defaults = "/api/v1/org/context-defaults";
        let (status, _, body) =
            call(&app, send("PUT", defaults, Some(r#"{"importance":11,"exposure":"internet"}"#))).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
        assert!(body.contains("importance"), "{body}");
        let (status, _, body) =
            call(&app, send("PUT", defaults, Some(r#"{"importance":7,"exposure":"intranet"}"#))).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let (status, _, body) = call(&app, send("GET", defaults, None)).await;
        assert_eq!(status, StatusCode::OK);
        assert!(body.contains("\"importance\":7") && body.contains("\"exposure\":\"intranet\""), "{body}");
        let (status, _, org) = call(&app, page("/admin/org".into())).await;
        assert_eq!(status, StatusCode::OK);
        assert!(org.contains("data-form=\"context-defaults\"") && org.contains("Classification par défaut"));

        // The list and the export filtered on the application; without it, unchanged.
        let (status, _, list) = call(&app, page(format!("/?application={application}"))).await;
        assert_eq!(status, StatusCode::OK);
        assert!(list.contains("CVE-2026-1001") && !list.contains("CVE-2026-1002"), "liste filtrée");
        assert!(list.contains("name=\"application\""), "choix de l'application");
        let (_, _, list) = call(&app, page("/".into())).await;
        assert!(list.contains("CVE-2026-1001") && list.contains("CVE-2026-1002"));
        let (status, _, csv) = call(&app, page(format!("/export/cves.csv?application={application}"))).await;
        assert_eq!(status, StatusCode::OK);
        assert!(csv.contains("CVE-2026-1001") && !csv.contains("CVE-2026-1002"), "{csv}");
        let (_, _, csv) = call(&app, page("/export/cves.csv".into())).await;
        assert!(csv.contains("CVE-2026-1001") && csv.contains("CVE-2026-1002"));

        let details: Vec<String> = {
            let conn = state.pool.get().unwrap();
            conn.prepare(
                "SELECT detail FROM audit_log WHERE chain = 1 AND kind = 'action' AND detail <> '' ORDER BY seq",
            )
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap()
        };
        assert_eq!(
            details,
            [
                "image portal/front : exposition héritée → air_gap".to_owned(),
                "image portal/front : exposition air_gap → héritée".to_owned(),
                format!("machine ssh:{machine} : exposition héritée → air_gap"),
                "classification par défaut : importance 5 → 7 ; exposition internet → intranet".to_owned(),
            ]
        );

        // The export combines the application with the entity scope, as the list does.
        let front = {
            let conn = state.pool.get().unwrap();
            applications::link(&conn, application, "image", "batch/reporting", "manuel", "admin").unwrap();
            crate::entities::add(&conn, 1, None, "équipe", "Front").unwrap();
            let front: i64 = conn.query_row("SELECT id FROM entities WHERE name = 'Front'", [], |r| r.get(0)).unwrap();
            crate::entities::attach(&conn, 1, front, "repository", "portal/front").unwrap();
            front
        };
        let (_, _, csv) = call(&app, page(format!("/export/cves.csv?application={application}"))).await;
        assert!(csv.contains("CVE-2026-1001") && csv.contains("CVE-2026-1002"), "{csv}");
        let (status, _, csv) =
            call(&app, page(format!("/export/cves.csv?application={application}&entity={front}"))).await;
        assert_eq!(status, StatusCode::OK);
        assert!(csv.contains("CVE-2026-1001") && !csv.contains("CVE-2026-1002"), "export dans le périmètre : {csv}");
        let (_, _, list) = call(&app, page(format!("/?application={application}&entity={front}"))).await;
        assert!(list.contains("CVE-2026-1001") && !list.contains("CVE-2026-1002"), "liste dans le périmètre");
    }

    /// Spec 023 T030: the risk in the list (column, sort, filters, banner, tooltip), the
    /// export, the API, the CVE card, the images page and « Rattacher », through the router,
    /// with no inline script.
    #[tokio::test]
    async fn risk_in_the_list_flow() {
        let state = test_state().await;
        let billing = {
            let conn = state.pool.get().unwrap();
            let scan: i64 = conn
                .query_row(
                    "INSERT INTO scans (status, started_at, finished_at, scope) VALUES ('success', 'a', 'a', 'in_use') RETURNING id",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            for (cve, severity, cvss, repository) in [
                ("CVE-2026-2001", "MEDIUM", 5.5, "billing/front"),
                ("CVE-2026-2002", "HIGH", 8.0, "tools/cron"),
                ("CVE-2026-2003", "CRITICAL", 9.8, "orphan/x"),
            ] {
                conn.execute(
                    "INSERT INTO findings (scan_id, cve, severity, status, repository_name, image_hash, resource_arn, inspector_score)
                     VALUES (?1, ?2, ?3, 'ACTIVE', ?4, 'sha256:1', ?5, ?6)",
                    db::sql::params![scan, cve, severity, repository, format!("arn:{repository}"), cvss],
                )
                .unwrap();
            }
            let create = |name: &str, importance: i64, exposure: &str, repository: &str| {
                let input = applications::Input {
                    name: name.into(),
                    importance: Some(importance),
                    exposure: Some(exposure.into()),
                    ..Default::default()
                };
                let id = applications::create(&conn, &input, "admin").unwrap().id;
                applications::link(&conn, id, "image", repository, "manuel", "admin").unwrap();
                id
            };
            let billing = create("Facturation", 10, "internet", "billing/front");
            create("Outil interne", 3, "air_gap", "tools/cron");
            billing
        };
        let app = router(state.clone());
        let login = axum::http::Request::post("/login")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from("username=admin&password=mot+de+passe+de+test&next=%2F"))
            .unwrap();
        let (_, headers, _) = call(&app, login).await;
        let cookie = headers[header::SET_COOKIE].to_str().unwrap().split(';').next().unwrap().to_owned();
        let page =
            |uri: &str| axum::http::Request::get(uri).header(header::COOKIE, &cookie).body(Body::empty()).unwrap();
        let position = |body: &str, cve: &str| body.find(&format!("data-cve=\"{cve}\"")).unwrap();

        for uri in ["/?sort=risk&dir=desc", "/?risk_min=50", "/?context=default", "/images", "/admin/org"] {
            let (status, _, body) = call(&app, page(uri)).await;
            assert_eq!(status, StatusCode::OK, "{uri} {body}");
            assert!(!body.contains("<script>"), "pas de script en ligne sur {uri}");
        }
        // Sorted by risk: the MEDIUM of the critical application first (SC-001), with its tooltip.
        let (_, _, list) = call(&app, page("/?sort=risk&dir=desc")).await;
        assert!(list.contains(">Risque<") && list.contains("class=\"risk risk-3\""), "colonne");
        assert!(position(&list, "CVE-2026-2001") < position(&list, "CVE-2026-2003"));
        assert!(position(&list, "CVE-2026-2003") < position(&list, "CVE-2026-2002"));
        assert!(list.contains("occurrence billing/front") && list.contains("héritée de Facturation"), "infobulle");
        assert!(list.contains("name=\"risk_min\"") && list.contains("name=\"context\""), "filtres");
        // Default sort: severity; the organisation's option « risque » changes it.
        let (_, _, list) = call(&app, page("/")).await;
        assert!(position(&list, "CVE-2026-2003") < position(&list, "CVE-2026-2001"));
        {
            let conn = state.pool.get().unwrap();
            let settings =
                risk::RiskSettings { default_sort: risk::DefaultSort::Risk, ..risk::RiskSettings::standard() };
            risk::save(&conn, &settings).unwrap();
        }
        let (_, _, list) = call(&app, page("/")).await;
        assert!(position(&list, "CVE-2026-2001") < position(&list, "CVE-2026-2003"), "tri par défaut : risque");
        // risk_min: the unattached CRITICAL is counted in the banner, never hidden without trace.
        let (_, _, list) = call(&app, page("/?risk_min=50")).await;
        assert!(list.contains("CVE-2026-2001") && !list.contains("data-cve=\"CVE-2026-2003\""));
        assert!(list.contains("1 CVE au contexte non renseigné"), "bandeau");
        assert!(
            list.contains("risk_min=50&#38;context=default"),
            "lien du bandeau : {}",
            list.split("risk-banner").nth(1).unwrap_or_default()
        );
        let (_, _, list) = call(&app, page("/?context=default")).await;
        assert!(list.contains("data-cve=\"CVE-2026-2003\"") && !list.contains("data-cve=\"CVE-2026-2001\""));
        // The export keeps the rows at a default context and carries the three columns.
        let (status, _, csv) = call(&app, page("/export/cves.csv?risk_min=50")).await;
        assert_eq!(status, StatusCode::OK);
        let header_line = csv.lines().next().unwrap();
        assert!(header_line.ends_with("\"risque\",\"risque_actif\",\"risque_par_defaut\""), "{header_line}");
        assert!(csv.contains("CVE-2026-2003") && csv.contains("\"55\",\"billing/front\",\"non\""), "{csv}");
        assert!(csv.contains("\"49\",\"orphan/x\",\"oui\"") && !csv.contains("CVE-2026-2002"), "{csv}");

        // API: the new fields, nothing removed.
        let (status, _, body) = call(&app, page("/api/v1/cves")).await;
        assert_eq!(status, StatusCode::OK);
        let rows: serde_json::Value = serde_json::from_str(&body).unwrap();
        let medium = rows.as_array().unwrap().iter().find(|r| r["cve"] == "CVE-2026-2001").unwrap();
        assert_eq!((medium["risk"].as_f64(), medium["risk_asset"].as_str()), (Some(55.0), Some("billing/front")));
        assert_eq!(medium["risk_site"], "image billing/front");
        assert_eq!(
            (medium["importance_defaulted"].as_bool(), medium["risk_closed"].as_bool()),
            (Some(false), Some(false))
        );
        assert!(medium.get("severity").is_some() && medium.get("risks").is_none() && medium.get("decisions").is_none());
        // The card: element, values, origin, score and the link of each occurrence (FR-017).
        let (_, _, body) = call(&app, page("/api/v1/cves/CVE-2026-2003")).await;
        let detail: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(detail["risk"].as_f64(), Some(49.0));
        let occurrence = &detail["occurrences"][0]["risk"];
        assert_eq!((occurrence["level"].as_str(), occurrence["key"].as_str()), (Some("image"), Some("orphan/x")));
        assert_eq!(occurrence["exposure_defaulted"].as_bool(), Some(true));
        assert_eq!(occurrence["action"], "Rattacher");
        assert_eq!(occurrence["href"], "/applications?level=image&key=orphan%2Fx");
        let (_, _, body) = call(&app, page("/api/v1/cves/CVE-2026-2001")).await;
        let detail: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(detail["occurrences"][0]["risk"]["href"], format!("/applications/{billing}"));
        assert_eq!(detail["occurrences"][0]["risk"]["importance_origin"], "héritée de Facturation");

        // Images: the effective values of each repository, « Classer » or « Rattacher ».
        let (_, _, images) = call(&app, page("/images")).await;
        assert!(images.contains("importance 10 · Internet — héritée de Facturation"), "{images}");
        assert!(images.contains(&format!("href=\"/applications/{billing}\"")) && images.contains(">Classer<"));
        assert!(
            images.contains("href=\"/applications?level=image&#38;key=orphan%2Fx\"") && images.contains(">Rattacher<")
        );
        // « Rattacher » preselects the element: the list says so, the sheet's form is filled.
        let (status, _, list) = call(&app, page("/applications?level=image&key=orphan%2Fx")).await;
        assert_eq!(status, StatusCode::OK);
        assert!(
            list.contains("orphan/x")
                && list.contains(&format!("/applications/{billing}?level=image&#38;key=orphan%2Fx#rattacher"))
        );
        let (_, _, sheet) = call(&app, page(&format!("/applications/{billing}?level=image&key=orphan%2Fx"))).await;
        assert!(
            sheet.contains("value=\"orphan/x\"") && sheet.contains("<option value=\"image\" selected>"),
            "formulaire prérempli"
        );
        let (_, _, list) = call(&app, page("/applications?level=bogus&key=x")).await;
        assert!(!list.contains("ouvrez l'application voulue"), "niveau inconnu ignoré");
        // The sheet's « Classer » / « Rattacher » links need the read right on Applications
        // (027 FR-025): the page tells app.js through `data-applications`.
        let (_, _, list) = call(&app, page("/")).await;
        assert!(list.contains(" data-applications>"), "lecture Applications");
        state
            .pool
            .get()
            .unwrap()
            .execute(
                "UPDATE profiles SET applications = 0
                  WHERE id IN (SELECT m.profile_id FROM memberships m JOIN users u ON u.id = m.user_id
                                WHERE u.username = 'admin')",
                [],
            )
            .unwrap();
        let (status, _, list) = call(&app, page("/")).await;
        assert_eq!(status, StatusCode::OK);
        assert!(list.contains("data-cve=\"CVE-2026-2001\"") && !list.contains("data-applications"), "sans lecture");
        let (status, _, _) = call(&app, page(&format!("/applications/{billing}"))).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }
}

mod tokens_page {
    //! Organisation › API tokens page and API (spec 019).
    use askama::Template;
    use axum::extract::{Path, State};
    use axum::http::StatusCode;
    use axum::response::{IntoResponse, Response};
    use axum::{Extension, Json};
    use serde::Deserialize;

    use crate::auth::CurrentUser;
    use crate::db;
    use crate::state::AppState;
    use crate::tokens::{self, TokenRow};
    use crate::views::{AppError, Layout, PageResult, layout, render};

    #[derive(Template)]
    #[template(path = "tokens.html")]
    pub struct TokensPage {
        pub layout: Layout,
        pub tokens: Vec<TokenRow>,
        pub scopes: &'static [(&'static str, &'static str)],
        pub can_write: bool,
    }

    pub async fn page(State(state): State<AppState>, Extension(user): Extension<CurrentUser>) -> PageResult {
        let org = user.org;
        let tokens = db::run(&state.pool, move |conn| tokens::list(conn, org)).await?;
        render(&TokensPage {
            layout: layout(&state, &user, "Jetons d'API", "admin").await?,
            tokens,
            scopes: tokens::SCOPES,
            can_write: user.access.can(crate::tenant::Domain::OrgAdmin, crate::tenant::WRITE),
        })
    }

    #[derive(Deserialize)]
    pub struct NewToken {
        name: String,
        scopes: Vec<String>,
        #[serde(default)]
        expires: String,
    }

    pub async fn api_create(
        State(state): State<AppState>,
        Extension(user): Extension<CurrentUser>,
        Json(body): Json<NewToken>,
    ) -> Result<Response, AppError> {
        let (org, by) = (user.org, user.name.clone());
        let result = db::run(&state.pool, move |conn| {
            Ok(tokens::create(conn, org, &body.name, &body.scopes, Some(&body.expires), &by))
        })
        .await?;
        Ok(match result {
            Ok(value) => {
                tracing::info!(user = %user.name, org, "jeton d'API créé");
                (StatusCode::CREATED, Json(serde_json::json!({ "token": value }))).into_response()
            }
            Err(err) => (StatusCode::UNPROCESSABLE_ENTITY, Json(serde_json::json!({ "error": err.to_string() })))
                .into_response(),
        })
    }

    pub async fn api_revoke(
        State(state): State<AppState>,
        Extension(user): Extension<CurrentUser>,
        Path(id): Path<i64>,
    ) -> Result<Response, AppError> {
        let org = user.org;
        let result = db::run(&state.pool, move |conn| Ok(tokens::revoke(conn, org, id))).await?;
        Ok(match result {
            Ok(()) => {
                tracing::info!(user = %user.name, org, token = id, "jeton d'API révoqué");
                StatusCode::NO_CONTENT.into_response()
            }
            Err(err) => (StatusCode::UNPROCESSABLE_ENTITY, Json(serde_json::json!({ "error": err.to_string() })))
                .into_response(),
        })
    }
}

mod sbom_page {
    //! SBOM pages and the CI upload (spec 019).
    use askama::Template;
    use axum::body::Bytes;
    use axum::extract::{Path, Query, State};
    use axum::http::StatusCode;
    use axum::response::{IntoResponse, Response};
    use axum::{Extension, Json};
    use serde::Deserialize;

    use crate::auth::CurrentUser;
    use crate::db;
    use crate::sbom::{self, ComponentRow, SbomRow};
    use crate::state::AppState;
    use crate::views::{AppError, Layout, PageResult, layout, render};

    #[derive(Template)]
    #[template(path = "sbom.html")]
    pub struct SbomList {
        pub layout: Layout,
        pub rows: Vec<SbomRow>,
    }

    pub async fn list_page(State(state): State<AppState>, Extension(user): Extension<CurrentUser>) -> PageResult {
        let rows = db::run(&state.pool, |conn| sbom::list(conn, None)).await?;
        render(&SbomList { layout: layout(&state, &user, "SBOM", "sbom").await?, rows })
    }

    #[derive(Template)]
    #[template(path = "sbom_detail.html")]
    pub struct SbomDetail {
        pub layout: Layout,
        pub sbom: SbomRow,
        pub history: Vec<SbomRow>,
        pub components: Vec<ComponentRow>,
    }

    pub async fn detail_page(
        State(state): State<AppState>,
        Extension(user): Extension<CurrentUser>,
        Path(id): Path<i64>,
    ) -> PageResult {
        let found = db::run(&state.pool, move |conn| {
            let all = sbom::list(conn, None)?;
            let one: Option<SbomRow> = match all.into_iter().find(|s| s.id == id) {
                Some(s) => Some(s),
                None => {
                    // Not current: look it up through the history of its asset.
                    let key: Option<(String, String)> = crate::db::sql::OptionalExtension::optional(conn.query_row(
                        "SELECT kind, asset FROM sboms WHERE id = ?1",
                        [id],
                        |r| Ok((r.get(0)?, r.get(1)?)),
                    ))?;
                    match key {
                        Some((kind, asset)) => {
                            sbom::list(conn, Some((&kind, &asset)))?.into_iter().find(|s| s.id == id)
                        }
                        None => None,
                    }
                }
            };
            let Some(one) = one else { return Ok(None) };
            let history = sbom::list(conn, Some((&one.kind, &one.asset)))?;
            Ok(Some((one, history, sbom::components(conn, id)?)))
        })
        .await?;
        let Some((sbom, history, components)) = found else {
            return Ok((StatusCode::NOT_FOUND, "SBOM introuvable").into_response());
        };
        render(&SbomDetail { layout: layout(&state, &user, "SBOM", "sbom").await?, sbom, history, components })
    }

    #[derive(Deserialize)]
    pub struct UploadQuery {
        asset: String,
        #[serde(default = "image")]
        kind: String,
        #[serde(default)]
        version: Option<String>,
    }

    fn image() -> String {
        "image".into()
    }

    /// `POST /api/v1/sbom?asset=…&kind=image&version=…`, body: CycloneDX JSON.
    pub async fn api_upload(
        State(state): State<AppState>,
        Extension(user): Extension<CurrentUser>,
        Query(q): Query<UploadQuery>,
        body: Bytes,
    ) -> Result<Response, AppError> {
        let parsed = match sbom::parse(&body) {
            Ok(p) => p,
            Err(err) => {
                return Ok(
                    (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "error": err.to_string() }))).into_response()
                );
            }
        };
        let count = parsed.components.len();
        let by = user.name.clone();
        let stored = db::run(&state.pool, move |conn| {
            Ok(sbom::store(conn, &q.asset, &q.kind, q.version.as_deref().filter(|v| !v.is_empty()), &by, &parsed))
        })
        .await?;
        let id = match stored {
            Ok(id) => id,
            Err(err) => {
                return Ok(
                    (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "error": err.to_string() }))).into_response()
                );
            }
        };
        tracing::info!(user = %user.name, org = user.org, sbom = id, components = count, "SBOM reçu");
        let (vulnerable, problems, checked) = match sbom::check(&state, id).await {
            Ok((n, problems)) => (n, problems, true),
            Err(err) => (0, vec![format!("{err:#}")], false),
        };
        Ok((
            StatusCode::CREATED,
            Json(serde_json::json!({
                "id": id,
                "components": count,
                "vulnerable_components": vulnerable,
                "checked": checked,
                "problems": problems,
            })),
        )
            .into_response())
    }
}
