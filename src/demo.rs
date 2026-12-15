//! `pathos demo-seed`: two fictitious successful scans, to evaluate the UI
//! without AWS access. Refuses to touch a database that already has scans.

use anyhow::{Result, bail};

use crate::aws::Origin;
use crate::db::sql::Connection;
use crate::transform::{RawFinding, RawPackage, attach_lambdas, collect_rows};

struct Img {
    repo: &'static str,
    hash: &'static str,
    tags: &'static [&'static str],
    in_use: i64,
}

const IMAGES: [Img; 5] = [
    Img {
        repo: "portal/front",
        hash: "sha256:4f1c9a7e2b0d8c3a5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d",
        tags: &["2.14.1", "prod"],
        in_use: 6,
    },
    Img {
        repo: "portal/api",
        hash: "sha256:9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e2f1a0b9c8d7e6f5a4b3c2d1e0f9a8b",
        tags: &["3.2.0"],
        in_use: 4,
    },
    Img {
        repo: "batch/reporting",
        hash: "sha256:1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b",
        tags: &["2026.10"],
        in_use: 0,
    },
    Img {
        repo: "infra/fluent-bit",
        hash: "sha256:c0ffee00c0ffee00c0ffee00c0ffee00c0ffee00c0ffee00c0ffee00c0ffee00",
        tags: &["3.1.4"],
        in_use: 12,
    },
    Img {
        repo: "auth/keycloak",
        hash: "sha256:deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef",
        tags: &["25.0.6", "stable"],
        in_use: 2,
    },
];

#[allow(clippy::type_complexity)]
const CVES: &[(&str, &str, &str, &str, &str, Option<&str>, &str, f64, f64, bool, bool, &[usize])] = &[
    (
        "CVE-2025-24813",
        "CRITICAL",
        "tomcat-catalina",
        "10.1.30",
        "JAVA",
        Some("/usr/local/tomcat/lib/catalina.jar"),
        "Apache Tomcat : exécution de code à distance via PUT partiel.",
        9.8,
        0.94,
        true,
        true,
        &[0],
    ),
    (
        "CVE-2024-38819",
        "HIGH",
        "spring-webmvc",
        "6.1.10",
        "JAVA",
        Some("/usr/local/tomcat/webapps/portal.war/WEB-INF/lib/spring-webmvc-6.1.10.jar"),
        "Spring Framework : traversée de répertoire via les ressources statiques.",
        7.5,
        0.31,
        true,
        true,
        &[0],
    ),
    (
        "CVE-2025-27820",
        "MEDIUM",
        "httpclient5",
        "5.4.1",
        "JAVA",
        Some("/app/app.jar/BOOT-INF/lib/httpclient5-5.4.1.jar"),
        "Apache HttpClient : validation PSL contournable.",
        5.3,
        0.01,
        false,
        true,
        &[1],
    ),
    (
        "CVE-2024-47554",
        "MEDIUM",
        "commons-io",
        "2.11.0",
        "JAVA",
        Some("/usr/local/tomcat/webapps/portal.war/WEB-INF/lib/commons-io-2.11.0.jar"),
        "Apache Commons IO : déni de service sur XmlStreamReader.",
        4.3,
        0.02,
        false,
        true,
        &[0, 1],
    ),
    (
        "CVE-2025-22868",
        "HIGH",
        "golang.org/x/oauth2",
        "v0.21.0",
        "GO",
        Some("/fluent-bit/bin/fluent-bit"),
        "golang.org/x/oauth2 : consommation mémoire excessive au parsing de jetons.",
        7.5,
        0.05,
        false,
        true,
        &[3],
    ),
    (
        "CVE-2024-45337",
        "CRITICAL",
        "golang.org/x/crypto",
        "v0.26.0",
        "GO",
        Some("/fluent-bit/bin/fluent-bit"),
        "x/crypto/ssh : mauvaise utilisation de PublicKeyCallback, contournement d'autorisation.",
        9.1,
        0.12,
        false,
        true,
        &[3],
    ),
    (
        "CVE-2024-56171",
        "HIGH",
        "libxml2",
        "2.9.14",
        "OS",
        None,
        "libxml2 : use-after-free dans xmlSchemaIDCFillNodeTables.",
        7.8,
        0.04,
        false,
        true,
        &[0, 2, 4],
    ),
    (
        "CVE-2025-0167",
        "LOW",
        "curl",
        "7.88.1",
        "OS",
        Some("/usr/bin/curl"),
        "curl : fuite d'identifiants netrc lors d'une redirection.",
        3.4,
        0.0,
        false,
        false,
        &[0, 1, 2, 3],
    ),
    (
        "CVE-2024-6119",
        "HIGH",
        "openssl",
        "3.0.13",
        "OS",
        None,
        "OpenSSL : déni de service lors de la vérification de noms X.509.",
        7.5,
        0.08,
        false,
        true,
        &[0, 1, 2, 3, 4],
    ),
    (
        "CVE-2023-45853",
        "CRITICAL",
        "zlib1g",
        "1.2.13",
        "OS",
        None,
        "zlib MiniZip : dépassement d'entier dans zipOpenNewFileInZip4_64.",
        9.8,
        0.02,
        false,
        false,
        &[2],
    ),
    (
        "CVE-2025-25193",
        "MEDIUM",
        "netty-common",
        "4.1.115.Final",
        "JAVA",
        Some("/opt/keycloak/lib/lib/main/io.netty.netty-common-4.1.115.Final.jar"),
        "Netty : déni de service sous Windows via fichier système.",
        5.5,
        0.01,
        false,
        true,
        &[4],
    ),
    (
        "CVE-2024-11736",
        "MEDIUM",
        "keycloak-services",
        "25.0.6",
        "JAVA",
        Some("/opt/keycloak/lib/lib/main/org.keycloak.keycloak-services-25.0.6.jar"),
        "Keycloak : lecture de variables d'environnement par un administrateur.",
        4.9,
        0.0,
        false,
        true,
        &[4],
    ),
    (
        "CVE-2024-7254",
        "HIGH",
        "protobuf-java",
        "3.25.3",
        "JAVA",
        Some("/app/app.jar/BOOT-INF/lib/protobuf-java-3.25.3.jar"),
        "protobuf-java : récursion non bornée, déni de service.",
        7.5,
        0.03,
        false,
        true,
        &[1, 4],
    ),
    (
        "CVE-2024-12797",
        "HIGH",
        "libssl3",
        "3.0.13",
        "OS",
        None,
        "OpenSSL : authentification RPK non vérifiée.",
        7.4,
        0.01,
        false,
        true,
        &[2],
    ),
    (
        "CVE-2025-31115",
        "LOW",
        "xz-utils",
        "5.4.1",
        "OS",
        None,
        "XZ Utils : use-after-free dans le décodeur multithread.",
        3.1,
        0.0,
        false,
        true,
        &[3],
    ),
    (
        "CVE-2024-52316",
        "CRITICAL",
        "tomcat-catalina",
        "10.1.30",
        "JAVA",
        Some("/usr/local/tomcat/lib/catalina.jar"),
        "Apache Tomcat : contournement d'authentification Jakarta.",
        9.8,
        0.37,
        false,
        true,
        &[0],
    ),
    (
        "CVE-2025-48734",
        "HIGH",
        "commons-beanutils",
        "1.9.4",
        "JAVA",
        Some("/usr/local/tomcat/webapps/portal.war/WEB-INF/lib/commons-beanutils-1.9.4.jar"),
        "Commons BeanUtils : accès au ClassLoader via propriété declaredClass.",
        8.8,
        0.06,
        true,
        true,
        &[0],
    ),
    (
        "CVE-2024-8176",
        "MEDIUM",
        "libexpat1",
        "2.5.0",
        "OS",
        None,
        "Expat : débordement de pile par récursion.",
        6.2,
        0.0,
        false,
        false,
        &[0, 2, 4],
    ),
];

/// `batch/reporting` runs only as two Lambda functions (no ECS/EKS usage).
fn lambdas() -> std::collections::BTreeMap<String, std::collections::BTreeSet<String>> {
    [(IMAGES[2].hash.to_owned(), ["reporting-nightly".to_owned(), "reporting-export:prod".to_owned()].into())].into()
}

/// ECS containers of the demo: the images in use, on two clusters.
fn demo_containers() -> Vec<crate::aws::RunningContainer> {
    let c = |img: usize, cluster: &str, group: &str, task: &str, container: &str| crate::aws::RunningContainer {
        image_hash: IMAGES[img].hash.to_owned(),
        cluster: cluster.to_owned(),
        group: Some(group.to_owned()),
        task: task.to_owned(),
        container: container.to_owned(),
        launch_type: Some("FARGATE".to_owned()),
        started_at: Some(chrono::Utc::now().to_rfc3339()),
    };
    vec![
        c(0, "prod", "service:portal-front", "3f2a9c1e", "web"),
        c(0, "prod", "service:portal-front", "7b41d0aa", "web"),
        c(1, "prod", "service:portal-api", "0c9e33b2", "api"),
        c(3, "prod", "service:logging", "aa11bb22", "fluent-bit"),
        c(3, "staging", "service:logging", "cc33dd44", "fluent-bit"),
        c(4, "prod", "service:keycloak", "ee55ff66", "keycloak"),
    ]
}

fn findings(round: u8) -> Vec<RawFinding> {
    let mut out = Vec::new();
    for (i, &(cve, sev, pkg, version, manager, path, title, score, epss, exploit, fix, images)) in
        CVES.iter().enumerate()
    {
        // The first round lacks the last three CVEs: they show as NEW.
        if round == 0 && i >= CVES.len() - 3 {
            continue;
        }
        for &img in images {
            let image = &IMAGES[img];
            let in_use = if round == 0 && img == 3 { image.in_use - 4 } else { image.in_use };
            out.push(RawFinding {
                finding_arn: Some(format!("arn:aws:inspector2:eu-west-3:111122223333:finding/demo{i:02}{img}")),
                vulnerability_id: Some(cve.into()),
                title: Some(format!("{cve} - {pkg}")),
                severity: Some(sev.into()),
                status: Some("ACTIVE".into()),
                description: Some(format!("{title} (données de démonstration)")),
                exploit_available: Some(if exploit { "YES" } else { "NO" }.into()),
                fix_available: Some(if fix { "YES" } else { "NO" }.into()),
                inspector_score: Some(score),
                epss_score: Some(epss),
                repository_name: Some(image.repo.into()),
                image_hash: Some(image.hash.into()),
                image_tags: Some(image.tags.iter().map(|t| (*t).to_owned()).collect()),
                in_use_count: Some(in_use),
                last_in_use_at: Some(chrono::Utc::now().to_rfc3339()),
                resource_arn: Some(format!(
                    "arn:aws:ecr:eu-west-3:111122223333:repository/{}/{}",
                    image.repo, image.hash
                )),
                remediation: Some(format!("Mettre à jour {pkg} vers une version corrigée.")),
                packages: vec![RawPackage {
                    name: Some(pkg.into()),
                    version: Some(version.into()),
                    package_manager: Some(manager.into()),
                    file_path: path.map(Into::into),
                    fixed_in_version: Some(if fix { "dernière version".into() } else { "NotAvailable".into() }),
                    ..Default::default()
                }],
            });
        }
    }
    out
}

/// Address of the demo SSH machine.
const DEMO_MACHINE: &str = "10.20.0.12";

/// What makes the « portal » suggestion and an application's tree demonstrable
/// (spec 027 FR-028), without creating any application: a code project linked to
/// `portal/api`, and an SSH machine running `portal/front` from ECR.
fn applications_material(conn: &Connection) -> Result<()> {
    conn.execute(
        "INSERT INTO code_catalog (project_key, name) VALUES ('gitlab:12', 'portal/api') ON CONFLICT DO NOTHING",
        [],
    )?;
    conn.execute(
        "INSERT INTO sonar_links (repository_name, project_key, project_name, created_at, created_by)
         VALUES ('portal/api', 'gitlab:12', 'portal/api', ?1, 'demo')",
        [crate::db::now()],
    )?;
    let machine: i64 = conn.query_row(
        "INSERT INTO machines (name, address, network, description, origin, os_name, scanned_at, scan_status, scanner)
         VALUES ('srv-portal-01', ?1, 'local', 'machine de démonstration', 'manual', 'Debian GNU/Linux 12 (bookworm)', ?2, 'success', 'démo')
         RETURNING id",
        crate::db::sql::params![DEMO_MACHINE, crate::db::now()],
        |r| r.get(0),
    )?;
    conn.execute(
        "INSERT INTO machine_containers (machine_id, container_id, name, image, state)
         VALUES (?1, '5d0c3e9a7b21', 'portal-front', ?2, 'running')",
        crate::db::sql::params![
            machine,
            format!("111122223333.dkr.ecr.eu-west-3.amazonaws.com/{}:2.14.1", IMAGES[0].repo)
        ],
    )?;
    Ok(())
}

pub fn seed(conn: &mut Connection) -> Result<()> {
    let scans: i64 = conn.query_row("SELECT COUNT(*) FROM scans", [], |r| r.get(0))?;
    if scans > 0 {
        bail!("la base contient déjà des scans : demo-seed ne s'applique qu'à une base vide");
    }
    for (round, age_h) in [(0u8, 26i64), (1, 2)] {
        let started = (chrono::Utc::now() - chrono::Duration::hours(age_h)).to_rfc3339();
        conn.execute(
            "INSERT INTO scans (status, started_at, region, scope) VALUES ('running', ?1, 'eu-west-3', 'in_use')",
            [&started],
        )?;
        let id = conn.last_insert_rowid()?;
        let mut rows = collect_rows(findings(round));
        attach_lambdas(&mut rows, &lambdas());
        let containers = if round == 0 { Vec::new() } else { demo_containers() };
        let done = crate::scan::Completed { origin: Origin::Ambient, rows, warning: None, containers };
        crate::scan::store_success(conn, id, done)?;
        conn.execute(
            "UPDATE scans SET finished_at = ?1 WHERE id = ?2",
            crate::db::sql::params![
                (chrono::Utc::now() - chrono::Duration::hours(age_h) + chrono::Duration::seconds(41)).to_rfc3339(),
                id
            ],
        )?;
    }
    applications_material(conn)?;
    crate::queries::decide(conn, "CVE-2025-0167", "not_exploitable", "netrc non utilisé dans nos images", "demo")?;
    crate::queries::decide(conn, "CVE-2024-38819", "mitigated", "WAF : règle path-traversal active", "demo")?;
    crate::queries::decide(
        conn,
        "CVE-2025-31115",
        "accepted",
        "risque accepté jusqu'à la prochaine image de base",
        "demo",
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn seeds_once() {
        let pool = crate::db::test_pool();
        let mut conn = pool.get().unwrap();
        super::seed(&mut conn).unwrap();
        assert!(super::seed(&mut conn).is_err());
        let rows = crate::queries::cve_rows(&conn).unwrap();
        assert_eq!(rows.len(), super::CVES.len());
        assert_eq!(rows.iter().filter(|r| r.is_new).count(), 3);

        // Spec 027 FR-028: no application, but a code link on portal/api and an SSH machine
        // whose ECR container is the image portal/front.
        let n: i64 = conn.query_row("SELECT COUNT(*) FROM applications", [], |r| r.get(0)).unwrap();
        assert_eq!(n, 0);
        let graph = crate::context::Graph::load(&conn).unwrap();
        let machine: i64 =
            conn.query_row("SELECT id FROM machines WHERE address = ?1", [super::DEMO_MACHINE], |r| r.get(0)).unwrap();
        let container = format!("ssh:{machine}/portal-front");
        assert!(graph.containers().any(|c| *c == container));
        conn.execute(
            "INSERT INTO applications (name, created_by, created_at, changed_by, changed_at) VALUES ('Portail', 'a', 'x', 'a', 'x')",
            [],
        )
        .unwrap();
        let app: i64 = conn.query_row("SELECT id FROM applications", [], |r| r.get(0)).unwrap();
        crate::applications::link(&conn, app, "image", "portal/*", "manuel", "a").unwrap();
        crate::applications::link(&conn, app, "code", "gitlab:12", "manuel", "a").unwrap();
        let graph = crate::context::Graph::load(&conn).unwrap();
        let members = graph.application_members(app);
        let mut seen = Vec::new();
        crate::context::walk(&members.roots, &mut |m| seen.push((m.key.clone(), m.mark())));
        for expected in [
            ("gitlab:12".to_owned(), "direct"),
            ("portal/front".to_owned(), "direct"),
            ("portal/api".to_owned(), "relevé"),
            ("ecs:prod/service:portal-front/web".to_owned(), "relevé"),
            ("ecs:prod/service:portal-api/api".to_owned(), "relevé"),
            (container.clone(), "relevé"),
            (format!("ssh:{machine}"), "relevé"),
        ] {
            assert!(seen.contains(&expected), "{expected:?} absent de {seen:?}");
        }
    }
}
