//! SSH access to machines (spec 021), from Akamana's client, plus host key
//! pinning: the key seen at the first connection is kept, a different one
//! later refuses the connection. Commands only read (OS, packages,
//! containers, scanner report); their duration and output are bounded.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use russh::ChannelMsg;
use russh::client;

/// Largest output read from one command.
const MAX_OUTPUT: usize = 16 * 1024 * 1024;

/// New Ed25519 key pair: (OpenSSH private key, `authorized_keys` line).
pub fn generate_key(comment: &str) -> Result<(String, String)> {
    let mut key = ssh_key::PrivateKey::random(&mut rand_core::OsRng, ssh_key::Algorithm::Ed25519)?;
    key.set_comment(comment);
    let private = key.to_openssh(ssh_key::LineEnding::LF)?.to_string();
    Ok((private, key.public_key().to_openssh()?))
}

/// `authorized_keys` line of an imported OpenSSH private key.
pub fn public_of(private: &str) -> Result<String> {
    let key = ssh_key::PrivateKey::from_openssh(private.trim())
        .context("clé privée OpenSSH illisible (chiffrée ou d'un autre format ?)")?;
    Ok(key.public_key().to_openssh()?)
}

struct Pinning {
    expected: Option<String>,
    seen: Arc<Mutex<Option<String>>>,
}

#[async_trait::async_trait]
impl client::Handler for Pinning {
    type Error = russh::Error;

    async fn check_server_key(&mut self, key: &russh_keys::key::PublicKey) -> Result<bool, Self::Error> {
        let fingerprint = format!("SHA256:{}", key.fingerprint());
        let accept = self.expected.as_ref().is_none_or(|e| *e == fingerprint);
        *self.seen.lock().expect("seen") = Some(fingerprint);
        Ok(accept)
    }
}

pub struct Session {
    handle: client::Handle<Pinning>,
    /// Host key fingerprint seen (to pin at the first connection).
    pub host_key: String,
}

/// Connect and authenticate; `pinned` is the host key expected, if any.
pub async fn connect(
    address: &str,
    port: u16,
    username: &str,
    credential: &crate::machines::Credential,
    pinned: Option<&str>,
) -> Result<Session> {
    let seen = Arc::new(Mutex::new(None));
    let handler = Pinning { expected: pinned.map(str::to_owned), seen: seen.clone() };
    let config = Arc::new(client::Config { inactivity_timeout: Some(Duration::from_secs(120)), ..Default::default() });
    let connecting =
        tokio::time::timeout(Duration::from_secs(15), client::connect(config, (address, port), handler)).await;
    let mut handle = match connecting {
        Err(_) => bail!("délai de connexion SSH dépassé ({address}:{port})"),
        Ok(Err(err)) => {
            let fingerprint = seen.lock().expect("seen").clone();
            if let (Some(expected), Some(got)) = (pinned, fingerprint)
                && expected != got
            {
                bail!(
                    "clé d'hôte changée ({got} au lieu de {expected}) : connexion refusée ; si la machine a été réinstallée, oubliez la clé épinglée"
                );
            }
            return Err(anyhow::anyhow!("connexion SSH : {err}"));
        }
        Ok(Ok(h)) => h,
    };
    let host_key = seen.lock().expect("seen").clone().unwrap_or_default();
    let ok = match credential {
        crate::machines::Credential::Password(p) => handle.authenticate_password(username, p).await?,
        crate::machines::Credential::Key(pem) => {
            let key = russh_keys::decode_secret_key(pem, None).context("clé privée illisible")?;
            handle.authenticate_publickey(username, Arc::new(key)).await?
        }
    };
    if !ok {
        bail!("authentification SSH refusée pour {username}");
    }
    Ok(Session { handle, host_key })
}

impl Session {
    /// Run a read-only command: (exit code, output).
    pub async fn run(&self, command: &str, timeout: Duration) -> Result<(i32, String)> {
        let work = async {
            let mut channel = self.handle.channel_open_session().await?;
            channel.exec(true, command).await?;
            let mut out: Vec<u8> = Vec::new();
            let mut code = -1;
            while let Some(msg) = channel.wait().await {
                match msg {
                    ChannelMsg::Data { ref data } | ChannelMsg::ExtendedData { ref data, .. } => {
                        if out.len() + data.len() > MAX_OUTPUT {
                            bail!("sortie trop volumineuse");
                        }
                        out.extend_from_slice(data);
                    }
                    ChannelMsg::ExitStatus { exit_status } => code = exit_status as i32,
                    // exit-status may come after eof: wait for close (as in Akamana).
                    ChannelMsg::Close => break,
                    _ => {}
                }
            }
            Ok((code, String::from_utf8_lossy(&out).into_owned()))
        };
        tokio::time::timeout(timeout, work).await.map_err(|_| anyhow::anyhow!("commande trop longue : {command}"))?
    }

    pub async fn close(self) {
        let _ = self.handle.disconnect(russh::Disconnect::ByApplication, "", "fr").await;
    }
}

// ── Reading the outputs ──────────────────────────────────────────────────

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Os {
    pub family: String,
    pub id: String,
    pub name: String,
    pub version: String,
    pub codename: String,
}

/// `/etc/os-release` (Linux) or `ver` (Windows).
pub fn parse_os(os_release: &str, uname: &str) -> Os {
    if uname.contains("Windows") || os_release.contains("Microsoft Windows") {
        let version = uname
            .split("Version")
            .nth(1)
            .unwrap_or("")
            .trim_matches(|c: char| !c.is_ascii_digit() && c != '.')
            .to_owned();
        return Os {
            family: "windows".into(),
            id: "windows".into(),
            name: "Windows".into(),
            version,
            codename: String::new(),
        };
    }
    let mut os = Os { family: uname.split_whitespace().next().unwrap_or("").to_lowercase(), ..Default::default() };
    for line in os_release.lines() {
        let Some((k, v)) = line.split_once('=') else { continue };
        let v = v.trim().trim_matches('"').to_owned();
        match k.trim() {
            "ID" => os.id = v.to_lowercase(),
            "PRETTY_NAME" => os.name = v,
            "VERSION_ID" => os.version = v,
            "VERSION_CODENAME" => os.codename = v,
            _ => {}
        }
    }
    if os.family.is_empty() {
        os.family = "linux".into();
    }
    os
}

/// OSV ecosystem of the OS packages, when OSV knows the distribution.
pub fn ecosystem(os: &Os) -> Option<String> {
    let major_minor = |v: &str| v.split('.').take(2).collect::<Vec<_>>().join(".");
    let major = |v: &str| v.split('.').next().unwrap_or("").to_owned();
    match os.id.as_str() {
        "debian" if !os.version.is_empty() => Some(format!("Debian:{}", major(&os.version))),
        "ubuntu" if !os.version.is_empty() => Some(if os.name.contains("LTS") {
            format!("Ubuntu:{}:LTS", os.version)
        } else {
            format!("Ubuntu:{}", os.version)
        }),
        "alpine" if !os.version.is_empty() => Some(format!("Alpine:v{}", major_minor(&os.version))),
        "rocky" if !os.version.is_empty() => Some(format!("Rocky Linux:{}", major(&os.version))),
        "almalinux" if !os.version.is_empty() => Some(format!("AlmaLinux:{}", major(&os.version))),
        _ => None,
    }
}

/// Command listing the packages (source names where the distribution has them).
pub const PACKAGES: &str = "if command -v dpkg-query >/dev/null 2>&1; then echo dpkg; dpkg-query -W -f='${source:Package}\\t${source:Version}\\n' 2>/dev/null; \
elif command -v rpm >/dev/null 2>&1; then echo rpm; rpm -qa --qf '%{NAME}\\t%{VERSION}-%{RELEASE}\\n' 2>/dev/null; \
elif command -v apk >/dev/null 2>&1; then echo apk; apk list -I 2>/dev/null; fi";

/// (name, version) of the packages, deduplicated.
pub fn parse_packages(output: &str) -> Vec<(String, String)> {
    let mut lines = output.lines();
    let manager = lines.next().unwrap_or("").trim();
    let mut out: Vec<(String, String)> = Vec::new();
    for line in lines {
        let pair = match manager {
            "dpkg" | "rpm" => line.split_once('\t').map(|(n, v)| (n.trim().to_owned(), v.trim().to_owned())),
            // `openssl-3.1.4-r0 x86_64 {openssl} (Apache-2.0) [installed]`: origin and version.
            "apk" => {
                let token = line.split_whitespace().next().unwrap_or("");
                let origin = line.split('{').nth(1).and_then(|r| r.split('}').next());
                let version = token.rsplitn(3, '-').collect::<Vec<_>>();
                match (origin, version.as_slice()) {
                    (Some(o), [rel, ver, _]) if rel.starts_with('r') => Some((o.to_owned(), format!("{ver}-{rel}"))),
                    _ => None,
                }
            }
            _ => None,
        };
        if let Some((n, v)) = pair.filter(|(n, v)| !n.is_empty() && !v.is_empty())
            && !out.iter().any(|(on, ov)| *on == n && *ov == v)
        {
            out.push((n, v));
        }
    }
    out
}

/// A vulnerability read from a scanner report.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Vuln {
    pub id: String,
    pub package: String,
    pub version: String,
    pub severity: Option<String>,
    pub fixed: Option<String>,
    pub summary: Option<String>,
}

/// Trivy JSON report (`trivy rootfs --format json`).
pub fn parse_trivy(json: &str) -> Result<Vec<Vuln>> {
    let doc: serde_json::Value = serde_json::from_str(json).context("rapport Trivy illisible")?;
    let mut out = Vec::new();
    for result in doc.get("Results").and_then(|r| r.as_array()).into_iter().flatten() {
        for v in result.get("Vulnerabilities").and_then(|r| r.as_array()).into_iter().flatten() {
            let s = |k: &str| v.get(k).and_then(|x| x.as_str()).map(str::to_owned);
            if let (Some(id), Some(package)) = (s("VulnerabilityID"), s("PkgName")) {
                out.push(Vuln {
                    id,
                    package,
                    version: s("InstalledVersion").unwrap_or_default(),
                    severity: s("Severity"),
                    fixed: s("FixedVersion").filter(|f| !f.is_empty()),
                    summary: s("Title"),
                });
            }
        }
    }
    Ok(out)
}

/// `docker ps --format '{{.ID}}\t{{.Names}}\t{{.Image}}\t{{.State}}'`.
pub fn parse_containers(output: &str) -> Vec<(String, String, String, String)> {
    output
        .lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split('\t').collect();
            (f.len() == 4 && !f[0].is_empty())
                .then(|| (f[0].to_owned(), f[1].to_owned(), f[2].to_owned(), f[3].to_owned()))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Run by `.gitea/scripts/test-ssh.sh` (OpenSSH server); skipped otherwise.
    #[tokio::test]
    async fn against_a_real_server() {
        let Ok(target) = std::env::var("PATHOS_TEST_SSH") else { return };
        let (host, port) = target.split_once(':').unwrap();
        let port: u16 = port.parse().unwrap();
        let cred = crate::machines::Credential::Password("mot-de-passe-ssh".into());
        let first = connect(host, port, "pathos", &cred, None).await.unwrap();
        let pinned = first.host_key.clone();
        assert!(pinned.starts_with("SHA256:"), "{pinned}");
        let (_, release) = first.run("cat /etc/os-release", Duration::from_secs(20)).await.unwrap();
        let (_, uname) = first.run("uname -sr", Duration::from_secs(20)).await.unwrap();
        let os = parse_os(&release, &uname);
        assert_eq!(os.id, "alpine");
        assert!(ecosystem(&os).unwrap().starts_with("Alpine:v"));
        let (_, listed) = first.run(PACKAGES, Duration::from_secs(60)).await.unwrap();
        let packages = parse_packages(&listed);
        assert!(packages.iter().any(|(n, _)| n == "openssh"), "{} paquets", packages.len());
        first.close().await;
        // Same key: accepted; another one: refused.
        connect(host, port, "pathos", &cred, Some(&pinned)).await.unwrap().close().await;
        let err = connect(host, port, "pathos", &cred, Some("SHA256:autre")).await.err().unwrap();
        assert!(err.to_string().contains("clé d'hôte changée"), "{err}");
        let wrong = crate::machines::Credential::Password("mauvais".into());
        assert!(connect(host, port, "pathos", &wrong, Some(&pinned)).await.is_err());
    }

    #[test]
    fn keys() {
        let (private, public) = generate_key("pathos-test").unwrap();
        assert!(private.contains("OPENSSH PRIVATE KEY") && public.starts_with("ssh-ed25519 "));
        assert_eq!(public_of(&private).unwrap(), public);
        assert!(public_of("pas une clé").is_err());
    }

    #[test]
    fn os_and_ecosystems() {
        let debian = parse_os(
            "PRETTY_NAME=\"Debian GNU/Linux 12 (bookworm)\"\nID=debian\nVERSION_ID=\"12\"\nVERSION_CODENAME=bookworm\n",
            "Linux 6.1.0-18-amd64",
        );
        assert_eq!((debian.family.as_str(), debian.version.as_str()), ("linux", "12"));
        assert_eq!(ecosystem(&debian).as_deref(), Some("Debian:12"));
        let ubuntu = parse_os("PRETTY_NAME=\"Ubuntu 22.04.4 LTS\"\nID=ubuntu\nVERSION_ID=\"22.04\"\n", "Linux 5.15");
        assert_eq!(ecosystem(&ubuntu).as_deref(), Some("Ubuntu:22.04:LTS"));
        let alpine = parse_os("ID=alpine\nVERSION_ID=3.19.1\nPRETTY_NAME=\"Alpine Linux v3.19\"\n", "Linux 6.6");
        assert_eq!(ecosystem(&alpine).as_deref(), Some("Alpine:v3.19"));
        let win = parse_os("", "\r\nMicrosoft Windows [Version 10.0.20348.2340]\r\n");
        assert_eq!((win.family.as_str(), win.version.as_str()), ("windows", "10.0.20348.2340"));
        assert_eq!(ecosystem(&win), None);
    }

    #[test]
    fn packages_reports_containers() {
        let dpkg = "dpkg\nopenssl\t3.0.11-1~deb12u2\nopenssl\t3.0.11-1~deb12u2\nzlib\t1:1.2.13.dfsg-1\n";
        assert_eq!(
            parse_packages(dpkg),
            [("openssl".into(), "3.0.11-1~deb12u2".into()), ("zlib".into(), "1:1.2.13.dfsg-1".into())]
        );
        let apk = "apk\nopenssl-3.1.4-r0 x86_64 {openssl} (Apache-2.0) [installed]\nlibssl3-3.1.4-r0 x86_64 {openssl} (Apache-2.0) [installed]\n";
        assert_eq!(parse_packages(apk), [("openssl".into(), "3.1.4-r0".into())]);
        assert!(parse_packages("").is_empty());
        let trivy = r#"{"Results":[{"Vulnerabilities":[{"VulnerabilityID":"CVE-2024-1","PkgName":"openssl","InstalledVersion":"3.0.11","FixedVersion":"3.0.13","Severity":"HIGH","Title":"t"}]}]}"#;
        assert_eq!(parse_trivy(trivy).unwrap()[0].fixed.as_deref(), Some("3.0.13"));
        assert_eq!(
            parse_containers("abc\tweb\tnginx:1.25\trunning\n\n"),
            [("abc".into(), "web".into(), "nginx:1.25".into(), "running".into())]
        );
    }
}
