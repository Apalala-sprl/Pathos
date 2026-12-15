//! Network discovery of private networks (spec 021), taken from Akamana's
//! scan: TCP connect sweep, then the name by reverse DNS, TLS certificate
//! or NetBIOS. Only private IPv4 ranges are swept, never Internet
//! addresses (Internet machines are declared by hand).

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Result, bail};

/// Ports probed: SSH, HTTP(S), SMB, RDP, WinRM.
pub const PORTS: &[u16] = &[22, 80, 443, 445, 3389, 5985];
/// Smallest prefix accepted (/20 = 4 096 addresses).
const MIN_PREFIX: u8 = 20;
const CONNECT_TIMEOUT: Duration = Duration::from_millis(800);
const PARALLEL: usize = 256;

pub fn is_private(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    o[0] == 10 || (o[0] == 172 && (16..=31).contains(&o[1])) || (o[0] == 192 && o[1] == 168)
}

/// `a.b.c.d/n`, private, /20 to /32; the server's own /24 when empty.
pub fn parse_range(text: &str) -> Result<(Ipv4Addr, u8)> {
    let text = text.trim();
    if text.is_empty() {
        return server_network().ok_or_else(|| anyhow::anyhow!("réseau du serveur introuvable : indiquez une plage"));
    }
    let (ip, prefix) = text.split_once('/').unwrap_or((text, "32"));
    let ip: Ipv4Addr = ip.trim().parse().map_err(|_| anyhow::anyhow!("adresse IPv4 invalide : {ip}"))?;
    let prefix: u8 = prefix.trim().parse().map_err(|_| anyhow::anyhow!("préfixe invalide"))?;
    if !(MIN_PREFIX..=32).contains(&prefix) {
        bail!("plage trop grande : /{MIN_PREFIX} au plus (4 096 adresses)");
    }
    let mask = if prefix == 0 { 0 } else { u32::MAX << (32 - prefix) };
    let network = Ipv4Addr::from(u32::from(ip) & mask);
    let last = Ipv4Addr::from(u32::from(network) | !mask);
    if !is_private(network) || !is_private(last) {
        bail!(
            "seuls les réseaux privés se balayent (10.x, 172.16-31.x, 192.168.x) ; une machine sur Internet s'ajoute à la main"
        );
    }
    Ok((network, prefix))
}

/// The /24 of the server's outbound interface (no packet is sent).
pub fn server_network() -> Option<(Ipv4Addr, u8)> {
    let sock = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.connect("10.255.255.255:9").ok()?;
    match sock.local_addr().ok()?.ip() {
        IpAddr::V4(v4) if is_private(v4) => Some((Ipv4Addr::from(u32::from(v4) & 0xFFFF_FF00), 24)),
        _ => None,
    }
}

/// Host addresses of a range (network and broadcast left out above /31).
pub fn hosts(network: Ipv4Addr, prefix: u8) -> Vec<Ipv4Addr> {
    let first = u32::from(network);
    let size = 1u64 << (32 - prefix);
    if size <= 2 {
        return (0..size as u32).map(|i| Ipv4Addr::from(first + i)).collect();
    }
    (1..size as u32 - 1).map(|i| Ipv4Addr::from(first + i)).collect()
}

#[derive(Clone, Debug)]
pub struct Found {
    pub ip: Ipv4Addr,
    pub ports: Vec<u16>,
    pub name: Option<String>,
}

/// Sweep a range: open ports per address, then a name for each live one.
pub async fn sweep(network: Ipv4Addr, prefix: u8) -> Vec<Found> {
    let limit = Arc::new(tokio::sync::Semaphore::new(PARALLEL));
    let mut tasks = Vec::new();
    for ip in hosts(network, prefix) {
        for &port in PORTS {
            let limit = limit.clone();
            tasks.push(tokio::spawn(async move {
                let _permit = limit.acquire_owned().await.ok()?;
                let open =
                    tokio::time::timeout(CONNECT_TIMEOUT, tokio::net::TcpStream::connect(SocketAddr::from((ip, port))))
                        .await
                        .is_ok_and(|r| r.is_ok());
                open.then_some((ip, port))
            }));
        }
    }
    let mut open: std::collections::BTreeMap<Ipv4Addr, Vec<u16>> = Default::default();
    for t in tasks {
        if let Ok(Some((ip, port))) = t.await {
            open.entry(ip).or_default().push(port);
        }
    }
    let mut out = Vec::new();
    for (ip, ports) in open {
        let tls_port = ports.iter().copied().find(|p| *p == 443);
        let name = guess_name(ip, tls_port).await;
        out.push(Found { ip, ports, name });
    }
    out
}

/// Reverse DNS, then the TLS certificate's name, then NetBIOS (Windows).
async fn guess_name(ip: Ipv4Addr, tls_port: Option<u16>) -> Option<String> {
    let rdns = tokio::task::spawn_blocking(move || dns_lookup::lookup_addr(&IpAddr::V4(ip)).ok()).await.ok().flatten();
    if let Some(h) =
        rdns.map(|h| h.trim().trim_end_matches('.').to_owned()).filter(|h| !h.is_empty() && h != &ip.to_string())
    {
        return Some(h);
    }
    if let Some(port) = tls_port
        && let Some(h) = tls_name(ip, port).await
    {
        return Some(h);
    }
    tokio::task::spawn_blocking(move || netbios_name(ip)).await.ok().flatten()
}

/// Accept any certificate: only its name is read, nothing is sent.
#[derive(Debug)]
struct ReadName;

impl rustls::client::danger::ServerCertVerifier for ReadName {
    fn verify_server_cert(
        &self,
        _: &rustls::pki_types::CertificateDer<'_>,
        _: &[rustls::pki_types::CertificateDer<'_>],
        _: &rustls::pki_types::ServerName<'_>,
        _: &[u8],
        _: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &rustls::pki_types::CertificateDer<'_>,
        _: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _: &[u8],
        _: &rustls::pki_types::CertificateDer<'_>,
        _: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::aws_lc_rs::default_provider().signature_verification_algorithms.supported_schemes()
    }
}

async fn tls_name(ip: Ipv4Addr, port: u16) -> Option<String> {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let config = rustls::ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(ReadName))
        .with_no_client_auth();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let tcp = tokio::time::timeout(Duration::from_millis(900), tokio::net::TcpStream::connect((ip, port)))
        .await
        .ok()?
        .ok()?;
    let server = rustls::pki_types::ServerName::IpAddress(IpAddr::V4(ip).into());
    let tls = tokio::time::timeout(Duration::from_millis(1500), connector.connect(server, tcp)).await.ok()?.ok()?;
    let der = tls.get_ref().1.peer_certificates()?.first()?.clone();
    let (_, cert) = x509_parser::parse_x509_certificate(der.as_ref()).ok()?;
    let cn = cert.subject().iter_common_name().next().and_then(|c| c.as_str().ok()).map(str::to_owned);
    if let Some(cn) = cn.filter(|c| !c.is_empty() && !c.contains('*')) {
        return Some(cn);
    }
    cert.subject_alternative_name().ok().flatten().and_then(|san| {
        san.value.general_names.iter().find_map(|n| match n {
            x509_parser::extensions::GeneralName::DNSName(d) if !d.contains('*') => Some((*d).to_owned()),
            _ => None,
        })
    })
}

/// NetBIOS node status (UDP 137): the unique workstation name.
fn netbios_name(ip: Ipv4Addr) -> Option<String> {
    let sock = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.set_read_timeout(Some(Duration::from_millis(700))).ok()?;
    let mut req: Vec<u8> = vec![0xA2, 0x48, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x20];
    req.extend_from_slice(b"CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
    req.extend_from_slice(&[0x00, 0x00, 0x21, 0x00, 0x01]);
    sock.send_to(&req, (ip, 137u16)).ok()?;
    let mut buf = [0u8; 1024];
    let (n, _) = sock.recv_from(&mut buf).ok()?;
    parse_netbios(&buf[..n])
}

fn parse_netbios(buf: &[u8]) -> Option<String> {
    // header (12) + name (34) + type, class, ttl, rdlength (10) = 56, then the name count.
    if buf.len() < 57 {
        return None;
    }
    let count = buf[56] as usize;
    let mut offset = 57;
    for _ in 0..count {
        if offset + 18 > buf.len() {
            break;
        }
        let suffix = buf[offset + 15];
        let flags = u16::from_be_bytes([buf[offset + 16], buf[offset + 17]]);
        if suffix == 0x00 && flags & 0x8000 == 0 {
            let name = String::from_utf8_lossy(&buf[offset..offset + 15]).trim().trim_matches('\u{0}').to_owned();
            if !name.is_empty() {
                return Some(name);
            }
        }
        offset += 18;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_bounded_private_ranges() {
        assert_eq!(parse_range("192.168.1.77/24").unwrap(), (Ipv4Addr::new(192, 168, 1, 0), 24));
        assert_eq!(parse_range("10.0.0.5").unwrap(), (Ipv4Addr::new(10, 0, 0, 5), 32));
        assert!(parse_range("8.8.8.0/24").is_err(), "Internet");
        assert!(parse_range("172.32.0.0/24").is_err(), "hors 172.16/12");
        assert!(parse_range("10.0.0.0/16").is_err(), "trop grande");
        assert!(parse_range("192.168.1.0/33").is_err());
        assert_eq!(hosts(Ipv4Addr::new(192, 168, 1, 0), 24).len(), 254);
        assert_eq!(hosts(Ipv4Addr::new(10, 0, 0, 5), 32), [Ipv4Addr::new(10, 0, 0, 5)]);
    }

    #[test]
    fn netbios_answer() {
        let mut buf = vec![0u8; 57];
        buf[56] = 2;
        let mut group = b"WORKGROUP      ".to_vec();
        group.extend_from_slice(&[0x00, 0x80, 0x00]);
        let mut host = b"SRV-COMPTA     ".to_vec();
        host.extend_from_slice(&[0x00, 0x04, 0x00]);
        buf.extend(group);
        buf.extend(host);
        assert_eq!(parse_netbios(&buf).as_deref(), Some("SRV-COMPTA"));
        assert_eq!(parse_netbios(&[0u8; 10]), None);
    }
}
