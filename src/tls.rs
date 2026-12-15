//! Opt-in, per connection: talk to a server whose certificate cannot be verified (self-signed,
//! unknown private CA). Trusting the CA (`PATHOS_EXTRA_CA_FILE`) is always preferred: without
//! verification, anyone on the path can read the token sent to that server.

use std::sync::OnceLock;

static UNVERIFIED: OnceLock<reqwest::Client> = OnceLock::new();

/// Client that accepts any server certificate; same proxy, timeouts and user agent as the
/// verified one. Built on first use.
pub fn unverified() -> &'static reqwest::Client {
    UNVERIFIED.get_or_init(|| {
        crate::sonar::client_builder(None)
            .and_then(|b| Ok(b.danger_accept_invalid_certs(true).build()?))
            // Fails closed: a verifying client rather than none.
            .unwrap_or_else(|_| reqwest::Client::new())
    })
}

/// The client for a connection, by its setting.
pub fn client(verified: &reqwest::Client, insecure: bool) -> &reqwest::Client {
    if insecure { unverified() } else { verified }
}

/// True when a request failed on the server certificate.
pub fn is_certificate_error(err: &reqwest::Error) -> bool {
    let mut source: Option<&dyn std::error::Error> = Some(err);
    while let Some(e) = source {
        let text = e.to_string().to_ascii_lowercase();
        if text.contains("certificate") || text.contains("unknownissuer") || text.contains("invalid peer") {
            return true;
        }
        source = e.source();
    }
    false
}

/// Advice appended to a certificate failure.
pub const CERT_HINT: &str = "certificat du serveur non reconnu : ajoutez son autorité (PATHOS_EXTRA_CA_FILE), ou cochez « Ne pas vérifier le certificat » pour cette connexion";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn picks_the_client_by_setting() {
        let verified = crate::sonar::http_client(None).unwrap();
        assert!(std::ptr::eq(client(&verified, false), &verified));
        assert!(std::ptr::eq(client(&verified, true), unverified()));
    }
}
