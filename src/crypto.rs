//! Instance secret key, sealing of stored secrets, and random tokens.
//!
//! Secrets at rest (fallback STS keys, SSO tokens) are sealed with
//! XChaCha20-Poly1305 under a 256-bit key. The key comes from
//! `PATHOS_SECRET_KEY(_FILE)` when set; otherwise one is generated once into
//! `<data>/secret.key` (mode 0600). A canary sealed in `meta` detects a key
//! change at startup instead of failing later on a scan.

use std::path::Path;

use anyhow::{Context, Result, anyhow, bail};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use sha2::{Digest, Sha256};

pub(crate) const KEY_CHECK: &str = "pathos-key-check-v1";

#[derive(Clone)]
pub struct SecretBox {
    cipher: XChaCha20Poly1305,
}

pub fn random_bytes<const N: usize>() -> [u8; N] {
    let mut buf = [0u8; N];
    getrandom::getrandom(&mut buf).expect("source d'aléa du système indisponible");
    buf
}

/// URL-safe random token with `bytes` bytes of entropy.
pub fn random_token(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    getrandom::getrandom(&mut buf).expect("source d'aléa du système indisponible");
    URL_SAFE_NO_PAD.encode(buf)
}

pub fn sha256_hex(input: &str) -> String {
    let digest = Sha256::digest(input.as_bytes());
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

fn decode_key(text: &str) -> Result<[u8; 32]> {
    let text = text.trim();
    // 64 hex digits are also valid base64 (48 bytes): try hex first.
    let is_hex = text.len() == 64 && text.chars().all(|c| c.is_ascii_hexdigit());
    let bytes = is_hex
        .then(|| hex_decode(text))
        .flatten()
        .or_else(|| STANDARD.decode(text).ok())
        .or_else(|| URL_SAFE_NO_PAD.decode(text).ok())
        .ok_or_else(|| anyhow!("PATHOS_SECRET_KEY : base64 ou hex de 32 octets attendu"))?;
    bytes.try_into().map_err(|_| anyhow!("PATHOS_SECRET_KEY doit faire exactement 32 octets"))
}

fn hex_decode(text: &str) -> Option<Vec<u8>> {
    (0..text.len()).step_by(2).map(|i| u8::from_str_radix(text.get(i..i + 2)?, 16).ok()).collect()
}

impl SecretBox {
    pub fn from_key(key: [u8; 32]) -> Self {
        Self { cipher: XChaCha20Poly1305::new(&key.into()) }
    }

    /// Key from configuration, or the generated key file in `data_dir`.
    pub fn load(configured: Option<&str>, data_dir: &Path) -> Result<Self> {
        if let Some(text) = configured {
            return Ok(Self::from_key(decode_key(text)?));
        }
        let path = data_dir.join("secret.key");
        if path.exists() {
            let text = std::fs::read_to_string(&path).with_context(|| format!("lecture de {}", path.display()))?;
            return Ok(Self::from_key(decode_key(&text)?));
        }
        std::fs::create_dir_all(data_dir)?;
        let key: [u8; 32] = random_bytes();
        write_private(&path, &STANDARD.encode(key))?;
        tracing::warn!(
            path = %path.display(),
            "clé d'instance générée : sauvegardez-la avec la base, ou fournissez PATHOS_SECRET_KEY"
        );
        Ok(Self::from_key(key))
    }

    /// Seal `plaintext`; `context` binds the ciphertext to its purpose and
    /// to the current organisation.
    pub fn seal(&self, context: &str, plaintext: &[u8]) -> String {
        let context = crate::tenant::seal_context(context);
        let nonce_bytes: [u8; 24] = random_bytes();
        let nonce = XNonce::from_slice(&nonce_bytes);
        let sealed = self
            .cipher
            .encrypt(nonce, Payload { msg: plaintext, aad: context.as_bytes() })
            .expect("chiffrement XChaCha20-Poly1305");
        let mut out = nonce_bytes.to_vec();
        out.extend_from_slice(&sealed);
        STANDARD.encode(out)
    }

    pub fn open(&self, context: &str, sealed: &str) -> Result<Vec<u8>> {
        let bound = crate::tenant::seal_context(context);
        match self.open_raw(&bound, sealed) {
            // Secrets sealed before organisations existed belong to the default one.
            Err(_) if crate::tenant::current() == Some(crate::tenant::DEFAULT_ORG) => self.open_raw(context, sealed),
            other => other,
        }
    }

    fn open_raw(&self, context: &str, sealed: &str) -> Result<Vec<u8>> {
        let raw = STANDARD.decode(sealed).context("secret scellé illisible")?;
        if raw.len() < 24 + 16 {
            bail!("secret scellé tronqué");
        }
        let (nonce, body) = raw.split_at(24);
        self.cipher
            .decrypt(XNonce::from_slice(nonce), Payload { msg: body, aad: context.as_bytes() })
            .map_err(|_| anyhow!("secret illisible avec la clé d'instance actuelle"))
    }

    pub fn seal_json<T: serde::Serialize>(&self, context: &str, value: &T) -> Result<String> {
        Ok(self.seal(context, &serde_json::to_vec(value)?))
    }

    pub fn open_json<T: serde::de::DeserializeOwned>(&self, context: &str, sealed: &str) -> Result<T> {
        Ok(serde_json::from_slice(&self.open(context, sealed)?)?)
    }

    /// Store a canary on first use; refuse to start with a different key.
    pub fn verify_against(&self, conn: &crate::db::sql::Connection) -> Result<()> {
        use crate::db::sql::OptionalExtension;
        let stored: Option<String> =
            conn.query_row("SELECT value FROM instance_meta WHERE key = 'key_check'", [], |r| r.get(0)).optional()?;
        match stored {
            None => {
                conn.execute(
                    "INSERT INTO instance_meta (key, value) VALUES ('key_check', ?1)",
                    [self.seal(KEY_CHECK, KEY_CHECK.as_bytes())],
                )?;
                Ok(())
            }
            Some(sealed) => self.open(KEY_CHECK, &sealed).map(|_| ()).map_err(|_| {
                anyhow!(
                    "la clé d'instance ne correspond pas à cette base : \
                     restaurez secret.key ou le PATHOS_SECRET_KEY d'origine"
                )
            }),
        }
    }
}

#[cfg(unix)]
fn write_private(path: &Path, content: &str) -> Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .with_context(|| format!("création de {}", path.display()))?;
    file.write_all(content.as_bytes())?;
    Ok(())
}

#[cfg(not(unix))]
fn write_private(path: &Path, content: &str) -> Result<()> {
    std::fs::write(path, content).with_context(|| format!("création de {}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seal_roundtrip_and_context_binding() {
        let sb = SecretBox::from_key([7u8; 32]);
        let sealed = sb.seal("fallback", b"secret");
        assert_eq!(sb.open("fallback", &sealed).unwrap(), b"secret");
        assert!(sb.open("sso", &sealed).is_err(), "context must be bound");
        let other = SecretBox::from_key([8u8; 32]);
        assert!(other.open("fallback", &sealed).is_err());
    }

    #[test]
    fn nonces_differ() {
        let sb = SecretBox::from_key([1u8; 32]);
        assert_ne!(sb.seal("x", b"a"), sb.seal("x", b"a"));
    }

    #[test]
    fn decodes_base64_and_hex_keys() {
        let key = [3u8; 32];
        assert_eq!(decode_key(&STANDARD.encode(key)).unwrap(), key);
        let hex: String = key.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(decode_key(&hex).unwrap(), key);
        assert!(decode_key("trop court").is_err());
    }

    #[test]
    fn key_canary_detects_change() {
        let pool = crate::db::test_pool();
        let conn = pool.get().unwrap();
        SecretBox::from_key([1u8; 32]).verify_against(&conn).unwrap();
        SecretBox::from_key([1u8; 32]).verify_against(&conn).unwrap();
        assert!(SecretBox::from_key([2u8; 32]).verify_against(&conn).is_err());
    }
}
