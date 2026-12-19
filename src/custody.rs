//! Custody of model-provider secrets: wire-compatible with Python `cryptography.fernet.Fernet`.
//!
//! Matches `backend/aegiscommand/core/gateway_custody.py`:
//! - Reads custody key from `MODEL_GATEWAY_SECRET_KEY_FILE` (falling back to
//!   `MODEL_GATEWAY_SECRET_KEY` only when the file env var is unset or empty).
//! - Enforces `len >= 32` (characters) and refuses if equal to `SECRET_KEY`.
//! - Derives 32 bytes via `PBKDF2-HMAC-SHA256` with salt `b"aegiscommand-model-gateway-custody-v1"`
//!   and `200_000` iterations: first 16 bytes = HMAC-SHA256 signing key, last 16 bytes = AES-128-CBC key.
//! - Fails closed with zero fallback.

use std::fmt;
use std::sync::Mutex;

use aes::Aes128;
use cbc::cipher::block_padding::Pkcs7;
use cbc::cipher::{BlockDecryptMut, BlockEncryptMut, KeyIvInit};
use hmac::{Hmac, Mac};
use pbkdf2::pbkdf2_hmac;
use sha2::Sha256;
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

use crate::config::epoch_secs_u64;

pub const CUSTODY_KEY_ENV: &str = "MODEL_GATEWAY_SECRET_KEY";
pub const CUSTODY_KEY_FILE_ENV: &str = "MODEL_GATEWAY_SECRET_KEY_FILE";
pub const MIN_KEY_LENGTH: usize = 32;
pub const CUSTODY_SALT: &[u8] = b"aegiscommand-model-gateway-custody-v1";
pub const CUSTODY_ITERATIONS: u32 = 200_000;

const FERNET_VERSION: u8 = 0x80;
/// 1 (version) + 8 (timestamp) + 16 (IV) + 16 (min 1 AES block) + 32 (HMAC-SHA256).
const FERNET_MIN_DECODED_LEN: usize = 73;
const FERNET_HMAC_LEN: usize = 32;
const FERNET_HEADER_LEN: usize = 25;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CustodyUnavailable {
    pub message: String,
}

impl CustodyUnavailable {
    #[must_use]
    pub fn new(message: impl Into<String>) -> Self {
        Self { message: message.into() }
    }
}

impl fmt::Display for CustodyUnavailable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for CustodyUnavailable {}

/// A derived Fernet key pair (16-byte HMAC-SHA256 signing key + 16-byte AES-128 encryption key).
#[derive(Clone)]
pub struct FernetKey {
    signing_key: [u8; 16],
    encryption_key: [u8; 16],
}

impl fmt::Debug for FernetKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FernetKey").finish_non_exhaustive()
    }
}

impl Drop for FernetKey {
    fn drop(&mut self) {
        self.signing_key.zeroize();
        self.encryption_key.zeroize();
    }
}

impl FernetKey {
    /// Derives a Fernet key from a validated custody passphrase using PBKDF2-HMAC-SHA256.
    pub fn from_custody_key(key: &str, secret_key_env: Option<&str>) -> Result<Self, CustodyUnavailable> {
        validate_custody_key(key, secret_key_env)?;
        let mut derived = [0u8; 32];
        pbkdf2_hmac::<Sha256>(key.as_bytes(), CUSTODY_SALT, CUSTODY_ITERATIONS, &mut derived);
        let mut signing_key = [0u8; 16];
        let mut encryption_key = [0u8; 16];
        if let (Some(s), Some(e)) = (derived.get(0..16), derived.get(16..32)) {
            signing_key.copy_from_slice(s);
            encryption_key.copy_from_slice(e);
        }
        derived.zeroize();
        Ok(Self { signing_key, encryption_key })
    }

    /// Decrypts a Python `cryptography.fernet.Fernet` token (no TTL expiration, matching `gateway_custody.py`).
    pub fn decrypt(&self, token: &str) -> Result<String, CustodyUnavailable> {
        let invalid =
            || CustodyUnavailable::new("a model-provider secret does not decrypt under the current custody key");
        let raw = base64url_decode(token.as_bytes()).ok_or_else(invalid)?;
        if raw.len() < FERNET_MIN_DECODED_LEN {
            return Err(invalid());
        }
        if raw.first().copied() != Some(FERNET_VERSION) {
            return Err(invalid());
        }
        let mac_offset = raw.len().checked_sub(FERNET_HMAC_LEN).ok_or_else(invalid)?;
        let signed_payload = raw.get(..mac_offset).ok_or_else(invalid)?;
        let provided_mac = raw.get(mac_offset..).ok_or_else(invalid)?;

        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&self.signing_key).map_err(|_| invalid())?;
        mac.update(signed_payload);
        let expected_mac = mac.finalize().into_bytes();
        if !bool::from(expected_mac.as_slice().ct_eq(provided_mac)) {
            return Err(invalid());
        }

        let iv = raw.get(9..FERNET_HEADER_LEN).ok_or_else(invalid)?;
        let ciphertext = raw.get(FERNET_HEADER_LEN..mac_offset).ok_or_else(invalid)?;
        if ciphertext.is_empty() || ciphertext.len() % 16 != 0 {
            return Err(invalid());
        }

        let mut buf = ciphertext.to_vec();
        let decryptor = cbc::Decryptor::<Aes128>::new_from_slices(&self.encryption_key, iv).map_err(|_| invalid())?;
        let plaintext = decryptor.decrypt_padded_mut::<Pkcs7>(&mut buf).map_err(|_| invalid())?;
        String::from_utf8(plaintext.to_vec()).map_err(|_| invalid())
    }

    /// Encrypts plaintext into a Fernet token compatible with Python's `cryptography.fernet.Fernet`.
    pub fn encrypt(&self, plaintext: &str) -> Result<String, CustodyUnavailable> {
        let mut iv = [0u8; 16];
        getrandom::getrandom(&mut iv)
            .map_err(|e| CustodyUnavailable::new(format!("OS randomness unavailable for Fernet IV: {e}")))?;
        self.encrypt_with_parts(plaintext.as_bytes(), epoch_secs_u64(), &iv)
    }

    /// Deterministic encryption helper for tests and wire-vector verification.
    pub fn encrypt_with_parts(
        &self,
        plaintext: &[u8],
        timestamp: u64,
        iv: &[u8; 16],
    ) -> Result<String, CustodyUnavailable> {
        let pt_len = plaintext.len();
        let pad_len = 16usize.saturating_sub(pt_len % 16);
        let ct_len = pt_len.checked_add(pad_len).ok_or_else(|| CustodyUnavailable::new("plaintext too large"))?;
        let mut buf = vec![0u8; ct_len];
        if let Some(dst) = buf.get_mut(..pt_len) {
            dst.copy_from_slice(plaintext);
        }
        let encryptor = cbc::Encryptor::<Aes128>::new_from_slices(&self.encryption_key, iv)
            .map_err(|_| CustodyUnavailable::new("AES-128-CBC init failed"))?;
        let ciphertext = encryptor
            .encrypt_padded_mut::<Pkcs7>(&mut buf, pt_len)
            .map_err(|_| CustodyUnavailable::new("AES-128-CBC padding failed"))?;

        let total_len = FERNET_HEADER_LEN
            .checked_add(ciphertext.len())
            .and_then(|n| n.checked_add(FERNET_HMAC_LEN))
            .ok_or_else(|| CustodyUnavailable::new("token size overflow"))?;
        let mut raw = Vec::with_capacity(total_len);
        raw.push(FERNET_VERSION);
        raw.extend_from_slice(&timestamp.to_be_bytes());
        raw.extend_from_slice(iv);
        raw.extend_from_slice(ciphertext);

        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&self.signing_key)
            .map_err(|_| CustodyUnavailable::new("HMAC init failed"))?;
        mac.update(&raw);
        let tag = mac.finalize().into_bytes();
        raw.extend_from_slice(&tag);
        Ok(base64url_encode(&raw))
    }
}

pub fn validate_custody_key(key: &str, secret_key_env: Option<&str>) -> Result<(), CustodyUnavailable> {
    if key.is_empty() {
        return Err(CustodyUnavailable::new(format!(
            "{CUSTODY_KEY_ENV} is not set: model-provider secrets cannot be stored or read"
        )));
    }
    if key.chars().count() < MIN_KEY_LENGTH {
        return Err(CustodyUnavailable::new(format!("{CUSTODY_KEY_ENV} must be at least {MIN_KEY_LENGTH} characters")));
    }
    if let Some(secret_key) = secret_key_env
        && !secret_key.is_empty()
        && key == secret_key
    {
        return Err(CustodyUnavailable::new(format!("{CUSTODY_KEY_ENV} must differ from SECRET_KEY")));
    }
    Ok(())
}

/// Abstract secret-custody provider so production reads env/file dynamically and tests inject keys cleanly.
pub trait CustodyProvider: Send + Sync {
    fn custody_available(&self) -> bool;
    fn decrypt_gateway_secret(&self, ciphertext: &str) -> Result<String, CustodyUnavailable>;
}

/// Production custody provider backed by `MODEL_GATEWAY_SECRET_KEY_FILE` / `MODEL_GATEWAY_SECRET_KEY`,
/// caching the PBKDF2-derived Fernet key keyed by raw source string (exact parity with `gateway_custody.py`).
#[derive(Default)]
pub struct EnvCustody {
    cache: Mutex<Option<(String, FernetKey)>>,
}

impl fmt::Debug for EnvCustody {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EnvCustody").finish_non_exhaustive()
    }
}

impl EnvCustody {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn read_key() -> Result<String, CustodyUnavailable> {
        let path = std::env::var(CUSTODY_KEY_FILE_ENV).unwrap_or_default();
        let trimmed_path = path.trim();
        if !trimmed_path.is_empty() {
            let content = std::fs::read_to_string(trimmed_path).map_err(|e| {
                CustodyUnavailable::new(format!("{CUSTODY_KEY_FILE_ENV} could not be read ({})", e.kind()))
            })?;
            return Ok(content.trim().to_owned());
        }
        Ok(std::env::var(CUSTODY_KEY_ENV).unwrap_or_default().trim().to_owned())
    }

    fn current_key() -> Result<String, CustodyUnavailable> {
        let key = Self::read_key()?;
        let secret_key = std::env::var("SECRET_KEY").ok();
        validate_custody_key(&key, secret_key.as_deref())?;
        Ok(key)
    }

    fn cipher(&self) -> Result<FernetKey, CustodyUnavailable> {
        let key = Self::current_key()?;
        if let Ok(guard) = self.cache.lock()
            && let Some((cached_src, cached_key)) = guard.as_ref()
            && cached_src == &key
        {
            return Ok(cached_key.clone());
        }
        let secret_key = std::env::var("SECRET_KEY").ok();
        let derived = FernetKey::from_custody_key(&key, secret_key.as_deref())?;
        if let Ok(mut guard) = self.cache.lock() {
            *guard = Some((key, derived.clone()));
        }
        Ok(derived)
    }
}

impl CustodyProvider for EnvCustody {
    fn custody_available(&self) -> bool {
        Self::current_key().is_ok()
    }

    fn decrypt_gateway_secret(&self, ciphertext: &str) -> Result<String, CustodyUnavailable> {
        self.cipher()?.decrypt(ciphertext)
    }
}

/// Static key custody provider for deterministic tests without mutating process env vars.
#[derive(Clone)]
pub struct StaticCustody {
    key: Option<FernetKey>,
}

impl fmt::Debug for StaticCustody {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StaticCustody").field("available", &self.key.is_some()).finish()
    }
}

impl StaticCustody {
    pub fn new(passphrase: &str) -> Result<Self, CustodyUnavailable> {
        Ok(Self { key: Some(FernetKey::from_custody_key(passphrase, None)?) })
    }

    #[must_use]
    pub const fn unavailable() -> Self {
        Self { key: None }
    }

    pub fn encrypt(&self, plaintext: &str) -> Result<String, CustodyUnavailable> {
        let key = self.key.as_ref().ok_or_else(|| CustodyUnavailable::new("custody unavailable"))?;
        key.encrypt(plaintext)
    }
}

impl CustodyProvider for StaticCustody {
    fn custody_available(&self) -> bool {
        self.key.is_some()
    }

    fn decrypt_gateway_secret(&self, ciphertext: &str) -> Result<String, CustodyUnavailable> {
        let key = self.key.as_ref().ok_or_else(|| CustodyUnavailable::new("custody unavailable"))?;
        key.decrypt(ciphertext)
    }
}

const B64URL_ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

#[must_use]
pub fn base64url_encode(input: &[u8]) -> String {
    let out_len = input.len().div_ceil(3).saturating_mul(4);
    let mut out = String::with_capacity(out_len);
    let mut i = 0usize;
    while i < input.len() {
        let b0 = input.get(i).copied().unwrap_or(0);
        let b1 = input.get(i.saturating_add(1)).copied();
        let b2 = input.get(i.saturating_add(2)).copied();

        let n = (u32::from(b0) << 16) | (u32::from(b1.unwrap_or(0)) << 8) | u32::from(b2.unwrap_or(0));
        let idx0 = usize::try_from((n >> 18) & 0x3F).unwrap_or(0);
        let idx1 = usize::try_from((n >> 12) & 0x3F).unwrap_or(0);
        let idx2 = usize::try_from((n >> 6) & 0x3F).unwrap_or(0);
        let idx3 = usize::try_from(n & 0x3F).unwrap_or(0);

        out.push(char::from(B64URL_ALPHABET.get(idx0).copied().unwrap_or(b'A')));
        out.push(char::from(B64URL_ALPHABET.get(idx1).copied().unwrap_or(b'A')));
        if b1.is_some() {
            out.push(char::from(B64URL_ALPHABET.get(idx2).copied().unwrap_or(b'A')));
        } else {
            out.push('=');
        }
        if b2.is_some() {
            out.push(char::from(B64URL_ALPHABET.get(idx3).copied().unwrap_or(b'A')));
        } else {
            out.push('=');
        }
        i = i.saturating_add(3);
    }
    out
}

/// Strict RFC 4648 URL-safe base64 decoder with required `=` padding (matching Python `cryptography.fernet`).
#[must_use]
pub fn base64url_decode(input: &[u8]) -> Option<Vec<u8>> {
    if input.is_empty() || !input.len().is_multiple_of(4) {
        return None;
    }
    let mut out = Vec::with_capacity(input.len().saturating_div(4).saturating_mul(3));
    let mut i = 0usize;
    while i < input.len() {
        let c0 = input.get(i).copied()?;
        let c1 = input.get(i.saturating_add(1)).copied()?;
        let c2 = input.get(i.saturating_add(2)).copied()?;
        let c3 = input.get(i.saturating_add(3)).copied()?;
        let is_last = i.saturating_add(4) == input.len();

        let v0 = b64url_val(c0)?;
        let v1 = b64url_val(c1)?;

        if c2 == b'=' {
            if c3 != b'=' || !is_last || (v1 & 0x0F) != 0 {
                return None;
            }
            out.push((v0 << 2) | (v1 >> 4));
        } else if c3 == b'=' {
            if !is_last {
                return None;
            }
            let v2 = b64url_val(c2)?;
            if (v2 & 0x03) != 0 {
                return None;
            }
            out.push((v0 << 2) | (v1 >> 4));
            out.push((v1 << 4) | (v2 >> 2));
        } else {
            let v2 = b64url_val(c2)?;
            let v3 = b64url_val(c3)?;
            out.push((v0 << 2) | (v1 >> 4));
            out.push((v1 << 4) | (v2 >> 2));
            out.push((v2 << 6) | v3);
        }
        i = i.saturating_add(4);
    }
    Some(out)
}

const fn b64url_val(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b.saturating_sub(b'A')),
        b'a'..=b'z' => Some(b.saturating_sub(b'a').saturating_add(26)),
        b'0'..=b'9' => Some(b.saturating_sub(b'0').saturating_add(52)),
        b'-' => Some(62),
        b'_' => Some(63),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_validation_rules() {
        assert!(validate_custody_key("", None).is_err());
        assert!(validate_custody_key("short-key", None).is_err());
        let good = "unit-test-custody-key-0123456789abcdef";
        assert!(validate_custody_key(good, None).is_ok());
        assert!(validate_custody_key(good, Some("other-secret-key")).is_ok());
        assert!(validate_custody_key(good, Some(good)).is_err());
    }

    #[test]
    fn roundtrip_and_tamper_rejection() {
        let key = FernetKey::from_custody_key("unit-test-custody-key-0123456789abcdef", None);
        assert!(key.is_ok());
        let Ok(key) = key else { return };
        let ct = key.encrypt("sk-provider-secret-0123456789");
        assert!(ct.is_ok());
        let Ok(ct) = ct else { return };
        assert_eq!(key.decrypt(&ct).as_deref(), Ok("sk-provider-secret-0123456789"));

        // Wrong key must fail closed.
        let other = FernetKey::from_custody_key("another-custody-key-0123456789abcdef!", None);
        assert!(other.is_ok());
        let Ok(other) = other else { return };
        assert!(other.decrypt(&ct).is_err());

        // Tampering with ciphertext must fail HMAC check.
        let mut raw = base64url_decode(ct.as_bytes()).unwrap_or_default();
        if let Some(byte) = raw.get_mut(30) {
            *byte ^= 0x01;
        }
        let tampered = base64url_encode(&raw);
        assert!(key.decrypt(&tampered).is_err());
    }
}
