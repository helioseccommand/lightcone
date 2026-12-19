//! Outbound TLS configuration: additive `AGENT_CA_BUNDLE` trust + `TLS_VERIFY_MODE`.
//!
//! Mirrors `backend/aegiscommand/services/agent_runtime/ca_bundle.py`.

use std::fs::File;
use std::io::BufReader;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::SystemTime;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, Error as TlsError, RootCertStore, SignatureScheme};

use crate::config::{LogLevel, TargetEnvironment, log_line};

pub const TLS_VERIFY_STRICT: &str = "strict";
pub const TLS_VERIFY_RELAXED: &str = "relaxed";
pub const TLS_VERIFY_OFF: &str = "off";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsVerifyMode {
    Strict,
    Relaxed,
    Off,
}

static WARNED_BAD_MODE: AtomicBool = AtomicBool::new(false);
static WARNED_RELAXED: AtomicBool = AtomicBool::new(false);
static WARNED_OFF: AtomicBool = AtomicBool::new(false);
static WARNED_MISSING_CA: AtomicBool = AtomicBool::new(false);

impl TlsVerifyMode {
    #[must_use]
    pub fn from_env() -> Self {
        let raw = std::env::var("TLS_VERIFY_MODE").unwrap_or_else(|_| TLS_VERIFY_STRICT.to_owned());
        Self::parse(&raw)
    }

    #[must_use]
    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "" | TLS_VERIFY_STRICT => Self::Strict,
            TLS_VERIFY_RELAXED => Self::Relaxed,
            TLS_VERIFY_OFF => Self::Off,
            other => {
                if !WARNED_BAD_MODE.swap(true, Ordering::Relaxed) {
                    log_line(
                        LogLevel::Warn,
                        &format!("TLS_VERIFY_MODE={other:?} is not one of strict, relaxed, off; verifying strictly."),
                    );
                }
                Self::Strict
            }
        }
    }

    fn announce(self) {
        match self {
            Self::Strict => {}
            Self::Relaxed => {
                if !WARNED_RELAXED.swap(true, Ordering::Relaxed) {
                    log_line(
                        LogLevel::Warn,
                        "TLS_VERIFY_MODE=relaxed: outbound certificate chains and hostnames are still verified.",
                    );
                }
            }
            Self::Off => {
                if !WARNED_OFF.swap(true, Ordering::Relaxed) {
                    let msg = "TLS_VERIFY_MODE=off: OUTBOUND TLS CERTIFICATES ARE NOT BEING VERIFIED.";
                    let env = TargetEnvironment::from_env().unwrap_or(TargetEnvironment::Dev);
                    if env.is_strict() {
                        log_line(LogLevel::Error, &format!("{msg} TARGET_ENVIRONMENT={}.", env.as_str()));
                    } else {
                        log_line(LogLevel::Warn, msg);
                    }
                }
            }
        }
    }
}

#[derive(Debug)]
struct NoCertificateVerification;

impl ServerCertVerifier for NoCertificateVerification {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        #[allow(deprecated)]
        rustls::crypto::ring::default_provider().signature_verification_algorithms.supported_schemes()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CacheKey {
    mode: TlsVerifyMode,
    bundle_path: Option<String>,
    bundle_mtime: Option<SystemTime>,
    bundle_len: u64,
}

#[derive(Debug, Default)]
pub struct TlsConfigCache {
    cached: Mutex<Option<(CacheKey, Arc<ClientConfig>)>>,
}

impl TlsConfigCache {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns a cached `rustls::ClientConfig` reflecting current `TLS_VERIFY_MODE` and `AGENT_CA_BUNDLE`.
    pub fn resolve(&self) -> Result<Arc<ClientConfig>, String> {
        let mode = TlsVerifyMode::from_env();
        let bundle_path = std::env::var("AGENT_CA_BUNDLE").ok().map(|s| s.trim().to_owned()).filter(|s| !s.is_empty());
        self.resolve_with(mode, bundle_path.as_deref())
    }

    pub fn resolve_with(&self, mode: TlsVerifyMode, bundle_path: Option<&str>) -> Result<Arc<ClientConfig>, String> {
        mode.announce();
        let (effective_path, mtime, len) = match bundle_path {
            Some(path) => match std::fs::metadata(path) {
                Ok(meta) if meta.is_file() => (Some(path.to_owned()), meta.modified().ok(), meta.len()),
                _ => {
                    if !WARNED_MISSING_CA.swap(true, Ordering::Relaxed) {
                        log_line(
                            LogLevel::Warn,
                            &format!(
                                "AGENT_CA_BUNDLE={path} is set but the file does not exist; falling back to public roots"
                            ),
                        );
                    }
                    (None, None, 0)
                }
            },
            None => (None, None, 0),
        };

        let key = CacheKey { mode, bundle_path: effective_path.clone(), bundle_mtime: mtime, bundle_len: len };
        if let Ok(guard) = self.cached.lock()
            && let Some((cached_key, cfg)) = guard.as_ref()
            && cached_key == &key
        {
            return Ok(Arc::clone(cfg));
        }

        let cfg = Arc::new(build_client_config(mode, effective_path.as_deref())?);
        if let Ok(mut guard) = self.cached.lock() {
            *guard = Some((key, Arc::clone(&cfg)));
        }
        Ok(cfg)
    }
}

pub fn build_client_config(mode: TlsVerifyMode, ca_bundle: Option<&str>) -> Result<ClientConfig, String> {
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("TLS protocol version init failed: {e}"))?;

    if mode == TlsVerifyMode::Off {
        return Ok(builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoCertificateVerification))
            .with_no_client_auth());
    }

    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

    if let Some(path) = ca_bundle {
        if let Err(err) = load_pem_certs_into(Path::new(path), &mut roots) {
            log_line(
                LogLevel::Warn,
                &format!("could not merge AGENT_CA_BUNDLE={path} with public roots ({err}); using public roots only"),
            );
        } else {
            log_line(LogLevel::Info, &format!("trusting custom CAs from {path} alongside public roots"));
        }
    }

    Ok(builder.with_root_certificates(roots).with_no_client_auth())
}

fn load_pem_certs_into(path: &Path, roots: &mut RootCertStore) -> Result<usize, String> {
    let file = File::open(path).map_err(|e| format!("open failed: {e}"))?;
    let mut reader = BufReader::new(file);
    let mut added = 0usize;
    for item in rustls_pemfile::certs(&mut reader) {
        let cert = item.map_err(|e| format!("PEM parse failed: {e}"))?;
        if roots.add(cert).is_ok() {
            added = added.saturating_add(1);
        }
    }
    if added == 0 {
        return Err("no valid PEM certificates found".to_owned());
    }
    Ok(added)
}
