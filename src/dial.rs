//! Outbound dial policy (via `mesosphere`), DNS-pinned TCP/TLS dialing, and bounded
//! HTTP/1.1 keep-alive connection pooling.
//!
//! Replaces `backend/aegiscommand/core/egress_policy.py`, `model_providers.dial_policy`,
//! and `http_client.PolicyEnforcingTransport`.

use std::collections::HashMap;
use std::fmt;
use std::io::{self, BufReader, Read, Write};
use std::net::{IpAddr, Shutdown, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use mesosphere::{
    EgressDenied, EgressPolicy, InternalAllow, PolicyMode, check_url, parse_internal_allow, resolve_and_check,
};
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, StreamOwned};

use crate::config::{INTERNAL_ALLOW_ENV, LogLevel, MAX_UPSTREAMS, log_line};
use crate::http::{DeadlineReader, MAX_HEADER_LINE_BYTES, ParsedUrl, read_line_bounded};

/// Matches `mesosphere`'s default `dns_pin_ttl_seconds = 30` so pooled sockets never outlive DNS pins.
const POOL_MAX_IDLE_AGE: Duration = Duration::from_secs(30);
const POOL_MAX_CONNS_PER_KEY: usize = 8;

/// Reads `MODEL_GATEWAY_INTERNAL_ALLOW` (defaults to empty — no internal endpoints granted).
#[must_use]
pub fn internal_allow_from_env() -> Vec<InternalAllow> {
    let raw = std::env::var(INTERNAL_ALLOW_ENV).unwrap_or_default();
    parse_internal_allow(&raw)
}

/// Checks whether the deployment grants this exact endpoint's `host:port`.
#[must_use]
pub fn internal_grant(base_url: &str, grants: &[InternalAllow]) -> bool {
    let Ok(parsed) = ParsedUrl::parse(base_url) else {
        return false;
    };
    grants.iter().any(|entry| entry.host == parsed.host && entry.port == parsed.port)
}

/// Builds the narrowest `mesosphere::EgressPolicy` for one provider or third-party gateway base URL.
pub fn dial_policy(base_url: &str, is_internal: bool, grants: &[InternalAllow]) -> Result<EgressPolicy, String> {
    let parsed = ParsedUrl::parse(base_url)?;
    let mut allowed_cidrs = Vec::new();
    let mut denied_cidrs = Vec::new();
    if is_internal {
        for entry in grants {
            if entry.host == parsed.host && entry.port == parsed.port {
                allowed_cidrs.extend(entry.cidrs.iter().cloned());
            }
        }
        denied_cidrs.push("0.0.0.0/0".to_owned());
        denied_cidrs.push("::/0".to_owned());
    }
    Ok(EgressPolicy {
        mode: PolicyMode::Allowlist,
        allowed_domains: vec![parsed.host],
        allowed_cidrs,
        denied_cidrs,
        allowed_schemes: vec![parsed.scheme],
        allowed_ports: vec![parsed.port],
        block_private_ips: !is_internal,
        ..EgressPolicy::default()
    })
}

/// Builds upstream provider auth headers matching `model_providers.upstream_auth_headers`.
#[must_use]
pub fn upstream_auth_headers(
    auth_scheme: &str,
    auth_header_name: Option<&str>,
    secret: Option<&str>,
) -> Vec<(String, String)> {
    let Some(secret) = secret.filter(|s| !s.is_empty()) else {
        return Vec::new();
    };
    match auth_scheme {
        "bearer" => vec![("authorization".to_owned(), format!("Bearer {secret}"))],
        "x_api_key" => vec![("x-api-key".to_owned(), secret.to_owned())],
        "header" => match auth_header_name.filter(|s| !s.is_empty()) {
            Some(name) => vec![(name.to_ascii_lowercase(), secret.to_owned())],
            None => Vec::new(),
        },
        _ => Vec::new(),
    }
}

/// IPv4 addresses first, then IPv6, preserving resolver order within each family.
#[must_use]
pub fn connect_order(ips: Vec<IpAddr>) -> Vec<IpAddr> {
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    for ip in ips {
        if ip.is_ipv4() {
            v4.push(ip);
        } else {
            v6.push(ip);
        }
    }
    v4.extend(v6);
    v4
}

#[derive(Debug)]
pub enum DialError {
    EgressDenied(EgressDenied),
    Connect(String),
    Tls(String),
    Proxy(String),
    InvalidUrl(String),
}

impl fmt::Display for DialError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EgressDenied(e) => write!(f, "egress denied: {e}"),
            Self::Connect(m) => write!(f, "connect failed: {m}"),
            Self::Tls(m) => write!(f, "TLS handshake failed: {m}"),
            Self::Proxy(m) => write!(f, "upstream proxy error: {m}"),
            Self::InvalidUrl(m) => write!(f, "invalid URL: {m}"),
        }
    }
}

impl std::error::Error for DialError {}

/// An established outbound TCP or TLS stream.
pub enum DialStream {
    Plain(TcpStream),
    Tls(Box<StreamOwned<ClientConnection, TcpStream>>),
}

impl fmt::Debug for DialStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Plain(_) => f.write_str("DialStream::Plain(..)"),
            Self::Tls(_) => f.write_str("DialStream::Tls(..)"),
        }
    }
}

impl DialStream {
    pub fn set_read_timeout(&self, dur: Option<Duration>) -> io::Result<()> {
        match self {
            Self::Plain(s) => s.set_read_timeout(dur),
            Self::Tls(s) => s.get_ref().set_read_timeout(dur),
        }
    }

    pub fn set_write_timeout(&self, dur: Option<Duration>) -> io::Result<()> {
        match self {
            Self::Plain(s) => s.set_write_timeout(dur),
            Self::Tls(s) => s.get_ref().set_write_timeout(dur),
        }
    }

    pub fn shutdown(&self) {
        let tcp = match self {
            Self::Plain(s) => s,
            Self::Tls(s) => s.get_ref(),
        };
        let _ = tcp.shutdown(Shutdown::Both);
    }
}

impl Read for DialStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Plain(s) => s.read(buf),
            Self::Tls(s) => s.read(buf),
        }
    }
}

impl Write for DialStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Self::Plain(s) => s.write(buf),
            Self::Tls(s) => s.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Plain(s) => s.flush(),
            Self::Tls(s) => s.flush(),
        }
    }
}

/// Policy-keyed LRU-bounded idle TCP/TLS keep-alive pool.
/// Key includes every dial policy axis (`scheme`, `host`, `port`, `allowed_cidrs`, `is_internal`, `proxy_url`)
/// so a policy or grant change can never reuse a socket from another policy scope.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PoolKey {
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub allowed_cidrs: Vec<String>,
    pub is_internal: bool,
    pub proxy_url: Option<String>,
}

#[derive(Debug)]
struct IdleEntry {
    stream: DialStream,
    use_full_uri: bool,
    returned_at: Instant,
}

#[derive(Debug)]
struct PoolBucket {
    conns: Vec<IdleEntry>,
    last_touch: Instant,
}

#[derive(Debug, Default)]
pub struct DialPool {
    buckets: Mutex<HashMap<PoolKey, PoolBucket>>,
}

impl DialPool {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn take(&self, key: &PoolKey) -> Option<(DialStream, bool)> {
        let now = Instant::now();
        let mut guard = self.buckets.lock().ok()?;
        let bucket = guard.get_mut(key)?;
        bucket.last_touch = now;
        while let Some(entry) = bucket.conns.pop() {
            if now.saturating_duration_since(entry.returned_at) <= POOL_MAX_IDLE_AGE {
                return Some((entry.stream, entry.use_full_uri));
            }
            entry.stream.shutdown();
        }
        None
    }

    pub fn put(&self, key: PoolKey, stream: DialStream, use_full_uri: bool) {
        let now = Instant::now();
        let Ok(mut guard) = self.buckets.lock() else {
            stream.shutdown();
            return;
        };
        if !guard.contains_key(&key) && guard.len() >= MAX_UPSTREAMS {
            // Evict least-recently-touched bucket.
            if let Some(oldest_key) = guard.iter().min_by_key(|(_, b)| b.last_touch).map(|(k, _)| k.clone())
                && let Some(evicted) = guard.remove(&oldest_key)
            {
                for entry in evicted.conns {
                    entry.stream.shutdown();
                }
            }
        }
        let bucket = guard.entry(key).or_insert_with(|| PoolBucket { conns: Vec::new(), last_touch: now });
        bucket.last_touch = now;
        // Prune expired idle sockets before inserting.
        bucket.conns.retain(|e| now.saturating_duration_since(e.returned_at) <= POOL_MAX_IDLE_AGE);
        if bucket.conns.len() < POOL_MAX_CONNS_PER_KEY {
            bucket.conns.push(IdleEntry { stream, use_full_uri, returned_at: now });
        } else {
            stream.shutdown();
        }
    }
}

/// Policy-enforcing DNS-pinned dialer matching `PolicyEnforcingTransport` in `http_client.py`.
pub fn dial_pinned(
    policy: &EgressPolicy,
    url: &str,
    connect_timeout: Duration,
    proxy_url: Option<&str>,
    tls_config: &Arc<ClientConfig>,
) -> Result<(DialStream, bool), DialError> {
    dial_pinned_with_resolver(policy, url, connect_timeout, proxy_url, tls_config, |host, port| {
        (host, port).to_socket_addrs().map(|it| it.map(|sa| sa.ip().to_string()).collect()).unwrap_or_default()
    })
}

/// Policy-enforcing DNS-pinned dialer with an injectable resolver (used for deterministic proxy/DNS-pinning tests).
#[allow(clippy::too_many_lines)]
pub fn dial_pinned_with_resolver<F>(
    policy: &EgressPolicy,
    url: &str,
    connect_timeout: Duration,
    proxy_url: Option<&str>,
    tls_config: &Arc<ClientConfig>,
    resolver: F,
) -> Result<(DialStream, bool), DialError>
where
    F: Fn(&str, u16) -> Vec<String>,
{
    let target = check_url(policy, url).map_err(DialError::EgressDenied)?;
    let is_https = target.scheme == "https";

    if proxy_url.is_some() && !policy.block_private_ips {
        return Err(DialError::Proxy("internal routes may not use an upstream proxy".to_owned()));
    }

    let port = target.port;
    let ordered: Vec<IpAddr> = if target.is_ip_literal {
        let ip: IpAddr =
            target.host.parse().map_err(|_| DialError::InvalidUrl(format!("invalid IP literal '{}'", target.host)))?;
        vec![ip]
    } else {
        let raw_ips = resolve_and_check(policy, &target.host, port, |host| resolver(host, port))
            .map_err(DialError::EgressDenied)?;
        let ips: Vec<IpAddr> = raw_ips.iter().filter_map(|s| s.parse::<IpAddr>().ok()).collect();
        connect_order(ips)
    };
    if ordered.is_empty() {
        return Err(DialError::Connect("no vetted addresses reachable".to_owned()));
    }

    if let Some(proxy_raw) = proxy_url {
        let proxy = ParsedUrl::parse(proxy_raw).map_err(DialError::Proxy)?;
        if proxy.scheme != "http" {
            return Err(DialError::Proxy("only http:// upstream proxies are supported".to_owned()));
        }
        let deadline = Instant::now().checked_add(connect_timeout).unwrap_or_else(Instant::now);
        let mut first_proxy_err: Option<String> = None;
        let mut tls_err: Option<String> = None;

        for ip in ordered {
            let tcp = match connect_host(&proxy.host, proxy.port, deadline) {
                Ok(s) => s,
                Err(msg) => return Err(DialError::Proxy(msg)),
            };
            let ip_str = ip.to_string();
            match http_connect_tunnel(tcp, &ip_str, target.port, proxy.userinfo.as_deref(), deadline) {
                Ok(tunneled) => {
                    if !is_https {
                        return Ok((DialStream::Plain(tunneled), false));
                    }
                    match wrap_tls(tunneled, &target.host, tls_config) {
                        Ok(stream) => return Ok((stream, false)),
                        Err(DialError::Tls(msg)) => {
                            if tls_err.is_none() {
                                tls_err = Some(msg);
                            }
                            log_line(
                                LogLevel::Info,
                                &format!("TLS via proxy to {} ({ip}) failed; trying next address", target.host),
                            );
                        }
                        Err(other) => return Err(other),
                    }
                }
                Err(DialError::Proxy(msg)) => {
                    if first_proxy_err.is_none() {
                        first_proxy_err = Some(msg);
                    }
                    log_line(
                        LogLevel::Info,
                        &format!("proxy CONNECT to {} ({ip}) failed; trying next address", target.host),
                    );
                }
                Err(other) => return Err(other),
            }
        }
        if let Some(msg) = tls_err {
            return Err(DialError::Tls(msg));
        }
        return Err(DialError::Proxy(
            first_proxy_err.unwrap_or_else(|| "no vetted addresses reachable via proxy".to_owned()),
        ));
    }

    let mut first_connect_err: Option<String> = None;
    let mut tls_err: Option<String> = None;

    for ip in ordered {
        match connect_ip(ip, target.port, connect_timeout) {
            Ok(tcp) => {
                if !is_https {
                    return Ok((DialStream::Plain(tcp), false));
                }
                match wrap_tls(tcp, &target.host, tls_config) {
                    Ok(stream) => return Ok((stream, false)),
                    Err(DialError::Tls(msg)) => {
                        if tls_err.is_none() {
                            tls_err = Some(msg);
                        }
                        log_line(
                            LogLevel::Info,
                            &format!("TLS connect to {} via {ip} failed; trying next address", target.host),
                        );
                    }
                    Err(other) => return Err(other),
                }
            }
            Err(msg) => {
                if first_connect_err.is_none() {
                    first_connect_err = Some(msg);
                }
                log_line(LogLevel::Info, &format!("connect to {} via {ip} failed; trying next address", target.host));
            }
        }
    }

    if let Some(msg) = tls_err {
        return Err(DialError::Tls(msg));
    }
    Err(DialError::Connect(first_connect_err.unwrap_or_else(|| "no vetted addresses reachable".to_owned())))
}

/// Unpinned dialer exclusively for the internal platform control-plane URL (`HELIOSPHERE_API_URL` / `AEGIS_API_URL`).
pub fn dial_platform(
    url: &ParsedUrl,
    connect_timeout: Duration,
    tls_config: &Arc<ClientConfig>,
) -> Result<DialStream, DialError> {
    let deadline = Instant::now().checked_add(connect_timeout).unwrap_or_else(Instant::now);
    let tcp = connect_host(&url.host, url.port, deadline).map_err(DialError::Connect)?;
    if url.scheme == "https" { wrap_tls(tcp, &url.host, tls_config) } else { Ok(DialStream::Plain(tcp)) }
}

fn connect_ip(ip: IpAddr, port: u16, timeout: Duration) -> Result<TcpStream, String> {
    let addr = SocketAddr::new(ip, port);
    let stream = TcpStream::connect_timeout(&addr, timeout).map_err(|e| format!("{addr}: {e}"))?;
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));
    Ok(stream)
}

fn connect_host(host: &str, port: u16, deadline: Instant) -> Result<TcpStream, String> {
    let addrs: Vec<SocketAddr> =
        (host, port).to_socket_addrs().map_err(|e| format!("DNS resolution failed for {host}: {e}"))?.collect();
    let ips = connect_order(addrs.into_iter().map(|sa| sa.ip()).collect());
    let mut last_err = None;
    for ip in ips {
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            return Err(format!("connect deadline exceeded for {host}:{port}"));
        };
        if remaining.is_zero() {
            return Err(format!("connect deadline exceeded for {host}:{port}"));
        }
        match connect_ip(ip, port, remaining) {
            Ok(stream) => return Ok(stream),
            Err(e) => last_err = Some(e),
        }
    }
    Err(last_err.unwrap_or_else(|| format!("no addresses resolved for {host}:{port}")))
}

fn wrap_tls(tcp: TcpStream, host: &str, tls_config: &Arc<ClientConfig>) -> Result<DialStream, DialError> {
    let server_name = ServerName::try_from(host.to_owned())
        .map_err(|_| DialError::Tls(format!("invalid TLS server name '{host}'")))?;
    let conn = ClientConnection::new(Arc::clone(tls_config), server_name)
        .map_err(|e| DialError::Tls(format!("TLS client init failed: {e}")))?;
    let mut stream = StreamOwned::new(conn, tcp);
    while stream.conn.is_handshaking() {
        stream.conn.complete_io(&mut stream.sock).map_err(|e| DialError::Tls(format!("handshake error: {e}")))?;
    }
    Ok(DialStream::Tls(Box::new(stream)))
}

fn http_connect_tunnel(
    mut tcp: TcpStream,
    host: &str,
    port: u16,
    proxy_userinfo: Option<&str>,
    deadline: Instant,
) -> Result<TcpStream, DialError> {
    let authority = if host.contains(':') { format!("[{host}]:{port}") } else { format!("{host}:{port}") };
    let mut req = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n");
    if let Some(userinfo) = proxy_userinfo
        && !userinfo.is_empty()
    {
        let encoded = base64_std_encode(userinfo.as_bytes());
        req.push_str("Proxy-Authorization: Basic ");
        req.push_str(&encoded);
        req.push_str("\r\n");
    }
    req.push_str("\r\n");
    let remaining = deadline.checked_duration_since(Instant::now()).unwrap_or(Duration::from_millis(1));
    let _ = tcp.set_write_timeout(Some(remaining));
    tcp.write_all(req.as_bytes()).map_err(|e| DialError::Proxy(format!("CONNECT write failed: {e}")))?;
    tcp.flush().map_err(|e| DialError::Proxy(format!("CONNECT flush failed: {e}")))?;

    let read_clone = tcp.try_clone().map_err(|e| DialError::Proxy(format!("CONNECT socket clone failed: {e}")))?;
    let read_rem = deadline.checked_duration_since(Instant::now()).unwrap_or(Duration::from_millis(1));
    let mut reader = BufReader::new(DeadlineReader::new(read_clone, read_rem));
    let status_line = read_line_bounded(&mut reader, MAX_HEADER_LINE_BYTES)
        .map_err(|e| DialError::Proxy(format!("CONNECT status read failed: {e:?}")))?
        .ok_or_else(|| DialError::Proxy("proxy closed connection before CONNECT status".to_owned()))?;
    let status = status_line.split_whitespace().nth(1).and_then(|s| s.parse::<u16>().ok()).unwrap_or(0);
    if !(200..300).contains(&status) {
        return Err(DialError::Proxy(format!("CONNECT rejected with HTTP {status}")));
    }
    for _ in 0..128 {
        let Some(line) = read_line_bounded(&mut reader, MAX_HEADER_LINE_BYTES)
            .map_err(|e| DialError::Proxy(format!("CONNECT header read failed: {e:?}")))?
        else {
            return Err(DialError::Proxy("proxy closed connection mid-headers".to_owned()));
        };
        if line.is_empty() {
            break;
        }
    }
    Ok(tcp)
}

const B64_STD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn base64_std_encode(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3).saturating_mul(4));
    let mut i = 0usize;
    while i < input.len() {
        let b0 = input.get(i).copied().unwrap_or(0);
        let b1 = input.get(i.saturating_add(1)).copied();
        let b2 = input.get(i.saturating_add(2)).copied();
        let n = (u32::from(b0) << 16) | (u32::from(b1.unwrap_or(0)) << 8) | u32::from(b2.unwrap_or(0));
        out.push(char::from(B64_STD.get(usize::try_from((n >> 18) & 0x3F).unwrap_or(0)).copied().unwrap_or(b'A')));
        out.push(char::from(B64_STD.get(usize::try_from((n >> 12) & 0x3F).unwrap_or(0)).copied().unwrap_or(b'A')));
        out.push(if b1.is_some() {
            char::from(B64_STD.get(usize::try_from((n >> 6) & 0x3F).unwrap_or(0)).copied().unwrap_or(b'A'))
        } else {
            '='
        });
        out.push(if b2.is_some() {
            char::from(B64_STD.get(usize::try_from(n & 0x3F).unwrap_or(0)).copied().unwrap_or(b'A'))
        } else {
            '='
        });
        i = i.saturating_add(3);
    }
    out
}
