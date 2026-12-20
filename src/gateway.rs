//! Core model gateway engine: authentication, standing, grant caching, request policy,
//! budget reservation/renewal/settlement, guardrail classification, streaming relay,
//! caller abandonment handling, and stop retries.

use std::collections::{BTreeMap, HashMap};
use std::fmt::{self, Write as _};
use std::io::Write;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

use crate::config::{
    Config, HARD_MAX_BODY_BYTES, HOLD_SLACK_SECONDS, LATCH_GUARDRAIL, LogLevel, MARKER_BLOCKED, MARKER_BUDGET,
    MAX_RESPONSE_BYTES, MIN_OUTPUT_TOKENS, USER_AGENT, epoch_secs_f64, is_valid_run_uuid, log_line, new_request_id,
    parse_iso8601_epoch_secs,
};
use crate::custody::CustodyProvider;
use crate::dial::{
    DialError, DialPool, PoolKey, dial_pinned, dial_platform, dial_policy, internal_allow_from_env, internal_grant,
    upstream_auth_headers,
};
use crate::http::{
    BodyBudgetLease, ChunkEvent, ClientReadError, ClientResponseStream, DisconnectMonitor, HttpBodyError, HttpHead,
    NeverDisconnect, ParsedUrl, is_sendable_header_value, is_valid_header_name, is_valid_request_header_value,
    read_http_body_budgeted, write_client_request, write_http_response, write_stream_chunk, write_stream_end,
    write_stream_head,
};
use crate::model_stream::errors::{
    CODE_BLOCKED, CODE_BUDGET, CODE_DENIED, CODE_PROVIDER_AUTH, CODE_UNAVAILABLE, ErrorKind, render, stream_event,
};
use crate::model_stream::policy::{self, CacheWriteTier, Decision, MAX_DROPPED_KEY_CHARS};
use crate::model_stream::reframe;
use crate::model_stream::routes::{self, BLOCKED, FLAGGED, Route, Verdict};
use crate::model_stream::sse::{self, SseFramer};
use crate::model_stream::usage::{self, Reading, Usage};
use crate::model_stream::{Dialect, Operation};
use crate::redis::{RedisStore, ReserveParams, ReserveVerdict, SettleParams};
use crate::tls::TlsConfigCache;

const PASS_HEADERS: [&str; 7] = [
    "content-type",
    "request-id",
    "x-request-id",
    "retry-after",
    "retry-after-ms",
    "x-should-retry",
    "openai-processing-ms",
];
const PASS_PREFIXES: [&str; 2] = ["anthropic-ratelimit-", "x-ratelimit-"];
const BUFFERED_DISCONNECT_SLICE: Duration = Duration::from_millis(50);
const MAX_JSON_DEPTH: usize = 128;
const MAX_JSON_VALUES: usize = 200_000;
const MAX_EVENT_DROPPED_JSON_BYTES: usize = 4096;
const MAX_EVENT_TOOLS_JSON_BYTES: usize = 8192;

#[derive(Debug, Clone)]
pub struct Deny {
    pub kind: ErrorKind,
    pub message: String,
    pub code: Option<String>,
    pub reason: String,
    pub latch: Option<String>,
    pub retry_after: Option<u64>,
    pub extra: BTreeMap<String, String>,
    pub model: String,
}

pub type GatewayResult<T> = Result<T, Box<Deny>>;
type BufferedResponse = (u16, BTreeMap<String, String>, Vec<u8>);

enum ServeOutcome {
    Done,
    Abandoned,
    Denied(Box<Deny>),
}

impl Deny {
    #[must_use]
    pub fn boxed(self) -> Box<Self> {
        Box::new(self)
    }

    #[must_use]
    pub fn new(kind: ErrorKind, message: impl Into<String>, reason: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
            code: None,
            reason: reason.into(),
            latch: None,
            retry_after: None,
            extra: BTreeMap::new(),
            model: String::new(),
        }
    }

    #[must_use]
    pub fn with_code(mut self, code: impl Into<String>) -> Self {
        self.code = Some(code.into());
        self
    }

    #[must_use]
    pub fn with_latch(mut self, latch: impl Into<String>) -> Self {
        self.latch = Some(latch.into());
        self
    }

    #[must_use]
    pub const fn with_retry_after(mut self, secs: u64) -> Self {
        self.retry_after = Some(secs);
        self
    }

    #[must_use]
    pub fn with_extra(mut self, extra: BTreeMap<String, String>) -> Self {
        self.extra = extra;
        self
    }
}

// ---- Platform & Upstream abstractions ---------------------------------------------

#[derive(Debug, Clone)]
pub struct PlatformResponse {
    pub status: u16,
    pub body: Vec<u8>,
}

pub trait PlatformClient: Send + Sync {
    fn resolve_grant(&self, run_id: &str, token_sha256: &str) -> Result<PlatformResponse, String>;
}

pub struct HttpPlatformClient {
    base_url: String,
    token: String,
    timeout: Duration,
    tls: Arc<TlsConfigCache>,
    pool: DialPool,
}

impl fmt::Debug for HttpPlatformClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpPlatformClient")
            .field("base_url", &self.base_url)
            .field("token", &"[REDACTED]")
            .field("timeout", &self.timeout)
            .finish_non_exhaustive()
    }
}

impl HttpPlatformClient {
    #[must_use]
    pub fn new(base_url: &str, token: String, timeout: Duration, tls: Arc<TlsConfigCache>) -> Self {
        Self { base_url: base_url.trim_end_matches('/').to_owned(), token, timeout, tls, pool: DialPool::new() }
    }

    fn execute_once(
        &self,
        parsed: &ParsedUrl,
        pool_key: &PoolKey,
        headers: &BTreeMap<String, String>,
        payload: &[u8],
        reused: Option<crate::dial::DialStream>,
    ) -> Result<PlatformResponse, String> {
        let tls_cfg = self.tls.resolve()?;
        let mut stream = match reused {
            Some(s) => s,
            None => dial_platform(parsed, self.timeout, &tls_cfg).map_err(|e| e.to_string())?,
        };
        write_client_request(
            &mut stream,
            "POST",
            &parsed.path_and_query,
            &parsed.host_header(),
            headers,
            payload,
            true,
        )?;
        let mut resp = ClientResponseStream::read_head(stream, self.timeout, &NeverDisconnect)
            .map_err(|e| format!("platform response head error: {e:?}"))?;
        let mut body = Vec::new();
        let deadline = Instant::now().checked_add(self.timeout).unwrap_or_else(Instant::now);
        loop {
            let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
                return Err("platform response body timed out".to_owned());
            };
            match resp.next_chunk(rem) {
                Ok(ChunkEvent::Data(chunk)) => {
                    if body.len().saturating_add(chunk.len()) > 4 * 1024 * 1024 {
                        return Err("platform grant response too large".to_owned());
                    }
                    body.extend_from_slice(&chunk);
                }
                Ok(ChunkEvent::Eof) => break,
                Ok(ChunkEvent::TimedOut) => return Err("platform response timed out".to_owned()),
                Err(e) => return Err(format!("platform body read error: {e:?}")),
            }
        }
        let status = resp.status;
        if let Some(reusable) = resp.into_reusable_stream() {
            self.pool.put(pool_key.clone(), reusable, false);
        }
        Ok(PlatformResponse { status, body })
    }
}

impl PlatformClient for HttpPlatformClient {
    fn resolve_grant(&self, run_id: &str, token_sha256: &str) -> Result<PlatformResponse, String> {
        let full_url = format!("{}/autonomy/model-gateway/broker/resolve", self.base_url);
        let parsed = ParsedUrl::parse(&full_url)?;
        let payload = serde_json::to_vec(&json!({
            "run_id": run_id,
            "token_sha256": token_sha256,
        }))
        .map_err(|e| format!("failed to serialize resolve payload: {e}"))?;
        let mut headers = BTreeMap::new();
        headers.insert("content-type".to_owned(), "application/json".to_owned());
        headers.insert("accept".to_owned(), "application/json".to_owned());
        headers.insert("authorization".to_owned(), format!("Bearer {}", self.token));
        headers.insert("user-agent".to_owned(), USER_AGENT.to_owned());

        let pool_key = PoolKey {
            scheme: parsed.scheme.clone(),
            host: parsed.host.clone(),
            port: parsed.port,
            allowed_cidrs: Vec::new(),
            is_internal: true,
            proxy_url: None,
        };
        if let Some((pooled, _)) = self.pool.take(&pool_key)
            && let Ok(resp) = self.execute_once(&parsed, &pool_key, &headers, &payload, Some(pooled))
        {
            return Ok(resp);
        }
        self.execute_once(&parsed, &pool_key, &headers, &payload, None)
    }
}

#[derive(Clone)]
pub struct UpstreamRequest {
    pub route: Route,
    pub is_internal: bool,
    pub headers: BTreeMap<String, String>,
    pub payload: Vec<u8>,
    pub connect_timeout: Duration,
    pub first_byte_timeout: Duration,
}

impl fmt::Debug for UpstreamRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let redacted_headers: BTreeMap<&str, &str> = self
            .headers
            .iter()
            .map(|(k, v)| {
                let sensitive = matches!(k.as_str(), "authorization" | "x-api-key" | "proxy-authorization")
                    || k.contains("key")
                    || k.contains("token")
                    || k.contains("auth");
                (k.as_str(), if sensitive { "[REDACTED]" } else { v.as_str() })
            })
            .collect();
        f.debug_struct("UpstreamRequest")
            .field("route_url", &self.route.url)
            .field("is_internal", &self.is_internal)
            .field("headers", &redacted_headers)
            .field("payload_len", &self.payload.len())
            .field("connect_timeout", &self.connect_timeout)
            .field("first_byte_timeout", &self.first_byte_timeout)
            .finish()
    }
}

#[derive(Debug)]
pub enum UpstreamOpenError {
    InternalNotGranted,
    InvalidRoute(String),
    EgressDenied(String),
    Unreachable(String),
    Timeout(String),
    Protocol(String),
    Abandoned,
}

pub trait UpstreamResponse: Send {
    fn status(&self) -> u16;
    fn headers(&self) -> &BTreeMap<String, String>;
    fn next_chunk(&mut self, poll_timeout: Duration) -> Result<ChunkEvent, ClientReadError>;
    fn close(&mut self);
}

struct PooledUpstreamResponse {
    inner: Option<ClientResponseStream>,
    status: u16,
    headers: BTreeMap<String, String>,
    pool: Arc<DialPool>,
    pool_key: PoolKey,
    use_full_uri: bool,
}

impl PooledUpstreamResponse {
    fn new(stream: ClientResponseStream, pool: Arc<DialPool>, pool_key: PoolKey, use_full_uri: bool) -> Self {
        let status = stream.status;
        let headers = stream.headers.clone();
        Self { inner: Some(stream), status, headers, pool, pool_key, use_full_uri }
    }
}

impl UpstreamResponse for PooledUpstreamResponse {
    fn status(&self) -> u16 {
        self.status
    }

    fn headers(&self) -> &BTreeMap<String, String> {
        &self.headers
    }

    fn next_chunk(&mut self, poll_timeout: Duration) -> Result<ChunkEvent, ClientReadError> {
        match self.inner.as_mut() {
            Some(s) => s.next_chunk(poll_timeout),
            None => Ok(ChunkEvent::Eof),
        }
    }

    fn close(&mut self) {
        if let Some(stream) = self.inner.take()
            && let Some(reusable) = stream.into_reusable_stream()
        {
            self.pool.put(self.pool_key.clone(), reusable, self.use_full_uri);
        }
    }
}

impl Drop for PooledUpstreamResponse {
    fn drop(&mut self) {
        if let Some(stream) = self.inner.take() {
            stream.shutdown();
        }
    }
}

pub trait UpstreamTransport: Send + Sync {
    fn open(
        &self,
        req: &UpstreamRequest,
        disconnect: &dyn DisconnectMonitor,
    ) -> Result<Box<dyn UpstreamResponse>, UpstreamOpenError>;
}

#[derive(Debug)]
pub struct PinnedUpstreamTransport {
    upstream_proxy: Option<String>,
    tls: Arc<TlsConfigCache>,
    pool: Arc<DialPool>,
}

impl PinnedUpstreamTransport {
    #[must_use]
    pub fn new(upstream_proxy: Option<String>, tls: Arc<TlsConfigCache>) -> Self {
        Self { upstream_proxy, tls, pool: Arc::new(DialPool::new()) }
    }
}

impl UpstreamTransport for PinnedUpstreamTransport {
    fn open(
        &self,
        req: &UpstreamRequest,
        disconnect: &dyn DisconnectMonitor,
    ) -> Result<Box<dyn UpstreamResponse>, UpstreamOpenError> {
        for (k, v) in &req.headers {
            if !is_valid_header_name(k) || !is_valid_request_header_value(v) {
                return Err(UpstreamOpenError::InvalidRoute(format!("unsendable header '{k}'")));
            }
        }
        let parsed = ParsedUrl::parse(&req.route.url).map_err(UpstreamOpenError::InvalidRoute)?;

        let internal = req.is_internal && !req.route.guarded();
        let grants = internal_allow_from_env();
        if internal && !internal_grant(&req.route.base, &grants) {
            return Err(UpstreamOpenError::InternalNotGranted);
        }
        let policy = dial_policy(&req.route.base, internal, &grants).map_err(UpstreamOpenError::InvalidRoute)?;
        let tls_cfg = self.tls.resolve().map_err(UpstreamOpenError::Unreachable)?;

        let proxy = if internal { None } else { self.upstream_proxy.as_deref() };
        let pool_key = PoolKey {
            scheme: parsed.scheme.clone(),
            host: parsed.host.clone(),
            port: parsed.port,
            allowed_cidrs: policy.allowed_cidrs.clone(),
            is_internal: internal,
            proxy_url: proxy.map(ToOwned::to_owned),
        };

        // Try reusing a policy-identical pooled keep-alive socket first (only retry on immediate stale EOF/write error).
        if let Some((mut pooled_stream, use_full_uri)) = self.pool.take(&pool_key) {
            let target_uri = if use_full_uri { req.route.url.as_str() } else { parsed.path_and_query.as_str() };
            let _ = pooled_stream.set_write_timeout(Some(req.connect_timeout));
            if write_client_request(
                &mut pooled_stream,
                "POST",
                target_uri,
                &parsed.host_header(),
                &req.headers,
                &req.payload,
                true,
            )
            .is_ok()
            {
                match ClientResponseStream::read_head(pooled_stream, req.first_byte_timeout, disconnect) {
                    Ok(resp) => {
                        return Ok(Box::new(PooledUpstreamResponse::new(
                            resp,
                            Arc::clone(&self.pool),
                            pool_key,
                            use_full_uri,
                        )));
                    }
                    Err(ClientReadError::Abandoned) => return Err(UpstreamOpenError::Abandoned),
                    Err(ClientReadError::Timeout) => {
                        return Err(UpstreamOpenError::Timeout("upstream timed out before first byte".to_owned()));
                    }
                    Err(ClientReadError::Io(ref msg)) if msg.contains("closed before status line") => {
                        // Server closed idle keep-alive socket before processing; dial fresh below.
                    }
                    Err(ClientReadError::Protocol(m) | ClientReadError::Io(m)) => {
                        return Err(UpstreamOpenError::Protocol(m));
                    }
                }
            }
        }

        let (mut stream, use_full_uri) = dial_pinned(&policy, &req.route.url, req.connect_timeout, proxy, &tls_cfg)
            .map_err(|e| match e {
                DialError::EgressDenied(d) => UpstreamOpenError::EgressDenied(d.reason),
                DialError::InvalidUrl(m) => UpstreamOpenError::InvalidRoute(m),
                DialError::Connect(m) | DialError::Tls(m) | DialError::Proxy(m) => UpstreamOpenError::Unreachable(m),
            })?;

        let target_uri = if use_full_uri { req.route.url.as_str() } else { parsed.path_and_query.as_str() };
        write_client_request(&mut stream, "POST", target_uri, &parsed.host_header(), &req.headers, &req.payload, true)
            .map_err(UpstreamOpenError::Unreachable)?;

        let resp =
            ClientResponseStream::read_head(stream, req.first_byte_timeout, disconnect).map_err(|e| match e {
                ClientReadError::Abandoned => UpstreamOpenError::Abandoned,
                ClientReadError::Timeout => {
                    UpstreamOpenError::Timeout("upstream timed out before first byte".to_owned())
                }
                ClientReadError::Protocol(m) | ClientReadError::Io(m) => UpstreamOpenError::Protocol(m),
            })?;
        Ok(Box::new(PooledUpstreamResponse::new(resp, Arc::clone(&self.pool), pool_key, use_full_uri)))
    }
}

// ---- Grant & Call state -----------------------------------------------------------

#[derive(Default)]
struct OpenedSecrets {
    provider_secret: Option<String>,
    provider_opened: bool,
    gateway_secret: Option<String>,
    gateway_opened: bool,
}

impl Drop for OpenedSecrets {
    fn drop(&mut self) {
        if let Some(ref mut s) = self.provider_secret {
            s.zeroize();
        }
        if let Some(ref mut s) = self.gateway_secret {
            s.zeroize();
        }
    }
}

/// Shared grant object cached across requests during `GRANT_TTL`.
/// Secrets are opened once per grant under `Mutex<OpenedSecrets>` (matching Python's `Grant`).
struct CachedGrant {
    data: Map<String, Value>,
    token_hash: String,
    fetched: Instant,
    deadline: f64,
    secrets: Mutex<OpenedSecrets>,
}

impl fmt::Debug for CachedGrant {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CachedGrant")
            .field("deadline", &self.deadline)
            .field("fetched", &self.fetched)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone)]
struct CachedRefusal {
    until: Instant,
    kind: ErrorKind,
    message: String,
    code: Option<String>,
    reason: String,
}

#[derive(Debug, Clone)]
struct UnwrittenStop {
    reason: String,
    marker: String,
    latched: bool,
    denied_fields: Option<Vec<(String, String)>>,
    retrying: bool,
}

#[allow(clippy::struct_excessive_bools)]
struct CallState {
    request_id: String,
    run_id: String,
    dialect: Dialect,
    operation: Operation,
    decision: Decision,
    entry: Map<String, Value>,
    limits: Map<String, Value>,
    request_bytes: usize,
    input_estimate: u64,
    ceiling: Option<u64>,
    reserved_usd: u64,
    reserved_tokens: u64,
    reading: Reading,
    started: Instant,
    sent: bool,
    status: Option<u16>,
    outcome: String,
    ttfb_ms: Option<u64>,
    response_bytes: u64,
    finished: bool,
    route: Option<Route>,
    verdict: Option<Verdict>,
    reframed: bool,
    secrets: Vec<String>,
    abandoned: bool,
    first_byte: f64,
    whole: f64,
    idle: f64,
    hold_seconds: f64,
}

impl CallState {
    fn new(
        request_id: String,
        run_id: String,
        dialect: Dialect,
        operation: Operation,
        decision: Decision,
        entry: Map<String, Value>,
        limits: Map<String, Value>,
    ) -> Self {
        Self {
            request_id,
            run_id,
            dialect,
            operation,
            decision,
            entry,
            limits,
            request_bytes: 0,
            input_estimate: 0,
            ceiling: None,
            reserved_usd: 0,
            reserved_tokens: 0,
            reading: Reading::new(dialect),
            started: Instant::now(),
            sent: false,
            status: None,
            outcome: "ok".to_owned(),
            ttfb_ms: None,
            response_bytes: 0,
            finished: false,
            route: None,
            verdict: None,
            reframed: false,
            secrets: Vec::new(),
            abandoned: false,
            first_byte: 0.0,
            whole: 0.0,
            idle: 0.0,
            hold_seconds: 0.0,
        }
    }

    fn set_outcome(&mut self, value: &str) {
        value.clone_into(&mut self.outcome);
    }
}

struct InflightGuard {
    map: Arc<Mutex<HashMap<String, usize>>>,
    run_id: String,
}

impl Drop for InflightGuard {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.map.lock()
            && let Some(count) = guard.get_mut(&self.run_id)
        {
            *count = count.saturating_sub(1);
            if *count == 0 {
                guard.remove(&self.run_id);
            }
        }
    }
}

/// Core shared gateway state used by both `:8810` (agent) and `:8811` (admin).
pub struct Gateway {
    pub config: Config,
    pub redis: Arc<dyn RedisStore>,
    pub platform: Arc<dyn PlatformClient>,
    pub upstream: Arc<dyn UpstreamTransport>,
    pub custody: Arc<dyn CustodyProvider>,
    grants: Mutex<HashMap<String, Arc<CachedGrant>>>,
    refusals: Mutex<HashMap<String, CachedRefusal>>,
    inflight: Arc<Mutex<HashMap<String, usize>>>,
    inflight_body_bytes: Arc<AtomicUsize>,
    unwritten: Mutex<HashMap<String, UnwrittenStop>>,
    repeat_rows: Mutex<HashMap<String, Instant>>,
    forwarded: AtomicU64,
    refused: AtomicU64,
    latched: AtomicU64,
}

impl fmt::Debug for Gateway {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Gateway").field("config", &self.config).finish_non_exhaustive()
    }
}

impl Gateway {
    #[must_use]
    pub fn new(
        config: Config,
        redis: Arc<dyn RedisStore>,
        platform: Arc<dyn PlatformClient>,
        upstream: Arc<dyn UpstreamTransport>,
        custody: Arc<dyn CustodyProvider>,
    ) -> Self {
        Self {
            config,
            redis,
            platform,
            upstream,
            custody,
            grants: Mutex::new(HashMap::new()),
            refusals: Mutex::new(HashMap::new()),
            inflight: Arc::new(Mutex::new(HashMap::new())),
            inflight_body_bytes: Arc::new(AtomicUsize::new(0)),
            unwritten: Mutex::new(HashMap::new()),
            repeat_rows: Mutex::new(HashMap::new()),
            forwarded: AtomicU64::new(0),
            refused: AtomicU64::new(0),
            latched: AtomicU64::new(0),
        }
    }

    /// Counts-only admin stats (never reveals a run id, model id, or provider name).
    #[must_use]
    pub fn stats_json(&self) -> Value {
        let (inflight_total, runs_inflight) = self
            .inflight
            .lock()
            .map_or((0usize, 0usize), |m| (m.values().copied().fold(0usize, usize::saturating_add), m.len()));
        let grants_cached = self.grants.lock().map_or(0usize, |m| m.len());
        json!({
            "forwarded": self.forwarded.load(Ordering::Relaxed),
            "refused": self.refused.load(Ordering::Relaxed),
            "latched": self.latched.load(Ordering::Relaxed),
            "inflight": inflight_total,
            "runs_inflight": runs_inflight,
            "grants_cached": grants_cached,
            "custody": self.custody.custody_available(),
        })
    }

    pub fn clear_caches(&self) {
        if let Ok(mut g) = self.grants.lock() {
            g.clear();
        }
        if let Ok(mut r) = self.refusals.lock() {
            r.clear();
        }
        if let Ok(mut u) = self.unwritten.lock() {
            u.clear();
        }
        if let Ok(mut rr) = self.repeat_rows.lock() {
            rr.clear();
        }
    }

    #[must_use]
    pub fn inflight_count(&self) -> usize {
        self.inflight.lock().map_or(0, |m| m.values().copied().fold(0usize, usize::saturating_add))
    }

    #[must_use]
    pub fn unwritten_count(&self) -> usize {
        self.unwritten.lock().map_or(0, |m| m.len())
    }

    /// Handles one agent HTTP request without disconnect monitoring (convenience for in-memory tests).
    pub fn handle_agent_request<R, W>(self: &Arc<Self>, head: &HttpHead, body_reader: &mut R, writer: &mut W)
    where
        R: std::io::BufRead,
        W: Write,
    {
        self.handle_agent_request_with_monitor(head, body_reader, writer, &NeverDisconnect);
    }

    /// Handles one agent HTTP request, writing either a buffered response or an unbuffered SSE stream,
    /// and aborting + settling worst-case if `disconnect` detects caller hang-up mid-flight.
    pub fn handle_agent_request_with_monitor<R, W>(
        self: &Arc<Self>,
        head: &HttpHead,
        body_reader: &mut R,
        writer: &mut W,
        disconnect: &dyn DisconnectMonitor,
    ) where
        R: std::io::BufRead,
        W: Write,
    {
        if head.path == "/healthz" {
            if head.method == "GET" {
                let mut h = BTreeMap::new();
                h.insert("content-type".to_owned(), "application/json".to_owned());
                let _ = write_http_response(writer, 200, &h, br#"{"status":"ok"}"#);
            } else {
                write_method_not_allowed(writer, "GET");
            }
            return;
        }

        let route_target = match head.path.as_str() {
            "/anthropic/v1/messages" => {
                if head.method == "POST" {
                    Some((Dialect::AnthropicMessages, Operation::Generate, false))
                } else {
                    write_method_not_allowed(writer, "POST");
                    return;
                }
            }
            "/anthropic/v1/messages/count_tokens" => {
                if head.method == "POST" {
                    Some((Dialect::AnthropicMessages, Operation::CountTokens, false))
                } else {
                    write_method_not_allowed(writer, "POST");
                    return;
                }
            }
            "/anthropic/v1/models" => {
                if head.method == "GET" {
                    Some((Dialect::AnthropicMessages, Operation::Models, false))
                } else {
                    write_method_not_allowed(writer, "GET");
                    return;
                }
            }
            "/openai/v1/chat/completions" => {
                if head.method == "POST" {
                    Some((Dialect::OpenAiChat, Operation::Generate, false))
                } else {
                    write_method_not_allowed(writer, "POST");
                    return;
                }
            }
            "/openai/v1/responses" => {
                if head.method == "POST" {
                    Some((Dialect::OpenAiResponses, Operation::Generate, false))
                } else {
                    write_method_not_allowed(writer, "POST");
                    return;
                }
            }
            "/openai/v1/models" => {
                if head.method == "GET" {
                    Some((Dialect::OpenAiChat, Operation::Models, true))
                } else {
                    write_method_not_allowed(writer, "GET");
                    return;
                }
            }
            _ => None,
        };

        let Some((dialect, operation, combined_openai_models)) = route_target else {
            let mut h = BTreeMap::new();
            h.insert("content-type".to_owned(), "application/json".to_owned());
            let _ = write_http_response(writer, 404, &h, br#"{"detail":"Not Found"}"#);
            return;
        };

        let request_id = new_request_id();
        let (run_id, token_hash) = match self.authenticate(head) {
            Ok(pair) => pair,
            Err(deny) => {
                write_refusal(writer, dialect, &deny, &request_id);
                return;
            }
        };

        if combined_openai_models {
            match self.handle_openai_models(&run_id, &token_hash, &request_id) {
                Ok((status, headers, body)) => {
                    let _ = write_http_response(writer, status, &headers, &body);
                }
                Err(deny) => {
                    // Matches gateway.py: openai_models returns refusal directly.
                    write_refusal(writer, Dialect::OpenAiChat, &deny, &request_id);
                }
            }
            return;
        }

        match self.serve(head, body_reader, writer, disconnect, dialect, operation, &run_id, &token_hash, &request_id) {
            ServeOutcome::Done | ServeOutcome::Abandoned => {}
            ServeOutcome::Denied(deny) => {
                self.record_and_write_refusal(writer, &run_id, &request_id, dialect, &deny);
            }
        }
    }

    fn handle_openai_models(
        self: &Arc<Self>,
        run_id: &str,
        token_hash: &str,
        request_id: &str,
    ) -> GatewayResult<BufferedResponse> {
        self.check_standing(run_id)?;
        let grant = self.resolve(run_id, token_hash)?;
        if epoch_secs_f64() > grant.deadline {
            return Err(Deny::new(ErrorKind::Permission, "this run has passed its deadline", "deadline")
                .with_code(CODE_BLOCKED)
                .boxed());
        }
        let mut chat = models_listing(Dialect::OpenAiChat, &grant.data);
        let resp = models_listing(Dialect::OpenAiResponses, &grant.data);
        if let (Some(chat_data), Some(resp_data)) =
            (chat.get_mut("data").and_then(Value::as_array_mut), resp.get("data").and_then(Value::as_array))
        {
            chat_data.extend(resp_data.iter().cloned());
        }
        let body = serde_json::to_vec(&chat).unwrap_or_else(|_| b"{}".to_vec());
        let mut headers = BTreeMap::new();
        headers.insert("content-type".to_owned(), "application/json".to_owned());
        headers.insert("x-aegis-request-id".to_owned(), request_id.to_owned());
        Ok((200, headers, body))
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn serve<R, W>(
        self: &Arc<Self>,
        head: &HttpHead,
        body_reader: &mut R,
        writer: &mut W,
        disconnect: &dyn DisconnectMonitor,
        dialect: Dialect,
        operation: Operation,
        run_id: &str,
        token_hash: &str,
        request_id: &str,
    ) -> ServeOutcome
    where
        R: std::io::BufRead,
        W: Write,
    {
        if let Err(deny) = self.check_standing(run_id) {
            return ServeOutcome::Denied(deny);
        }
        let grant = match self.resolve(run_id, token_hash) {
            Ok(g) => g,
            Err(deny) => return ServeOutcome::Denied(deny),
        };
        if epoch_secs_f64() > grant.deadline {
            return ServeOutcome::Denied(
                Deny::new(ErrorKind::Permission, "this run has passed its deadline", "deadline")
                    .with_code(CODE_BLOCKED)
                    .boxed(),
            );
        }
        if operation == Operation::Models {
            let listing = models_listing(dialect, &grant.data);
            let body = serde_json::to_vec(&listing).unwrap_or_else(|_| b"{}".to_vec());
            let mut headers = BTreeMap::new();
            headers.insert("content-type".to_owned(), "application/json".to_owned());
            headers.insert("x-aegis-request-id".to_owned(), request_id.to_owned());
            let _ = write_http_response(writer, 200, &headers, &body);
            return ServeOutcome::Done;
        }

        let Some(provider) = grant.data.get("provider").and_then(Value::as_object) else {
            return ServeOutcome::Denied(
                Deny::new(ErrorKind::Unavailable, "the model gateway cannot reach the platform right now", "platform")
                    .with_code(CODE_UNAVAILABLE)
                    .boxed(),
            );
        };

        let speaks_dialect = provider
            .get("dialects")
            .and_then(Value::as_array)
            .is_some_and(|arr| arr.iter().any(|v| v.as_str() == Some(dialect.as_str())));
        if !speaks_dialect {
            return ServeOutcome::Denied(
                Deny::new(ErrorKind::NotFound, "this run's provider is not served on this endpoint", "dialect").boxed(),
            );
        }

        let limits = grant.data.get("limits").and_then(Value::as_object).cloned().unwrap_or_default();
        let max_concurrent = positive_cap(&limits, "max_concurrent").unwrap_or(8);
        let _inflight_guard = match self.admit(run_id, max_concurrent) {
            Ok(g) => g,
            Err(deny) => return ServeOutcome::Denied(deny),
        };

        let max_body = positive_cap(&limits, "max_body_bytes").unwrap_or(HARD_MAX_BODY_BYTES).min(HARD_MAX_BODY_BYTES);
        let mut body_lease =
            BodyBudgetLease::new(Arc::clone(&self.inflight_body_bytes), self.config.max_inflight_body_bytes);
        let raw_body = match read_http_body_budgeted(body_reader, head, max_body, Some(&mut body_lease)) {
            Ok(bytes) => bytes,
            Err(HttpBodyError::TooLarge(lim)) => {
                return ServeOutcome::Denied(
                    Deny::new(ErrorKind::TooLarge, format!("the request body exceeds {lim} bytes"), "body_size")
                        .boxed(),
                );
            }
            Err(HttpBodyError::BudgetExceeded) => {
                return ServeOutcome::Denied(
                    Deny::new(
                        ErrorKind::RateLimited,
                        "the model gateway is at memory capacity for concurrent request bodies",
                        "body_memory",
                    )
                    .with_retry_after(1)
                    .boxed(),
                );
            }
            Err(HttpBodyError::UnsupportedEncoding) => {
                return ServeOutcome::Denied(
                    Deny::new(
                        ErrorKind::InvalidRequest,
                        "content-encoding: a compressed request body is not accepted",
                        "encoding",
                    )
                    .boxed(),
                );
            }
            Err(HttpBodyError::BadFraming(_) | HttpBodyError::Io(_)) => {
                return ServeOutcome::Denied(
                    Deny::new(ErrorKind::InvalidRequest, "the request body could not be read", "body").boxed(),
                );
            }
        };

        let raw_body_len = u64::try_from(raw_body.len()).unwrap_or(u64::MAX);
        let parsed_body = match parse_json_strict(&raw_body) {
            Ok(v) => v,
            Err(deny) => return ServeOutcome::Denied(deny),
        };
        drop(raw_body);

        let empty_models = Map::new();
        let models = grant.data.get("models").and_then(Value::as_object).unwrap_or(&empty_models);
        let provider_tools: Vec<String> = grant
            .data
            .get("params")
            .and_then(Value::as_object)
            .and_then(|p| p.get("provider_tools"))
            .and_then(Value::as_array)
            .map(|arr| arr.iter().filter_map(|v| v.as_str().map(ToOwned::to_owned)).collect())
            .unwrap_or_default();

        let decision = match policy::evaluate_owned(
            dialect,
            parsed_body,
            models,
            &provider_tools,
            &head.headers,
            operation == Operation::CountTokens,
        ) {
            Ok(d) => d,
            Err(r) => return ServeOutcome::Denied(Deny::new(r.kind, r.message, r.code).with_code(CODE_DENIED).boxed()),
        };

        let entry = models.get(&decision.model).and_then(Value::as_object).cloned().unwrap_or_default();
        let mut call =
            CallState::new(request_id.to_owned(), run_id.to_owned(), dialect, operation, decision, entry, limits);
        call.input_estimate = usage::estimate_input_with_media(raw_body_len, call.decision.inline_media);

        let outcome = self.execute_call(&mut call, &grant, provider, writer, disconnect, body_lease);

        // Set call.outcome BEFORE finish() so post-reserve denials record the exact refused:<reason> outcome.
        let final_outcome = match outcome {
            ServeOutcome::Done => ServeOutcome::Done,
            ServeOutcome::Abandoned => ServeOutcome::Abandoned,
            ServeOutcome::Denied(mut deny) => {
                deny.model.clone_from(&call.decision.model);
                if call.outcome == "ok" {
                    call.outcome = format!("refused:{}", deny.reason).chars().take(60).collect();
                }
                ServeOutcome::Denied(deny)
            }
        };

        if call.operation == Operation::Generate && (call.reserved_usd > 0 || call.reserved_tokens > 0 || call.sent) {
            self.finish(&mut call);
        }
        final_outcome
    }

    #[allow(clippy::too_many_lines)]
    fn execute_call<W: Write>(
        self: &Arc<Self>,
        call: &mut CallState,
        grant: &CachedGrant,
        provider: &Map<String, Value>,
        writer: &mut W,
        disconnect: &dyn DisconnectMonitor,
        body_lease: BodyBudgetLease,
    ) -> ServeOutcome {
        // Build route BEFORE reserving budget: a broken route never holds budget.
        let route = match self.route_for(grant, call.dialect, call.operation, &call.run_id) {
            Ok(r) => r,
            Err(deny) => return ServeOutcome::Denied(deny),
        };
        call.route = Some(route.clone());
        set_clocks(call, provider, &self.config);

        if call.operation == Operation::Generate
            && let Err(deny) = self.reserve(call)
        {
            return ServeOutcome::Denied(deny);
        }

        let Ok(payload) = serde_json::to_vec(&call.decision.body) else {
            return ServeOutcome::Denied(
                Deny::new(ErrorKind::InvalidRequest, "the request holds a value that is not JSON", "json").boxed(),
            );
        };
        call.request_bytes = payload.len();
        call.decision.body.clear();

        let headers = match self.build_upstream_headers(call, grant, provider) {
            Ok(h) => h,
            Err(deny) => return ServeOutcome::Denied(deny),
        };
        // Validate outgoing headers BEFORE opening upstream (enforced identically for real & mock transports).
        for (k, v) in &headers {
            if !is_valid_header_name(k) || !is_valid_request_header_value(v) {
                log_line(LogLevel::Error, &format!("run {} has an unsendable header '{k}'", call.run_id));
                return ServeOutcome::Denied(
                    Deny::new(
                        ErrorKind::Permission,
                        "this run's route to its model carries a header or an address that cannot be sent",
                        "route_invalid",
                    )
                    .with_code(CODE_BLOCKED)
                    .boxed(),
                );
            }
        }

        let is_internal = provider.get("is_internal").and_then(Value::as_bool).unwrap_or(false);
        let upstream_req = UpstreamRequest {
            route,
            is_internal,
            headers,
            payload,
            connect_timeout: Duration::from_secs_f64(self.config.connect_timeout_seconds),
            first_byte_timeout: Duration::from_secs_f64(call.first_byte),
        };

        let open_res = self.upstream.open(&upstream_req, disconnect);
        drop(upstream_req);
        drop(body_lease);
        let mut response = match open_res {
            Ok(resp) => resp,
            Err(UpstreamOpenError::Abandoned) => {
                call.sent = true;
                call.abandoned = true;
                call.set_outcome("client_closed");
                return ServeOutcome::Abandoned;
            }
            Err(UpstreamOpenError::InternalNotGranted) => {
                return ServeOutcome::Denied(
                    Deny::new(
                        ErrorKind::Permission,
                        "this deployment does not grant the model gateway that internal endpoint",
                        "internal_grant",
                    )
                    .with_code(CODE_BLOCKED)
                    .boxed(),
                );
            }
            Err(UpstreamOpenError::InvalidRoute(msg)) => {
                log_line(LogLevel::Error, &format!("run {} has an unsendable route ({msg})", call.run_id));
                return ServeOutcome::Denied(
                    Deny::new(
                        ErrorKind::Permission,
                        "this run's route to its model carries a header or an address that cannot be sent",
                        "route_invalid",
                    )
                    .with_code(CODE_BLOCKED)
                    .boxed(),
                );
            }
            Err(UpstreamOpenError::EgressDenied(reason)) => {
                call.set_outcome("dial_refused");
                log_line(LogLevel::Warn, &format!("upstream dial refused for run {}: {reason}", call.run_id));
                return ServeOutcome::Denied(
                    Deny::new(
                        ErrorKind::Upstream,
                        "the model provider's address is not one this gateway may reach",
                        "dial_refused",
                    )
                    .boxed(),
                );
            }
            Err(UpstreamOpenError::Unreachable(_)) => {
                call.set_outcome("unreachable");
                return ServeOutcome::Denied(
                    Deny::new(
                        ErrorKind::Upstream,
                        "the model gateway could not reach the model provider",
                        "unreachable",
                    )
                    .boxed(),
                );
            }
            Err(UpstreamOpenError::Timeout(_)) => {
                call.sent = true;
                call.set_outcome("timeout");
                return ServeOutcome::Denied(
                    Deny::new(ErrorKind::Timeout, "the model provider did not answer in time", "timeout").boxed(),
                );
            }
            Err(UpstreamOpenError::Protocol(_)) => {
                call.sent = true;
                call.set_outcome("upstream_error");
                return ServeOutcome::Denied(
                    Deny::new(ErrorKind::Upstream, "the model provider closed the connection", "upstream_error")
                        .boxed(),
                );
            }
        };

        call.sent = true;
        call.status = Some(response.status());

        let gateway_block = grant.data.get("gateway").and_then(Value::as_object);
        let resp_status = response.status();
        let resp_headers = response.headers().clone();

        // Check header-level verdicts BEFORE passing anything back.
        if let Err(deny) = judge(call, gateway_block, resp_status, &resp_headers, None) {
            response.close();
            return ServeOutcome::Denied(deny);
        }

        let content_type_lower = resp_headers.get("content-type").map_or("", String::as_str).to_ascii_lowercase();
        let is_stream = call.decision.stream && resp_status == 200 && content_type_lower.contains("text/event-stream");

        if is_stream {
            self.relay_stream(call, response.as_mut(), &resp_headers, grant.deadline, writer, disconnect);
            response.close();
            return ServeOutcome::Done;
        }

        let res = self.handle_buffered(call, response.as_mut(), &resp_headers, gateway_block, writer, disconnect);
        response.close();
        res
    }

    #[allow(clippy::too_many_lines)]
    fn relay_stream<W: Write>(
        &self,
        call: &mut CallState,
        response: &mut dyn UpstreamResponse,
        resp_headers: &BTreeMap<String, String>,
        deadline_epoch: f64,
        writer: &mut W,
        disconnect: &dyn DisconnectMonitor,
    ) {
        let mut out_headers = filter_client_headers(resp_headers, &call.request_id);
        out_headers.entry("content-type".to_owned()).or_insert_with(|| "text/event-stream".to_owned());
        out_headers.insert("cache-control".to_owned(), "no-cache".to_owned());
        out_headers.insert("x-accel-buffering".to_owned(), "no".to_owned());

        if write_stream_head(writer, 200, &out_headers).is_err() {
            call.abandoned = true;
            call.set_outcome("client_closed");
            return;
        }

        let mut framer = SseFramer::default();
        let keepalive_interval = Duration::from_secs_f64(self.config.keepalive_seconds.max(0.01));
        let idle_limit = Duration::from_secs_f64(call.idle.max(0.01));
        let renew_interval = Duration::from_secs_f64(self.config.hold_renew_seconds.max(0.01));
        let poll_timeout =
            keepalive_interval.min(renew_interval).min(Duration::from_millis(250)).max(Duration::from_millis(10));

        let mut last_data = Instant::now();
        let mut last_keepalive = last_data;
        let mut next_renew = last_data.checked_add(renew_interval).unwrap_or(last_data);

        loop {
            if disconnect.is_disconnected() {
                call.abandoned = true;
                call.set_outcome("client_closed");
                return;
            }
            let chunk_res = response.next_chunk(poll_timeout);
            let now = Instant::now();
            if now >= next_renew && (call.reserved_usd > 0 || call.reserved_tokens > 0) {
                next_renew = now.checked_add(renew_interval).unwrap_or(now);
                let until = epoch_secs_f64() + call.hold_seconds;
                let _ = self.redis.renew_hold(&call.run_id, &call.request_id, until);
            }

            match chunk_res {
                Ok(ChunkEvent::TimedOut) => {
                    if disconnect.is_disconnected() {
                        call.abandoned = true;
                        call.set_outcome("client_closed");
                        return;
                    }
                    if now.saturating_duration_since(last_data) > idle_limit {
                        call.set_outcome("timeout");
                        let ev =
                            stream_event(call.dialect, ErrorKind::Timeout, "the model provider stopped sending", None);
                        let _ = write_stream_chunk(writer, &ev);
                        break;
                    }
                    if epoch_secs_f64() > deadline_epoch {
                        call.set_outcome("deadline");
                        let ev = stream_event(
                            call.dialect,
                            ErrorKind::Permission,
                            "this run has passed its deadline",
                            Some(CODE_BLOCKED),
                        );
                        let _ = write_stream_chunk(writer, &ev);
                        break;
                    }
                    if !framer.has_pending() && now.saturating_duration_since(last_keepalive) >= keepalive_interval {
                        last_keepalive = now;
                        let ka = sse::comment("keep-alive");
                        if write_stream_chunk(writer, &ka).is_err() {
                            call.abandoned = true;
                            call.set_outcome("client_closed");
                            return;
                        }
                    }
                }
                Ok(ChunkEvent::Eof) => {
                    if !call.reading.complete {
                        call.set_outcome("truncated");
                    }
                    break;
                }
                Ok(ChunkEvent::Data(chunk)) => {
                    last_data = Instant::now();
                    last_keepalive = last_data;
                    if call.ttfb_ms.is_none() {
                        call.ttfb_ms = Some(
                            u64::try_from(last_data.saturating_duration_since(call.started).as_millis())
                                .unwrap_or(u64::MAX),
                        );
                    }
                    call.response_bytes =
                        call.response_bytes.saturating_add(u64::try_from(chunk.len()).unwrap_or(u64::MAX));
                    if let Ok(events) = framer.feed(&chunk) {
                        for ev in &events {
                            usage::fold_event(&mut call.reading, ev);
                        }
                    } else {
                        call.set_outcome("malformed");
                        let ev = stream_event(
                            call.dialect,
                            ErrorKind::Upstream,
                            "the model provider's stream was malformed",
                            None,
                        );
                        let _ = write_stream_chunk(writer, &ev);
                        break;
                    }
                    if write_stream_chunk(writer, &chunk).is_err() {
                        call.abandoned = true;
                        call.set_outcome("client_closed");
                        return;
                    }
                    if epoch_secs_f64() > deadline_epoch {
                        call.set_outcome("deadline");
                        if !framer.has_pending() {
                            let ev = stream_event(
                                call.dialect,
                                ErrorKind::Permission,
                                "this run has passed its deadline",
                                Some(CODE_BLOCKED),
                            );
                            let _ = write_stream_chunk(writer, &ev);
                        }
                        break;
                    }
                }
                Err(_) => {
                    call.set_outcome("upstream_error");
                    let ev =
                        stream_event(call.dialect, ErrorKind::Upstream, "the model provider closed the stream", None);
                    let _ = write_stream_chunk(writer, &ev);
                    break;
                }
            }
        }
        let _ = write_stream_end(writer);
    }

    #[allow(clippy::too_many_lines)]
    fn handle_buffered<W: Write>(
        &self,
        call: &mut CallState,
        response: &mut dyn UpstreamResponse,
        resp_headers: &BTreeMap<String, String>,
        gateway_block: Option<&Map<String, Value>>,
        writer: &mut W,
        disconnect: &dyn DisconnectMonitor,
    ) -> ServeOutcome {
        let total_budget = Duration::from_secs_f64(self.config.connect_timeout_seconds + call.whole);
        let deadline = call.started.checked_add(total_budget).unwrap_or_else(Instant::now);
        let mut body = Vec::new();
        loop {
            if disconnect.is_disconnected() {
                call.abandoned = true;
                call.set_outcome("client_closed");
                return ServeOutcome::Abandoned;
            }
            let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                call.set_outcome("timeout");
                return ServeOutcome::Denied(
                    Deny::new(ErrorKind::Timeout, "the model provider did not finish answering in time", "timeout")
                        .boxed(),
                );
            };
            if remaining.is_zero() {
                call.set_outcome("timeout");
                return ServeOutcome::Denied(
                    Deny::new(ErrorKind::Timeout, "the model provider did not finish answering in time", "timeout")
                        .boxed(),
                );
            }
            let slice = remaining.min(BUFFERED_DISCONNECT_SLICE);
            match response.next_chunk(slice) {
                Ok(ChunkEvent::Data(chunk)) => {
                    if call.ttfb_ms.is_none() {
                        call.ttfb_ms = Some(
                            u64::try_from(Instant::now().saturating_duration_since(call.started).as_millis())
                                .unwrap_or(u64::MAX),
                        );
                    }
                    call.response_bytes =
                        call.response_bytes.saturating_add(u64::try_from(chunk.len()).unwrap_or(u64::MAX));
                    if body.len().saturating_add(chunk.len()) > MAX_RESPONSE_BYTES {
                        call.set_outcome("too_large");
                        return ServeOutcome::Denied(
                            Deny::new(
                                ErrorKind::Upstream,
                                "the model provider's answer was too large to relay",
                                "response_size",
                            )
                            .boxed(),
                        );
                    }
                    body.extend_from_slice(&chunk);
                }
                Ok(ChunkEvent::Eof) => break,
                Ok(ChunkEvent::TimedOut) => {
                    // Only treat as timeout once the full wall-clock deadline has elapsed;
                    // otherwise loop and re-check caller disconnect.
                    if Instant::now() >= deadline {
                        call.set_outcome("timeout");
                        return ServeOutcome::Denied(
                            Deny::new(
                                ErrorKind::Timeout,
                                "the model provider did not finish answering in time",
                                "timeout",
                            )
                            .boxed(),
                        );
                    }
                }
                Err(ClientReadError::Abandoned) => {
                    call.abandoned = true;
                    call.set_outcome("client_closed");
                    return ServeOutcome::Abandoned;
                }
                Err(ClientReadError::Timeout) => {
                    call.set_outcome("timeout");
                    return ServeOutcome::Denied(
                        Deny::new(ErrorKind::Timeout, "the model provider did not finish answering in time", "timeout")
                            .boxed(),
                    );
                }
                Err(_) => {
                    call.set_outcome("upstream_error");
                    return ServeOutcome::Denied(
                        Deny::new(ErrorKind::Upstream, "the model provider closed the connection", "upstream_error")
                            .boxed(),
                    );
                }
            }
        }

        let status = response.status();
        let guarded = call.route.as_ref().is_some_and(Route::guarded);
        let mut parsed: Option<Value> = None;
        if (200..300).contains(&status) && call.operation == Operation::Generate {
            match serde_json::from_slice::<Value>(&body) {
                Ok(val) => {
                    usage::fold_body(&mut call.reading, &val);
                    parsed = Some(val);
                }
                Err(_) => {
                    call.set_outcome("unreadable");
                }
            }
        }

        if let Err(deny) = judge(call, gateway_block, status, resp_headers, Some(&body)) {
            return ServeOutcome::Denied(deny);
        }

        if (200..300).contains(&status) {
            let mut headers = filter_client_headers(resp_headers, &call.request_id);
            headers.entry("content-type".to_owned()).or_insert_with(|| "application/json".to_owned());
            if guarded
                && call.decision.stream
                && let Some(ref val) = parsed
                && let Some(framed) = reframe::as_stream(call.dialect, val)
            {
                call.reframed = true;
                headers.insert("content-type".to_owned(), "text/event-stream".to_owned());
                headers.insert("cache-control".to_owned(), "no-cache".to_owned());
                headers.insert("x-accel-buffering".to_owned(), "no".to_owned());
                let _ = write_http_response(writer, status, &headers, &framed);
                return ServeOutcome::Done;
            }
            let _ = write_http_response(writer, status, &headers, &body);
            return ServeOutcome::Done;
        }

        call.set_outcome("upstream_error");
        if status == 401 || status == 403 {
            let who = if guarded {
                let name = call.route.as_ref().and_then(|r| r.gateway_name.as_deref()).unwrap_or("third-party gateway");
                format!("the model gateway '{name}' or the provider behind it")
            } else {
                "the model provider".to_owned()
            };
            return ServeOutcome::Denied(
                Deny::new(
                    ErrorKind::Permission,
                    format!("{who} refused the platform's credential (HTTP {status})"),
                    "provider_auth",
                )
                .with_code(CODE_PROVIDER_AUTH)
                .boxed(),
            );
        }
        if (300..400).contains(&status) {
            return ServeOutcome::Denied(
                Deny::new(
                    ErrorKind::Upstream,
                    "the model provider answered with a redirect, which is not followed",
                    "redirect",
                )
                .boxed(),
            );
        }

        let scrubbed = scrub_bytes(&call.secrets, &body);
        let headers = filter_client_headers(resp_headers, &call.request_id);
        let _ = write_http_response(writer, status, &headers, &scrubbed);
        ServeOutcome::Done
    }

    // ---- Authentication, standing, grant resolution -------------------------------

    fn authenticate(&self, head: &HttpHead) -> GatewayResult<(String, String)> {
        let raw = extract_credential(head);
        let Some((username, token)) = raw.split_once(':') else {
            return Err(
                Deny::new(ErrorKind::Authentication, "missing or malformed run credential", "credential").boxed()
            );
        };
        let Some(run_id) = username.strip_prefix("run-") else {
            return Err(
                Deny::new(ErrorKind::Authentication, "missing or malformed run credential", "credential").boxed()
            );
        };
        if token.is_empty() || !is_valid_run_uuid(run_id) {
            return Err(
                Deny::new(ErrorKind::Authentication, "missing or malformed run credential", "credential").boxed()
            );
        }

        let blob = self.redis.get_policy(run_id).map_err(|err| {
            log_line(LogLevel::Warn, &format!("identity lookup failed: {err}"));
            Deny::new(
                ErrorKind::Unavailable,
                "the model gateway cannot verify run credentials right now",
                CODE_UNAVAILABLE,
            )
            .with_code(CODE_UNAVAILABLE)
            .boxed()
        })?;
        let invalid = || Deny::new(ErrorKind::Authentication, "invalid run credential", "credential").boxed();
        let Some(blob_str) = blob else {
            return Err(invalid());
        };
        let Ok(Value::Object(identity)) = serde_json::from_str::<Value>(&blob_str) else {
            return Err(invalid());
        };
        let provided_hash = sha256_hex(token);
        let expected_hash = identity.get("token_hash").and_then(Value::as_str).unwrap_or("");
        if !ct_eq_str(&provided_hash, expected_hash) {
            return Err(invalid());
        }
        if let Some(blob_run) = identity.get("run_id").and_then(Value::as_str)
            && !blob_run.is_empty()
            && blob_run != run_id
        {
            return Err(invalid());
        }
        if let Some(Value::Number(exp)) = identity.get("exp")
            && let Some(exp_f) = exp.as_f64()
            && epoch_secs_f64() > exp_f
        {
            return Err(invalid());
        }
        Ok((run_id.to_owned(), provided_hash))
    }

    fn check_standing(self: &Arc<Self>, run_id: &str) -> GatewayResult<()> {
        let unwritten_reason = self.unwritten.lock().ok().and_then(|m| m.get(run_id).map(|s| s.reason.clone()));
        if let Some(reason) = unwritten_reason {
            self.keep_writing(run_id);
            return Err(stopped_deny(&reason).boxed());
        }

        let (latched, halted) = self.redis.get_standing(run_id, &self.config.emergency_stop_key).map_err(|_| {
            Deny::new(
                ErrorKind::Unavailable,
                "the model gateway cannot check this run's standing right now",
                CODE_UNAVAILABLE,
            )
            .with_code(CODE_UNAVAILABLE)
            .boxed()
        })?;
        if halted.is_some() {
            return Err(Deny::new(ErrorKind::Permission, "autonomy is halted by an emergency stop", "emergency_stop")
                .with_code(CODE_BLOCKED)
                .boxed());
        }
        if let Some(reason) = latched {
            return Err(stopped_deny(&reason).boxed());
        }
        Ok(())
    }

    #[allow(clippy::too_many_lines)]
    fn resolve(&self, run_id: &str, token_hash: &str) -> GatewayResult<Arc<CachedGrant>> {
        let now = Instant::now();
        let epoch_now = epoch_secs_f64();
        if let Ok(guard) = self.grants.lock()
            && let Some(cached) = guard.get(run_id)
            && cached.token_hash == token_hash
            && now.saturating_duration_since(cached.fetched) < self.config.grant_ttl
            && epoch_now < cached.deadline
        {
            return Ok(Arc::clone(cached));
        }
        if let Ok(guard) = self.refusals.lock()
            && let Some(refused) = guard.get(run_id)
            && refused.until > now
        {
            let mut d = Deny::new(refused.kind, refused.message.clone(), refused.reason.clone());
            d.code.clone_from(&refused.code);
            return Err(d.boxed());
        }

        let unavailable = || {
            Deny::new(ErrorKind::Unavailable, "the model gateway cannot reach the platform right now", "platform")
                .with_code(CODE_UNAVAILABLE)
                .boxed()
        };
        let resp = self.platform.resolve_grant(run_id, token_hash).map_err(|err| {
            log_line(LogLevel::Warn, &format!("grant resolution failed: {err}"));
            unavailable()
        })?;

        if resp.status == 200 {
            let Ok(Value::Object(data)) = serde_json::from_slice::<Value>(&resp.body) else {
                log_line(LogLevel::Error, "unreadable grant JSON from platform");
                return Err(unavailable());
            };
            let deadline_str = data.get("deadline_at").and_then(Value::as_str).unwrap_or("");
            let Ok(deadline) = parse_iso8601_epoch_secs(deadline_str) else {
                log_line(LogLevel::Error, "unreadable deadline_at in grant from platform");
                return Err(unavailable());
            };
            if !data.get("models").is_some_and(Value::is_object) || !data.get("provider").is_some_and(Value::is_object)
            {
                log_line(LogLevel::Error, "grant is missing its provider or models");
                return Err(unavailable());
            }
            let grant = Arc::new(CachedGrant {
                data,
                token_hash: token_hash.to_owned(),
                fetched: now,
                deadline,
                secrets: Mutex::new(OpenedSecrets::default()),
            });
            if let Ok(mut guard) = self.grants.lock() {
                if guard.len() > 4096 {
                    let mut keys: Vec<(String, Instant)> = guard.iter().map(|(k, v)| (k.clone(), v.fetched)).collect();
                    keys.sort_by_key(|(_, t)| *t);
                    for (stale, _) in keys.into_iter().take(1024) {
                        guard.remove(&stale);
                    }
                }
                guard.insert(run_id.to_owned(), Arc::clone(&grant));
            }
            if let Ok(mut guard) = self.refusals.lock() {
                guard.remove(run_id);
            }
            return Ok(grant);
        }

        if let Ok(mut guard) = self.grants.lock() {
            guard.remove(run_id);
        }
        let detail: String = serde_json::from_slice::<Value>(&resp.body)
            .ok()
            .and_then(|v| v.get("detail").and_then(Value::as_str).map(|s| s.chars().take(300).collect()))
            .unwrap_or_default();

        let deny = match resp.status {
            404 => Deny::new(ErrorKind::Authentication, "invalid run credential", "credential"),
            409 => Deny::new(
                ErrorKind::Permission,
                if detail.is_empty() { "this run may not call a model right now".to_owned() } else { detail },
                "grant_refused",
            )
            .with_code(CODE_BLOCKED),
            401 | 403 => {
                log_line(
                    LogLevel::Error,
                    &format!(
                        "the platform refused this gateway's token (HTTP {}); check MODEL_GATEWAY_ADMIN_TOKEN",
                        resp.status
                    ),
                );
                return Err(unavailable());
            }
            _ => return Err(unavailable()),
        };

        if let Ok(mut guard) = self.refusals.lock() {
            guard.insert(
                run_id.to_owned(),
                CachedRefusal {
                    until: now.checked_add(Duration::from_secs(2)).unwrap_or(now),
                    kind: deny.kind,
                    message: deny.message.clone(),
                    code: deny.code.clone(),
                    reason: deny.reason.clone(),
                },
            );
        }
        Err(deny.boxed())
    }

    fn open_provider_secret(&self, grant: &CachedGrant) -> GatewayResult<Option<String>> {
        if let Ok(guard) = grant.secrets.lock()
            && guard.provider_opened
        {
            return Ok(guard.provider_secret.clone());
        }
        let opened = if let Some(ct) = grant
            .data
            .get("credential")
            .and_then(Value::as_object)
            .and_then(|c| c.get("ciphertext"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            let plain = self.custody.decrypt_gateway_secret(ct).map_err(|_| {
                log_line(LogLevel::Error, "cannot open a provider credential");
                Deny::new(
                    ErrorKind::Unavailable,
                    "the model gateway cannot open this provider's credential; its custody key is missing or wrong",
                    "custody",
                )
                .with_code(CODE_UNAVAILABLE)
                .boxed()
            })?;
            Some(plain)
        } else {
            None
        };
        if let Ok(mut guard) = grant.secrets.lock() {
            guard.provider_secret.clone_from(&opened);
            guard.provider_opened = true;
        }
        Ok(opened)
    }

    fn open_gateway_secret(&self, grant: &CachedGrant) -> GatewayResult<Option<String>> {
        if let Ok(guard) = grant.secrets.lock()
            && guard.gateway_opened
        {
            return Ok(guard.gateway_secret.clone());
        }
        let opened = if let Some(ct) = grant
            .data
            .get("gateway")
            .and_then(Value::as_object)
            .and_then(|g| g.get("auth_ciphertext"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            let plain = self.custody.decrypt_gateway_secret(ct).map_err(|_| {
                log_line(LogLevel::Error, "cannot open a third-party gateway's token");
                Deny::new(
                    ErrorKind::Unavailable,
                    "the model gateway cannot open this route's gateway token; its custody key is missing or wrong",
                    "custody",
                )
                .with_code(CODE_UNAVAILABLE)
                .boxed()
            })?;
            Some(plain)
        } else {
            None
        };
        if let Ok(mut guard) = grant.secrets.lock() {
            guard.gateway_secret.clone_from(&opened);
            guard.gateway_opened = true;
        }
        Ok(opened)
    }

    fn route_for(
        &self,
        grant: &CachedGrant,
        dialect: Dialect,
        operation: Operation,
        run_id: &str,
    ) -> GatewayResult<Route> {
        let empty = Map::new();
        let provider = grant.data.get("provider").and_then(Value::as_object).unwrap_or(&empty);
        let gateway_obj = match grant.data.get("gateway") {
            None | Some(Value::Null) => None,
            Some(Value::Object(m)) => Some(m),
            Some(_) => {
                return Err(Deny::new(
                    ErrorKind::Permission,
                    "this run's route to its model cannot be used: the grant's gateway is unreadable",
                    "route_invalid",
                )
                .with_code(CODE_BLOCKED)
                .boxed());
            }
        };
        let gw_secret = if gateway_obj.is_some() { self.open_gateway_secret(grant)? } else { None };
        let agent_id = grant.data.get("agent_id").and_then(Value::as_str);

        routes::build(provider, gateway_obj, dialect, operation, gw_secret.as_deref(), Some(run_id), agent_id).map_err(
            |exc| {
                log_line(LogLevel::Error, &format!("run {run_id} has a route that cannot be built: {exc}"));
                Deny::new(
                    ErrorKind::Permission,
                    format!("this run's route to its model cannot be used: {exc}"),
                    "route_invalid",
                )
                .with_code(CODE_BLOCKED)
                .boxed()
            },
        )
    }

    fn build_upstream_headers(
        &self,
        call: &mut CallState,
        grant: &CachedGrant,
        provider: &Map<String, Value>,
    ) -> GatewayResult<BTreeMap<String, String>> {
        let mut headers = BTreeMap::new();
        if let Some(static_h) = provider.get("static_headers").and_then(Value::as_object) {
            for (k, v) in static_h {
                let val_str = match v {
                    Value::String(s) => s.clone(),
                    other => other.to_string(),
                };
                headers.insert(k.to_ascii_lowercase(), val_str);
            }
        }
        headers.insert("content-type".to_owned(), "application/json".to_owned());
        headers.insert(
            "accept".to_owned(),
            if call.decision.stream { "text/event-stream" } else { "application/json" }.to_owned(),
        );
        headers.insert("accept-encoding".to_owned(), "identity".to_owned());
        headers.insert("user-agent".to_owned(), USER_AGENT.to_owned());
        for (k, v) in &call.decision.headers {
            headers.insert(k.clone(), v.clone());
        }

        let needs_provider_auth = call.route.as_ref().is_none_or(|r| r.provider_auth);
        let scheme = provider.get("auth_scheme").and_then(Value::as_str).unwrap_or("none");
        let auth_header_name = provider.get("auth_header_name").and_then(Value::as_str);
        if needs_provider_auth {
            let secret = self.open_provider_secret(grant)?;
            if scheme != "none" && secret.as_deref().is_none_or(str::is_empty) {
                return Err(Deny::new(
                    ErrorKind::Unavailable,
                    "this run's provider credential is missing from its grant",
                    "credential_missing",
                )
                .with_code(CODE_UNAVAILABLE)
                .boxed());
            }
            for (k, v) in upstream_auth_headers(scheme, auth_header_name, secret.as_deref()) {
                headers.insert(k, v);
            }
            if let Some(s) = secret
                && !s.is_empty()
            {
                call.secrets.push(s);
            }
        }

        if let Some(ref route) = call.route {
            for (k, v) in &route.headers {
                headers.insert(k.clone(), v.clone());
            }
            if route.guarded()
                && let Some(gs) = self.open_gateway_secret(grant)?
                && !gs.is_empty()
            {
                call.secrets.push(gs);
            }
        }
        Ok(headers)
    }

    fn admit(&self, run_id: &str, limit: usize) -> GatewayResult<InflightGuard> {
        let mut guard = self.inflight.lock().map_err(|_| {
            Deny::new(ErrorKind::Unavailable, "internal concurrency lock unavailable", CODE_UNAVAILABLE)
                .with_code(CODE_UNAVAILABLE)
                .boxed()
        })?;
        let held = guard.get(run_id).copied().unwrap_or(0);
        if held >= limit.max(1) {
            return Err(Deny::new(
                ErrorKind::RateLimited,
                "this run has too many model requests in flight",
                "concurrency",
            )
            .with_retry_after(1)
            .boxed());
        }
        let total = guard.values().copied().fold(0usize, usize::saturating_add);
        if total >= self.config.max_inflight {
            return Err(Deny::new(ErrorKind::RateLimited, "the model gateway is at capacity", "capacity")
                .with_retry_after(1)
                .boxed());
        }
        guard.insert(run_id.to_owned(), held.saturating_add(1));
        Ok(InflightGuard { map: Arc::clone(&self.inflight), run_id: run_id.to_owned() })
    }

    // ---- Budget reservation, settlement, latching & stop retry --------------------

    fn reserve(&self, call: &mut CallState) -> GatewayResult<()> {
        let unmetered = call.entry.get("unmetered").and_then(Value::as_bool).unwrap_or(false);
        let price = if unmetered { None } else { call.entry.get("price").and_then(Value::as_object) };
        let usd_cap = micro_cap(call.limits.get("run_usd_cap"));
        let token_cap = int_cap(call.limits.get("run_token_cap"));
        let max_requests = int_cap(call.limits.get("max_requests")).max(0);
        let want = policy::output_ceiling(&call.decision, &call.entry);
        let base_in_cost = usage::cost_micro_usd(&Usage { input: call.input_estimate, ..Usage::default() }, price);
        let cache_in_cost = match call.decision.cache_write_tier {
            CacheWriteTier::None => 0,
            CacheWriteTier::Short => {
                usage::cost_micro_usd(&Usage { cache_write: call.input_estimate, ..Usage::default() }, price)
            }
            CacheWriteTier::Long => usage::cost_micro_usd(
                &Usage { cache_write: call.input_estimate, cache_write_long: call.input_estimate, ..Usage::default() },
                price,
            ),
        };
        let tool_in_cost = usage::provider_tool_cost_micro_usd(call.decision.reserved_provider_tool_uses, price);
        let in_cost = base_in_cost.max(cache_in_cost).saturating_add(tool_in_cost);
        let out_rate = usage::output_rate_micro_usd(price);
        let hold_secs = if call.hold_seconds > 0.0 {
            call.hold_seconds
        } else {
            self.config.request_timeout_seconds + self.config.connect_timeout_seconds + HOLD_SLACK_SECONDS
        };

        let verdict = self
            .redis
            .reserve(&ReserveParams {
                run_id: &call.run_id,
                request_id: &call.request_id,
                usd_cap,
                token_cap,
                in_cost,
                in_tokens: call.input_estimate,
                out_rate,
                want,
                floor: want.min(MIN_OUTPUT_TOKENS),
                max_requests,
                now_epoch: epoch_secs_f64(),
                hold_seconds: hold_secs,
            })
            .map_err(|err| {
                log_line(LogLevel::Warn, &format!("budget reservation failed: {err}"));
                Deny::new(
                    ErrorKind::Unavailable,
                    "the model gateway cannot reach its budget ledger right now",
                    "ledger",
                )
                .with_code(CODE_UNAVAILABLE)
                .boxed()
            })?;

        match verdict {
            ReserveVerdict::Busy => Err(Deny::new(
                ErrorKind::RateLimited,
                "this run's remaining model budget is held by requests still in flight",
                "budget_held",
            )
            .with_retry_after(2)
            .boxed()),
            ReserveVerdict::Requests => Err(Deny::new(
                ErrorKind::Permission,
                "this run has made as many model requests as a run may",
                "request_cap",
            )
            .with_code(CODE_BUDGET)
            .with_latch("budget:requests")
            .boxed()),
            ReserveVerdict::Budget => {
                Err(Deny::new(ErrorKind::Permission, "this run has used its model budget", "budget")
                    .with_code(CODE_BUDGET)
                    .with_latch("budget:cap")
                    .boxed())
            }
            ReserveVerdict::Ok { granted, held_usd, held_tokens } => {
                call.reserved_usd = held_usd;
                call.reserved_tokens = held_tokens;
                call.ceiling = Some(granted);
                let capped = usd_cap >= 0 || token_cap >= 0;
                if let Some(req_out) = call.decision.requested_output {
                    if granted < req_out {
                        call.decision.set_output_ceiling(granted);
                    }
                } else if capped {
                    call.decision.set_output_ceiling(granted);
                }
                Ok(())
            }
        }
    }

    #[allow(clippy::too_many_lines)]
    fn finish(&self, call: &mut CallState) {
        if call.finished {
            return;
        }
        call.finished = true;

        let ok = call.status.is_some_and(|s| (200..300).contains(&s));
        let blocked_verdict = call.verdict.as_ref().filter(|v| v.outcome == BLOCKED);
        let has_final_usage = call.reading.complete && call.reading.saw_usage;

        let worst_case = || -> Usage {
            let ceiling = call.ceiling.unwrap_or(0);
            let visible_est = usage::estimate_tokens(call.reading.output_chars);
            let mut u = if call.reading.saw_usage {
                call.reading.usage.clone()
            } else {
                Usage { input: call.input_estimate, ..Usage::default() }
            };
            if u.input == 0 && u.cache_read == 0 && u.cache_write == 0 {
                u.input = call.input_estimate;
            }
            u.output = u.output.max(ceiling).max(visible_est);
            u.estimated = true;
            u
        };

        let (spent, billed_tool_uses) = if let Some(v) = blocked_verdict {
            if v.stage == "response" {
                (
                    Usage {
                        input: call.input_estimate,
                        output: call.ceiling.unwrap_or(0),
                        estimated: true,
                        ..Usage::default()
                    },
                    call.reading.provider_tool_uses.max(call.decision.reserved_provider_tool_uses),
                )
            } else {
                (Usage::default(), 0)
            }
        } else if ok && has_final_usage {
            (usage::settle(&call.reading, call.input_estimate), call.reading.provider_tool_uses)
        } else if ok
            || (call.abandoned && call.sent && call.status.is_none())
            || (call.sent && call.status.is_none() && call.outcome == "timeout")
        {
            (worst_case(), call.reading.provider_tool_uses.max(call.decision.reserved_provider_tool_uses))
        } else if call.reading.saw_usage {
            (call.reading.usage.clone(), call.reading.provider_tool_uses)
        } else {
            (Usage::default(), 0)
        };

        let unmetered = call.entry.get("unmetered").and_then(Value::as_bool).unwrap_or(false);
        let price = if unmetered { None } else { call.entry.get("price").and_then(Value::as_object) };
        let cost = usage::cost_micro_usd(&spent, price)
            .saturating_add(usage::provider_tool_cost_micro_usd(billed_tool_uses, price));

        let settled = match self.redis.settle(&SettleParams {
            run_id: &call.run_id,
            request_id: &call.request_id,
            input: spent.input,
            output: spent.output,
            cache_read: spent.cache_read,
            cache_write: spent.cache_write,
            cost_micro_usd: cost,
            now_epoch: epoch_secs_f64(),
            estimated: spent.estimated,
        }) {
            Ok(res) => res,
            Err(err) => {
                log_line(
                    LogLevel::Error,
                    &format!("could not settle request {} for run {}: {err}", call.request_id, call.run_id),
                );
                return;
            }
        };

        self.forwarded.fetch_add(1, Ordering::Relaxed);
        let Some((total_cost, total_tokens)) = settled else {
            log_line(
                LogLevel::Info,
                &format!(
                    "request {} for run {} ended after the run's account was closed",
                    call.request_id, call.run_id
                ),
            );
            return;
        };

        let tools_json = capped_json_string_list(&call.reading.tool_names, 32, 200, MAX_EVENT_TOOLS_JSON_BYTES);
        let dropped_json = capped_json_string_list(
            &call.decision.dropped,
            32,
            MAX_DROPPED_KEY_CHARS.saturating_add(15),
            MAX_EVENT_DROPPED_JSON_BYTES,
        );
        let duration_ms =
            u64::try_from(Instant::now().saturating_duration_since(call.started).as_millis()).unwrap_or(u64::MAX);
        let route_kind = call.route.as_ref().map_or(routes::DIRECT, |r| r.kind.as_str());
        let gw_name: String =
            call.route.as_ref().and_then(|r| r.gateway_name.as_deref()).unwrap_or("").chars().take(120).collect();

        let mut fields: Vec<(String, String)> = vec![
            ("id".to_owned(), call.request_id.clone()),
            ("ts".to_owned(), format!("{:.3}", epoch_secs_f64())),
            ("dialect".to_owned(), call.dialect.as_str().to_owned()),
            ("model".to_owned(), call.decision.model.clone()),
            ("served_by".to_owned(), call.reading.model.as_deref().unwrap_or("").chars().take(200).collect()),
            ("stream".to_owned(), if call.decision.stream { "1" } else { "0" }.to_owned()),
            ("status".to_owned(), call.status.unwrap_or(0).to_string()),
            ("outcome".to_owned(), call.outcome.clone()),
            ("stop".to_owned(), call.reading.stop.as_deref().unwrap_or("").chars().take(60).collect()),
            ("error".to_owned(), call.reading.error.as_deref().unwrap_or("").chars().take(100).collect()),
            ("refused".to_owned(), if call.reading.refused { "1" } else { "0" }.to_owned()),
            ("input".to_owned(), spent.input.to_string()),
            ("output".to_owned(), spent.output.to_string()),
            ("cache_read".to_owned(), spent.cache_read.to_string()),
            ("cache_write".to_owned(), spent.cache_write.to_string()),
            ("cost_micro_usd".to_owned(), cost.to_string()),
            ("estimated".to_owned(), if spent.estimated { "1" } else { "0" }.to_owned()),
            ("ceiling".to_owned(), call.ceiling.map_or_else(String::new, |c| c.to_string())),
            ("tools".to_owned(), tools_json),
            ("provider_tool_uses".to_owned(), call.reading.provider_tool_uses.to_string()),
            ("dropped".to_owned(), dropped_json),
            ("request_bytes".to_owned(), call.request_bytes.to_string()),
            ("response_bytes".to_owned(), call.response_bytes.to_string()),
            ("ttfb_ms".to_owned(), call.ttfb_ms.map_or_else(String::new, |t| t.to_string())),
            ("duration_ms".to_owned(), duration_ms.to_string()),
            ("route".to_owned(), route_kind.to_owned()),
            ("gateway".to_owned(), gw_name),
            ("reframed".to_owned(), if call.reframed { "1" } else { "0" }.to_owned()),
        ];

        let mut increment_flags = false;
        if let Some(ref v) = call.verdict
            && v.outcome == FLAGGED
        {
            increment_flags = true;
            let raw_detail = v.detail.as_deref().or(v.code.as_deref()).unwrap_or("");
            let scrubbed = scrub_str(&call.secrets, raw_detail);
            fields.push(("flagged".to_owned(), "1".to_owned()));
            fields.push(("flag_source".to_owned(), v.source.clone()));
            fields.push(("flag_stage".to_owned(), v.stage.clone()));
            fields.push(("flag_detail".to_owned(), scrubbed.chars().take(300).collect()));
        } else {
            fields.push(("flagged".to_owned(), "0".to_owned()));
        }

        if let Err(err) = self.redis.record_event(&call.run_id, &fields, increment_flags) {
            log_line(
                LogLevel::Warn,
                &format!("could not write event for request {} run {}: {err}", call.request_id, call.run_id),
            );
        }

        let usd_cap = micro_cap(call.limits.get("run_usd_cap"));
        let token_cap = int_cap(call.limits.get("run_token_cap"));
        let over_usd = u64::try_from(usd_cap).is_ok_and(|cap| total_cost > cap);
        let over_tokens = u64::try_from(token_cap).is_ok_and(|cap| total_tokens > cap);
        if over_usd || over_tokens {
            let _ = self.latch_run(&call.run_id, "budget:cap", MARKER_BUDGET);
        }
    }

    fn latch_run(&self, run_id: &str, reason: &str, marker: &str) -> bool {
        match self.redis.latch(run_id, reason, marker) {
            Ok(()) => {
                self.latched.fetch_add(1, Ordering::Relaxed);
                log_line(LogLevel::Warn, &format!("run {run_id} latched: {reason}"));
                true
            }
            Err(err) => {
                log_line(LogLevel::Error, &format!("could not latch run {run_id}: {err}"));
                false
            }
        }
    }

    fn record_and_write_refusal<W: Write>(
        self: &Arc<Self>,
        writer: &mut W,
        run_id: &str,
        request_id: &str,
        dialect: Dialect,
        deny: &Deny,
    ) {
        self.refused.fetch_add(1, Ordering::Relaxed);
        if let Some(ref latch_reason) = deny.latch {
            let marker = if latch_reason.starts_with("budget") { MARKER_BUDGET } else { MARKER_BLOCKED };
            let latched = self.latch_run(run_id, latch_reason, marker);
            let fields = denied_row_fields(request_id, dialect, deny);
            let recorded = self.redis.record_denied(run_id, &fields).is_ok();
            if !(latched && recorded) {
                self.remember_stop(run_id, latch_reason, marker, latched, if recorded { None } else { Some(fields) });
            }
        } else if self.worth_a_row(run_id, deny) {
            let fields = denied_row_fields(request_id, dialect, deny);
            let _ = self.redis.record_denied(run_id, &fields);
        }
        write_refusal(writer, dialect, deny, request_id);
    }

    fn worth_a_row(&self, run_id: &str, deny: &Deny) -> bool {
        if !(deny.reason.starts_with("latched:") || deny.reason == "emergency_stop") {
            return true;
        }
        let now = Instant::now();
        let Ok(mut guard) = self.repeat_rows.lock() else {
            return true;
        };
        if let Some(&last) = guard.get(run_id)
            && now.saturating_duration_since(last).as_secs_f64() < self.config.repeat_row_seconds
        {
            return false;
        }
        if guard.len() > 4096 {
            let stale: Vec<String> = guard.keys().take(1024).cloned().collect();
            for k in stale {
                guard.remove(&k);
            }
        }
        guard.insert(run_id.to_owned(), now);
        true
    }

    fn remember_stop(
        self: &Arc<Self>,
        run_id: &str,
        reason: &str,
        marker: &str,
        latched: bool,
        denied_fields: Option<Vec<(String, String)>>,
    ) {
        {
            let Ok(mut guard) = self.unwritten.lock() else {
                return;
            };
            if guard.contains_key(run_id) {
                return;
            }
            if guard.len() > 4096 {
                let stale: Vec<String> = guard.keys().take(1024).cloned().collect();
                for k in stale {
                    guard.remove(&k);
                }
            }
            guard.insert(
                run_id.to_owned(),
                UnwrittenStop {
                    reason: reason.to_owned(),
                    marker: marker.to_owned(),
                    latched,
                    denied_fields,
                    retrying: false,
                },
            );
        }
        self.keep_writing(run_id);
    }

    fn keep_writing(self: &Arc<Self>, run_id: &str) {
        {
            let Ok(mut guard) = self.unwritten.lock() else {
                return;
            };
            let Some(pending) = guard.get_mut(run_id) else {
                return;
            };
            if pending.retrying {
                return;
            }
            pending.retrying = true;
        }
        let gw = Arc::clone(self);
        let rid = run_id.to_owned();
        let _ = thread::Builder::new().name("stop-retry".to_owned()).spawn(move || {
            let delays = gw.config.stop_retry_delays.clone();
            for delay in delays {
                thread::sleep(delay);
                let snapshot = {
                    let Ok(guard) = gw.unwritten.lock() else {
                        return;
                    };
                    guard.get(&rid).cloned()
                };
                let Some(mut pending) = snapshot else {
                    return;
                };
                if !pending.latched {
                    pending.latched = gw.latch_run(&rid, &pending.reason, &pending.marker);
                }
                if let Some(ref fields) = pending.denied_fields
                    && gw.redis.record_denied(&rid, fields).is_ok()
                {
                    pending.denied_fields = None;
                }
                if let Ok(mut guard) = gw.unwritten.lock() {
                    if pending.latched && pending.denied_fields.is_none() {
                        guard.remove(&rid);
                        return;
                    }
                    if let Some(entry) = guard.get_mut(&rid) {
                        entry.latched = pending.latched;
                        entry.denied_fields = pending.denied_fields;
                    }
                }
            }
            if let Ok(mut guard) = gw.unwritten.lock()
                && let Some(entry) = guard.get_mut(&rid)
            {
                entry.retrying = false;
            }
            log_line(
                LogLevel::Error,
                &format!(
                    "run {rid} was stopped here and the stop could not be written yet; \
                     it holds in this process and is retried when the run next calls"
                ),
            );
        });
    }
}

// ---- Pure helper functions --------------------------------------------------------

fn extract_credential(head: &HttpHead) -> &str {
    if let Some(auth) = head.header("authorization")
        && let Some(prefix) = auth.get(..7)
        && prefix.eq_ignore_ascii_case("bearer ")
    {
        return auth.get(7..).unwrap_or("").trim();
    }
    head.header("x-api-key").map_or("", str::trim)
}

#[must_use]
pub fn sha256_hex(input: &str) -> String {
    let digest = Sha256::digest(input.as_bytes());
    let mut out = String::with_capacity(64);
    for b in digest {
        let _ = write!(out, "{b:02x}");
    }
    out
}

#[must_use]
pub fn ct_eq_str(a: &str, b: &str) -> bool {
    let ha = Sha256::digest(a.as_bytes());
    let hb = Sha256::digest(b.as_bytes());
    bool::from(ha.as_slice().ct_eq(hb.as_slice()))
}

fn stopped_deny(latched: &str) -> Deny {
    let budget = latched.starts_with("budget");
    Deny::new(
        ErrorKind::Permission,
        if budget { "this run has used its model budget" } else { "this run was stopped by the model gateway" },
        format!("latched:{latched}"),
    )
    .with_code(if budget { CODE_BUDGET } else { CODE_BLOCKED })
}

fn judge(
    call: &mut CallState,
    gateway: Option<&Map<String, Value>>,
    status: u16,
    headers: &BTreeMap<String, String>,
    body: Option<&[u8]>,
) -> GatewayResult<()> {
    let Some(ref route) = call.route else {
        return Ok(());
    };
    if !route.guarded() {
        return Ok(());
    }
    let name = route.gateway_name.as_deref().unwrap_or("third-party gateway").to_owned();
    let Some(verdict) = routes::classify(gateway, status, headers, body) else {
        return Ok(());
    };
    let is_blocked = verdict.outcome == BLOCKED;
    let stage = verdict.stage.clone();
    let source = verdict.source.clone();
    let code = verdict.code.clone().unwrap_or_default();
    let detail = scrub_str(&call.secrets, verdict.detail.as_deref().unwrap_or(""));
    call.verdict = Some(verdict);
    if !is_blocked {
        return Ok(());
    }
    call.set_outcome("guardrail_blocked");
    let mut extra = BTreeMap::new();
    extra.insert("gateway".to_owned(), name.clone());
    extra.insert("stage".to_owned(), stage.clone());
    extra.insert("source".to_owned(), source);
    extra.insert("code".to_owned(), code);
    extra.insert("verdict_detail".to_owned(), detail);
    Err(Deny::new(
        ErrorKind::Permission,
        format!("a guardrail at the model gateway '{name}' blocked this run's {stage}; the run has been stopped"),
        "guardrail_blocked",
    )
    .with_code(CODE_BLOCKED)
    .with_latch(LATCH_GUARDRAIL)
    .with_extra(extra)
    .boxed())
}

fn write_method_not_allowed<W: Write>(writer: &mut W, allow: &str) {
    let mut h = BTreeMap::new();
    h.insert("content-type".to_owned(), "application/json".to_owned());
    h.insert("allow".to_owned(), allow.to_owned());
    let _ = write_http_response(writer, 405, &h, br#"{"detail":"Method Not Allowed"}"#);
}

fn write_refusal<W: Write>(writer: &mut W, dialect: Dialect, deny: &Deny, request_id: &str) {
    let (status, body, mut headers) = render(dialect, deny.kind, &deny.message, deny.code.as_deref(), Some(request_id));
    headers.insert("x-aegis-request-id".to_owned(), request_id.to_owned());
    if let Some(ref code) = deny.code {
        headers.insert("x-aegis-error-code".to_owned(), code.clone());
        if code == CODE_BUDGET || code == CODE_BLOCKED {
            headers.insert("x-aegis-gateway-decision".to_owned(), "blocked".to_owned());
        }
    }
    if deny.latch.as_deref() == Some(LATCH_GUARDRAIL) || deny.reason == format!("latched:{LATCH_GUARDRAIL}") {
        headers.insert("x-aegis-stop".to_owned(), "guardrail".to_owned());
    }
    if let Some(retry) = deny.retry_after
        && retry > 0
    {
        headers.insert("retry-after".to_owned(), retry.to_string());
    }
    let _ = write_http_response(writer, status, &headers, &body);
}

fn denied_row_fields(request_id: &str, dialect: Dialect, deny: &Deny) -> Vec<(String, String)> {
    let mut fields: Vec<(String, String)> = Vec::new();
    for (k, v) in &deny.extra {
        fields.push((k.chars().take(40).collect(), v.chars().take(300).collect()));
    }
    fields.push(("id".to_owned(), request_id.to_owned()));
    fields.push(("ts".to_owned(), format!("{:.3}", epoch_secs_f64())));
    fields.push(("dialect".to_owned(), dialect.as_str().to_owned()));
    fields.push(("reason".to_owned(), deny.reason.chars().take(120).collect()));
    fields.push(("kind".to_owned(), deny.kind.as_str().to_owned()));
    fields.push(("detail".to_owned(), deny.message.chars().take(500).collect()));
    fields.push(("model".to_owned(), deny.model.chars().take(200).collect()));
    fields
}

fn models_listing(dialect: Dialect, data: &Map<String, Value>) -> Value {
    let mut names: Vec<String> = Vec::new();
    if let Some(models) = data.get("models").and_then(Value::as_object) {
        for (name, entry) in models {
            if entry.as_object().and_then(|o| o.get("dialect")).and_then(Value::as_str) == Some(dialect.as_str()) {
                names.push(name.clone());
            }
        }
    }
    if dialect == Dialect::AnthropicMessages {
        let items: Vec<Value> = names
            .iter()
            .map(|n| json!({ "type": "model", "id": n, "display_name": n, "created_at": "1970-01-01T00:00:00Z" }))
            .collect();
        return json!({
            "data": items,
            "has_more": false,
            "first_id": names.first().cloned(),
            "last_id": names.last().cloned(),
        });
    }
    let items: Vec<Value> =
        names.iter().map(|n| json!({ "id": n, "object": "model", "created": 0, "owned_by": "aegis" })).collect();
    json!({ "object": "list", "data": items })
}

fn capped_json_string_list(items: &[String], max_items: usize, max_item_chars: usize, max_bytes: usize) -> String {
    let mut kept: Vec<String> = Vec::new();
    let mut encoded = "[]".to_owned();
    for item in items.iter().take(max_items) {
        let short: String = item.chars().take(max_item_chars).collect();
        kept.push(short);
        match serde_json::to_string(&kept) {
            Ok(next) if next.len() <= max_bytes => encoded = next,
            _ => {
                let _ = kept.pop();
                break;
            }
        }
    }
    encoded
}

fn check_json_complexity(raw: &[u8], max_values: usize, max_depth: usize) -> GatewayResult<()> {
    let mut in_string = false;
    let mut escaped = false;
    let mut depth = 0usize;
    let mut values = 0usize;
    for &b in raw {
        if in_string {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_string = false;
            }
        } else {
            match b {
                b'"' => in_string = true,
                b'{' | b'[' => {
                    depth = depth.saturating_add(1);
                    if depth > max_depth {
                        return Err(Deny::new(
                            ErrorKind::InvalidRequest,
                            "the request body JSON exceeds maximum nesting depth",
                            "json",
                        )
                        .boxed());
                    }
                    values = values.saturating_add(1);
                    if values > max_values {
                        return Err(Deny::new(
                            ErrorKind::InvalidRequest,
                            "the request body JSON exceeds structural complexity limits",
                            "json",
                        )
                        .boxed());
                    }
                }
                b'}' | b']' => {
                    depth = depth.saturating_sub(1);
                }
                b',' | b':' => {
                    values = values.saturating_add(1);
                    if values > max_values {
                        return Err(Deny::new(
                            ErrorKind::InvalidRequest,
                            "the request body JSON exceeds structural complexity limits",
                            "json",
                        )
                        .boxed());
                    }
                }
                _ => {}
            }
        }
    }
    Ok(())
}

fn parse_json_strict(raw: &[u8]) -> GatewayResult<Value> {
    check_json_complexity(raw, MAX_JSON_VALUES, MAX_JSON_DEPTH)?;
    serde_json::from_slice::<Value>(raw)
        .map_err(|_| Deny::new(ErrorKind::InvalidRequest, "the request body is not valid JSON", "json").boxed())
}

fn filter_client_headers(resp_headers: &BTreeMap<String, String>, request_id: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for (k, v) in resp_headers {
        let lower = k.to_ascii_lowercase();
        let allowed = PASS_HEADERS.contains(&lower.as_str()) || PASS_PREFIXES.iter().any(|p| lower.starts_with(p));
        if allowed && is_sendable_header_value(v) {
            out.insert(lower, v.clone());
        }
    }
    out.insert("x-aegis-request-id".to_owned(), request_id.to_owned());
    out
}

fn set_clocks(call: &mut CallState, provider: &Map<String, Value>, config: &Config) {
    call.idle = provider
        .get("stream_idle_seconds")
        .and_then(Value::as_f64)
        .filter(|&v| v.is_finite() && v > 0.0)
        .unwrap_or(config.stream_idle_seconds);
    let whole = provider
        .get("request_timeout_seconds")
        .and_then(Value::as_f64)
        .filter(|&v| v.is_finite() && v > 0.0)
        .unwrap_or(config.request_timeout_seconds);
    let guarded = call.route.as_ref().is_some_and(Route::guarded);
    call.first_byte = if call.decision.stream && !guarded { call.idle + 30.0 } else { whole };
    call.whole = call.first_byte.max(whole);
    call.hold_seconds = call.whole + config.connect_timeout_seconds + HOLD_SLACK_SECONDS;
}

fn micro_cap(usd: Option<&Value>) -> i64 {
    let Some(Value::Number(n)) = usd else {
        return -1;
    };
    let Some(f) = n.as_f64() else {
        return -1;
    };
    if !f.is_finite() || f < 0.0 {
        return -1;
    }
    #[allow(clippy::cast_possible_truncation)]
    {
        (f * 1_000_000.0).round() as i64
    }
}

fn int_cap(value: Option<&Value>) -> i64 {
    match value {
        Some(Value::Number(n)) => n.as_i64().filter(|&v| v >= 0).unwrap_or(-1),
        _ => -1,
    }
}

fn positive_cap(limits: &Map<String, Value>, key: &str) -> Option<usize> {
    limits.get(key).and_then(Value::as_u64).filter(|&v| v > 0).and_then(|v| usize::try_from(v).ok())
}

fn scrub_str(secrets: &[String], text: &str) -> String {
    let mut out = text.to_owned();
    for secret in secrets {
        if !secret.is_empty() {
            out = out.replace(secret, "[redacted]");
        }
    }
    out
}

fn scrub_bytes(secrets: &[String], data: &[u8]) -> Vec<u8> {
    let mut out = data.to_vec();
    for secret in secrets {
        let needle = secret.as_bytes();
        let Some(&first) = needle.first() else {
            continue;
        };
        let nlen = needle.len();
        if out.len() < nlen {
            continue;
        }
        let mut replaced: Option<Vec<u8>> = None;
        let mut i = 0usize;
        let mut last_copy = 0usize;
        while i.saturating_add(nlen) <= out.len() {
            if out.get(i) == Some(&first) && out.get(i..i.saturating_add(nlen)) == Some(needle) {
                let dst = replaced.get_or_insert_with(|| Vec::with_capacity(out.len()));
                if let Some(chunk) = out.get(last_copy..i) {
                    dst.extend_from_slice(chunk);
                }
                dst.extend_from_slice(b"[redacted]");
                i = i.saturating_add(nlen);
                last_copy = i;
            } else {
                i = i.saturating_add(1);
            }
        }
        if let Some(mut dst) = replaced {
            if let Some(tail) = out.get(last_copy..) {
                dst.extend_from_slice(tail);
            }
            out = dst;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn set_clocks_matches_python_rules() {
        let cfg = Config::default();
        let mut prov = Map::new();
        prov.insert("stream_idle_seconds".to_owned(), json!(300));
        prov.insert("request_timeout_seconds".to_owned(), json!(100));

        let cases = [
            (false, false, 100.0, 100.0),
            (true, false, 330.0, 330.0),
            (true, true, 100.0, 100.0),
            (false, true, 100.0, 100.0),
        ];
        for (stream, guarded, expected_fb, expected_whole) in cases {
            let dec = Decision {
                body: Map::new(),
                model: "gpt".to_owned(),
                upstream_model: "gpt-up".to_owned(),
                stream,
                output_field: None,
                requested_output: None,
                dropped: Vec::new(),
                headers: BTreeMap::new(),
                inline_bytes: 0,
                inline_media: usage::InlineMedia::default(),
                cache_write_tier: CacheWriteTier::None,
                reserved_provider_tool_uses: 0,
            };
            let mut call = CallState::new(
                "req_1".to_owned(),
                "r".to_owned(),
                Dialect::OpenAiChat,
                Operation::Generate,
                dec,
                Map::new(),
                Map::new(),
            );
            call.route = Some(Route {
                kind: if guarded { routes::CLOUDFLARE } else { routes::DIRECT }.to_owned(),
                url: "https://example.test/v1".to_owned(),
                base: "https://example.test".to_owned(),
                headers: BTreeMap::new(),
                provider_auth: true,
                gateway_name: None,
            });
            set_clocks(&mut call, &prov, &cfg);
            assert!((call.first_byte - expected_fb).abs() < f64::EPSILON);
            assert!((call.whole - expected_whole).abs() < f64::EPSILON);
            assert!(
                (call.hold_seconds - (expected_whole + cfg.connect_timeout_seconds + HOLD_SLACK_SECONDS)).abs()
                    < f64::EPSILON
            );
        }
    }
}
