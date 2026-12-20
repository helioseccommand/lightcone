//! End-to-end integration tests for `lightcone`:
//! dual-port HTTP servers (`:8810` agent + `:8811` admin), `run_healthcheck`,
//! mock Redis with exact Lua hold/reserve/settle/renew semantics, mock platform,
//! mock upstream (buffered & SSE streaming), third-party guardrail routes,
//! budget caps, stop-retry loop, and loopback RESP2 wire client test.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fmt::Write as _;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use lightcone::config::{Config, MARKER_BLOCKED, MARKER_BUDGET, epoch_secs_f64};
use lightcone::custody::{CustodyProvider, CustodyUnavailable, StaticCustody};
use lightcone::dial::{DialPool, DialStream, PoolKey};
use lightcone::gateway::{
    Gateway, PlatformClient, PlatformResponse, UpstreamOpenError, UpstreamRequest, UpstreamResponse, UpstreamTransport,
    sha256_hex,
};
use lightcone::http::{ChunkEvent, ClientReadError, DisconnectMonitor};
use lightcone::model_stream::errors::{CODE_BLOCKED, CODE_BUDGET};
use lightcone::model_stream::routes::CLOUDFLARE;
use lightcone::model_stream::usage;
use lightcone::redis::{RedisStore, ReserveParams, ReserveVerdict, RespClient, SettleParams};
use lightcone::run_healthcheck;
use lightcone::server::{spawn_admin_server, spawn_agent_server};
use serde_json::{Value, json};

const CUSTODY_KEY: &str = "unit-test-custody-key-0123456789abcdef";
const PROVIDER_SECRET: &str = "test-provider-key-0123456789";
const GATEWAY_TOKEN: &str = "test-gateway-token-abcdef0123456789";
const ADMIN_TOKEN: &str = "gateway-admin-token-0123456789";
const RUN_ID: &str = "11111111-2222-3333-4444-555555555555";
const AGENT_ID: &str = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
const RUN_TOKEN: &str = "run-secret-tok-abcdef";

// ---- In-memory MockRedis implementing exact Lua hold/reserve/settle/renew rules ----

#[derive(Debug, Default)]
struct LedgerAccount {
    input: u64,
    output: u64,
    cache_read: u64,
    cache_write: u64,
    cost_micro_usd: u64,
    requests: u64,
    settled: u64,
    estimated: u64,
    flags: u64,
    reserved_micro_usd: u64,
    reserved_tokens: u64,
    /// `request_id` -> `(usd, in_tokens, out_tokens, until_epoch)`
    holds: HashMap<String, (u64, u64, u64, f64)>,
}

impl LedgerAccount {
    fn sweep_holds(&mut self, now: f64) -> (u64, u64) {
        self.holds.retain(|_, (_, _, _, till)| *till >= now);
        let mut usd = 0u64;
        let mut tokens = 0u64;
        for &(u, tin, tout, _) in self.holds.values() {
            usd = usd.saturating_add(u);
            tokens = tokens.saturating_add(tin).saturating_add(tout);
        }
        self.reserved_micro_usd = usd;
        self.reserved_tokens = tokens;
        (usd, tokens)
    }
}

#[derive(Debug, Default)]
struct MockRedisState {
    policies: HashMap<String, String>,
    latches: HashMap<String, String>,
    cancels: HashMap<String, String>,
    emergency_stop: Option<String>,
    ledgers: HashMap<String, LedgerAccount>,
    events: HashMap<String, Vec<BTreeMap<String, String>>>,
    denied: HashMap<String, Vec<BTreeMap<String, String>>>,
    fail_writes: bool,
    renew_calls: u64,
}

#[derive(Debug, Default)]
struct MockRedis {
    state: Mutex<MockRedisState>,
}

impl MockRedis {
    fn install_run(&self, run_id: &str, token: &str, exp_offset_secs: f64) {
        let blob = json!({
            "token_hash": sha256_hex(token),
            "run_id": run_id,
            "agent_id": AGENT_ID,
            "exp": epoch_secs_f64() + exp_offset_secs,
        })
        .to_string();
        if let Ok(mut st) = self.state.lock() {
            st.policies.insert(run_id.to_owned(), blob);
        }
    }

    fn revoke_run(&self, run_id: &str) {
        if let Ok(mut st) = self.state.lock() {
            st.policies.remove(run_id);
        }
    }
}

impl RedisStore for MockRedis {
    fn get_policy(&self, run_id: &str) -> Result<Option<String>, String> {
        let st = self.state.lock().map_err(|_| "lock poisoned".to_owned())?;
        Ok(st.policies.get(run_id).cloned())
    }

    fn get_standing(
        &self,
        run_id: &str,
        _emergency_stop_key: &str,
    ) -> Result<(Option<String>, Option<String>), String> {
        let st = self.state.lock().map_err(|_| "lock poisoned".to_owned())?;
        Ok((st.latches.get(run_id).cloned(), st.emergency_stop.clone()))
    }

    fn reserve(&self, params: &ReserveParams<'_>) -> Result<ReserveVerdict, String> {
        let mut st = self.state.lock().map_err(|_| "lock poisoned".to_owned())?;
        let acct = st.ledgers.entry(params.run_id.to_owned()).or_default();
        let (held_usd, held_tokens) = acct.sweep_holds(params.now_epoch);

        if let Ok(max_req) = u64::try_from(params.max_requests)
            && max_req > 0
            && acct.requests >= max_req
        {
            return Ok(ReserveVerdict::Requests);
        }

        let mut want = i64::try_from(params.want).unwrap_or(i64::MAX);
        if params.usd_cap >= 0 {
            #[allow(clippy::cast_precision_loss)]
            let free =
                (params.usd_cap as f64) - (acct.cost_micro_usd as f64) - (held_usd as f64) - (params.in_cost as f64);
            if params.out_rate > 0.0 {
                #[allow(clippy::cast_possible_truncation)]
                let afford = (free / params.out_rate).floor() as i64;
                if afford < want {
                    want = afford;
                }
            } else if free < 0.0 {
                want = -1;
            }
        }
        if params.token_cap >= 0 {
            let used = i64::try_from(
                acct.input
                    .saturating_add(acct.output)
                    .saturating_add(acct.cache_read)
                    .saturating_add(acct.cache_write)
                    .saturating_add(held_tokens)
                    .saturating_add(params.in_tokens),
            )
            .unwrap_or(i64::MAX);
            let free = params.token_cap.saturating_sub(used);
            if free < want {
                want = free;
            }
        }

        let floor = i64::try_from(params.floor).unwrap_or(i64::MAX);
        if want < floor {
            if held_usd > 0 || held_tokens > 0 {
                return Ok(ReserveVerdict::Busy);
            }
            return Ok(ReserveVerdict::Budget);
        }

        let granted = u64::try_from(want).unwrap_or(0);
        #[allow(clippy::cast_precision_loss, clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let reserve_usd = ((params.in_cost as f64) + (granted as f64) * params.out_rate).ceil() as u64;
        acct.holds.insert(
            params.request_id.to_owned(),
            (reserve_usd, params.in_tokens, granted, params.now_epoch + params.hold_seconds),
        );
        acct.reserved_micro_usd = held_usd.saturating_add(reserve_usd);
        acct.reserved_tokens = held_tokens.saturating_add(params.in_tokens).saturating_add(granted);
        acct.requests = acct.requests.saturating_add(1);
        Ok(ReserveVerdict::Ok { granted, held_usd: reserve_usd, held_tokens: params.in_tokens.saturating_add(granted) })
    }

    fn renew_hold(&self, run_id: &str, request_id: &str, until_epoch: f64) -> Result<bool, String> {
        let mut st = self.state.lock().map_err(|_| "lock poisoned".to_owned())?;
        st.renew_calls = st.renew_calls.saturating_add(1);
        let Some(acct) = st.ledgers.get_mut(run_id) else {
            return Ok(false);
        };
        let Some(hold) = acct.holds.get_mut(request_id) else {
            return Ok(false);
        };
        if hold.3 >= until_epoch {
            return Ok(false);
        }
        hold.3 = until_epoch;
        Ok(true)
    }

    fn settle(&self, params: &SettleParams<'_>) -> Result<Option<(u64, u64)>, String> {
        let mut st = self.state.lock().map_err(|_| "lock poisoned".to_owned())?;
        let Some(acct) = st.ledgers.get_mut(params.run_id) else {
            return Ok(None);
        };
        acct.input = acct.input.saturating_add(params.input);
        acct.output = acct.output.saturating_add(params.output);
        acct.cache_read = acct.cache_read.saturating_add(params.cache_read);
        acct.cache_write = acct.cache_write.saturating_add(params.cache_write);
        acct.cost_micro_usd = acct.cost_micro_usd.saturating_add(params.cost_micro_usd);
        acct.holds.remove(params.request_id);
        let _ = acct.sweep_holds(params.now_epoch);
        if params.estimated {
            acct.estimated = acct.estimated.saturating_add(1);
        }
        acct.settled = acct.settled.saturating_add(1);
        Ok(Some((
            acct.cost_micro_usd,
            acct.input.saturating_add(acct.output).saturating_add(acct.cache_read).saturating_add(acct.cache_write),
        )))
    }

    fn record_event(&self, run_id: &str, fields: &[(String, String)], increment_flags: bool) -> Result<(), String> {
        let mut st = self.state.lock().map_err(|_| "lock poisoned".to_owned())?;
        if st.fail_writes {
            return Err("redis unavailable".to_owned());
        }
        let map: BTreeMap<String, String> = fields.iter().cloned().collect();
        st.events.entry(run_id.to_owned()).or_default().push(map);
        if increment_flags && let Some(acct) = st.ledgers.get_mut(run_id) {
            acct.flags = acct.flags.saturating_add(1);
        }
        Ok(())
    }

    fn record_denied(&self, run_id: &str, fields: &[(String, String)]) -> Result<(), String> {
        let mut st = self.state.lock().map_err(|_| "lock poisoned".to_owned())?;
        if st.fail_writes {
            return Err("redis unavailable".to_owned());
        }
        let map: BTreeMap<String, String> = fields.iter().cloned().collect();
        st.denied.entry(run_id.to_owned()).or_default().push(map);
        Ok(())
    }

    fn latch(&self, run_id: &str, reason: &str, marker: &str) -> Result<(), String> {
        let mut st = self.state.lock().map_err(|_| "lock poisoned".to_owned())?;
        if st.fail_writes {
            return Err("redis unavailable".to_owned());
        }
        st.latches.entry(run_id.to_owned()).or_insert_with(|| reason.to_owned());
        st.cancels.entry(run_id.to_owned()).or_insert_with(|| marker.to_owned());
        Ok(())
    }
}

// ---- Mock Platform & Mock Upstream ------------------------------------------------

#[derive(Debug)]
struct MockPlatform {
    grant: Mutex<Value>,
    status: Mutex<u16>,
    detail: Mutex<String>,
    down: AtomicBool,
    calls: Mutex<Vec<(String, String)>>,
}

impl MockPlatform {
    fn new(custody: &StaticCustody) -> Self {
        let ct = custody.encrypt(PROVIDER_SECRET).unwrap_or_default();
        let grant = json!({
            "run_id": RUN_ID,
            "agent_id": AGENT_ID,
            "deadline_at": "2099-01-01T00:00:00+00:00",
            "provider": {
                "id": "prov-1",
                "name": "prov",
                "dialects": ["anthropic_messages", "openai_chat", "openai_responses"],
                "base_url": "https://api.example.test/v1",
                "auth_scheme": "bearer",
                "auth_header_name": null,
                "static_headers": {"X-Team": "soc"},
                "is_internal": false,
                "request_timeout_seconds": null,
                "stream_idle_seconds": null
            },
            "credential": {"ciphertext": ct},
            "gateway": null,
            "models": {
                "claude": {
                    "upstream_id": "claude-up",
                    "dialect": "anthropic_messages",
                    "max_output_tokens": 64000,
                    "unmetered": false,
                    "price": {"input": 1.0, "output": 2.0, "cache_read": 0.1, "cache_write": 1.25},
                    "compat": {}
                },
                "gpt": {
                    "upstream_id": "gpt-up",
                    "dialect": "openai_chat",
                    "max_output_tokens": 4000,
                    "unmetered": false,
                    "price": {"input": 1.0, "output": 2.0, "cache_read": 0.1, "cache_write": 1.25},
                    "compat": {}
                },
                "resp": {
                    "upstream_id": "resp-up",
                    "dialect": "openai_responses",
                    "max_output_tokens": 4000,
                    "unmetered": false,
                    "price": {"input": 1.0, "output": 2.0, "cache_read": 0.1, "cache_write": 1.25},
                    "compat": {}
                },
                "local": {
                    "upstream_id": "llama",
                    "dialect": "openai_chat",
                    "max_output_tokens": null,
                    "unmetered": true,
                    "price": null,
                    "compat": {}
                }
            },
            "limits": {
                "max_body_bytes": 1_048_576,
                "max_requests": 1000,
                "max_concurrent": 8,
                "run_usd_cap": null,
                "run_token_cap": null
            },
            "params": {"provider_tools": []}
        });
        Self {
            grant: Mutex::new(grant),
            status: Mutex::new(200),
            detail: Mutex::new(String::new()),
            down: AtomicBool::new(false),
            calls: Mutex::new(Vec::new()),
        }
    }
}

impl PlatformClient for MockPlatform {
    fn resolve_grant(&self, run_id: &str, token_sha256: &str) -> Result<PlatformResponse, String> {
        if self.down.load(Ordering::Relaxed) {
            return Err("platform unreachable".to_owned());
        }
        if let Ok(mut calls) = self.calls.lock() {
            calls.push((run_id.to_owned(), token_sha256.to_owned()));
        }
        let status = self.status.lock().map_or(500, |s| *s);
        if status != 200 {
            let detail = self.detail.lock().map_or_else(|_| String::new(), |d| d.clone());
            return Ok(PlatformResponse {
                status,
                body: serde_json::to_vec(&json!({"detail": detail})).unwrap_or_default(),
            });
        }
        let body = self.grant.lock().map_or_else(|_| b"{}".to_vec(), |g| serde_json::to_vec(&*g).unwrap_or_default());
        Ok(PlatformResponse { status: 200, body })
    }
}

enum ScriptStep {
    Data(Vec<u8>),
    Pause(Duration),
    TimeoutTick,
    Err(String),
}

struct MockUpstreamResponse {
    status: u16,
    headers: BTreeMap<String, String>,
    steps: VecDeque<ScriptStep>,
}

impl UpstreamResponse for MockUpstreamResponse {
    fn status(&self) -> u16 {
        self.status
    }

    fn headers(&self) -> &BTreeMap<String, String> {
        &self.headers
    }

    fn next_chunk(&mut self, _poll_timeout: Duration) -> Result<ChunkEvent, ClientReadError> {
        match self.steps.pop_front() {
            None => Ok(ChunkEvent::Eof),
            Some(ScriptStep::Data(bytes)) => Ok(ChunkEvent::Data(bytes)),
            Some(ScriptStep::Pause(d)) => {
                thread::sleep(d);
                Ok(ChunkEvent::TimedOut)
            }
            Some(ScriptStep::TimeoutTick) => Ok(ChunkEvent::TimedOut),
            Some(ScriptStep::Err(m)) => Err(ClientReadError::Io(m)),
        }
    }

    fn close(&mut self) {}
}

type UpstreamHandler = Box<
    dyn Fn(&UpstreamRequest, &dyn DisconnectMonitor) -> Result<Box<dyn UpstreamResponse>, UpstreamOpenError>
        + Send
        + Sync,
>;

struct MockUpstream {
    requests: Mutex<Vec<UpstreamRequest>>,
    handler: Mutex<UpstreamHandler>,
}

impl MockUpstream {
    fn new(handler: UpstreamHandler) -> Self {
        Self { requests: Mutex::new(Vec::new()), handler: Mutex::new(handler) }
    }

    fn set_handler(&self, handler: UpstreamHandler) {
        if let Ok(mut h) = self.handler.lock() {
            *h = handler;
        }
    }

    fn json_response(status: u16, body: &Value, extra_headers: &[(&str, &str)]) -> Box<dyn UpstreamResponse> {
        let mut headers = BTreeMap::new();
        headers.insert("content-type".to_owned(), "application/json".to_owned());
        for &(k, v) in extra_headers {
            headers.insert(k.to_ascii_lowercase(), v.to_owned());
        }
        let mut steps = VecDeque::new();
        steps.push_back(ScriptStep::Data(serde_json::to_vec(body).unwrap_or_default()));
        Box::new(MockUpstreamResponse { status, headers, steps })
    }
}

impl UpstreamTransport for MockUpstream {
    fn open(
        &self,
        req: &UpstreamRequest,
        disconnect: &dyn DisconnectMonitor,
    ) -> Result<Box<dyn UpstreamResponse>, UpstreamOpenError> {
        if let Ok(mut reqs) = self.requests.lock() {
            reqs.push(req.clone());
        }
        let guard = self.handler.lock().map_err(|_| UpstreamOpenError::Unreachable("lock".to_owned()))?;
        (guard)(req, disconnect)
    }
}

fn anthropic_ok_reply() -> Value {
    json!({
        "id": "msg_1",
        "type": "message",
        "role": "assistant",
        "model": "claude-up",
        "content": [{"type": "text", "text": "ok"}],
        "stop_reason": "end_turn",
        "usage": {
            "input_tokens": 100,
            "output_tokens": 50,
            "cache_read_input_tokens": 1000,
            "cache_creation_input_tokens": 0
        }
    })
}

fn chat_ok_reply() -> Value {
    json!({
        "id": "chatcmpl-1",
        "object": "chat.completion",
        "created": 1,
        "model": "gpt-up",
        "choices": [{
            "index": 0,
            "finish_reason": "stop",
            "message": {"role": "assistant", "content": "All clear."}
        }],
        "usage": {
            "prompt_tokens": 1200,
            "completion_tokens": 34,
            "prompt_tokens_details": {"cached_tokens": 1000}
        }
    })
}

// ---- Minimal HTTP client for loopback server tests --------------------------------

#[derive(Debug)]
struct TestHttpReply {
    status: u16,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

fn send_http(addr: SocketAddr, method: &str, path: &str, headers: &[(&str, &str)], body: &[u8]) -> TestHttpReply {
    let Ok(mut stream) = TcpStream::connect(addr) else {
        return TestHttpReply { status: 0, headers: BTreeMap::new(), body: Vec::new() };
    };
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\n");
    for &(k, v) in headers {
        req.push_str(k);
        req.push_str(": ");
        req.push_str(v);
        req.push_str("\r\n");
    }
    let _ = write!(req, "Content-Length: {}\r\nConnection: close\r\n\r\n", body.len());
    let _ = stream.write_all(req.as_bytes());
    if !body.is_empty() {
        let _ = stream.write_all(body);
    }
    let _ = stream.flush();

    let mut reader = BufReader::new(stream);
    let mut status_line = String::new();
    let _ = reader.read_line(&mut status_line);
    let status = status_line.split_whitespace().nth(1).and_then(|s| s.parse::<u16>().ok()).unwrap_or(0);
    let mut resp_headers = BTreeMap::new();
    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line).unwrap_or(0);
        if n == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((k, v)) = line.trim_end().split_once(':') {
            resp_headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
        }
    }
    let mut raw_body = Vec::new();
    let _ = reader.read_to_end(&mut raw_body);

    let decoded = if resp_headers.get("transfer-encoding").is_some_and(|v| v.contains("chunked")) {
        decode_chunked(&raw_body)
    } else {
        raw_body
    };
    TestHttpReply { status, headers: resp_headers, body: decoded }
}

fn decode_chunked(mut raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    while !raw.is_empty() {
        let Some(pos) = raw.windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let size_str = String::from_utf8_lossy(raw.get(..pos).unwrap_or(&[]));
        let Ok(size) = usize::from_str_radix(size_str.trim(), 16) else {
            break;
        };
        raw = raw.get(pos.saturating_add(2)..).unwrap_or(&[]);
        if size == 0 {
            break;
        }
        if let Some(chunk) = raw.get(..size) {
            out.extend_from_slice(chunk);
        }
        raw = raw.get(size.saturating_add(2)..).unwrap_or(&[]);
    }
    out
}

struct Harness {
    agent_addr: SocketAddr,
    admin_addr: SocketAddr,
    redis: Arc<MockRedis>,
    platform: Arc<MockPlatform>,
    upstream: Arc<MockUpstream>,
    custody: Arc<StaticCustody>,
    gateway: Arc<Gateway>,
}

impl Harness {
    fn start() -> Self {
        Self::start_with_config(Config {
            platform_token: ADMIN_TOKEN.to_owned(),
            stop_retry_delays: vec![Duration::from_millis(20), Duration::from_millis(20)],
            ..Config::default()
        })
    }

    fn start_with_config(config: Config) -> Self {
        let custody = Arc::new(StaticCustody::new(CUSTODY_KEY).unwrap_or_else(|_| StaticCustody::unavailable()));
        let redis = Arc::new(MockRedis::default());
        redis.install_run(RUN_ID, RUN_TOKEN, 3600.0);
        let platform = Arc::new(MockPlatform::new(&custody));
        let upstream = Arc::new(MockUpstream::new(Box::new(|_, _| {
            Ok(MockUpstream::json_response(200, &anthropic_ok_reply(), &[]))
        })));
        let gateway = Arc::new(Gateway::new(
            config,
            Arc::clone(&redis) as Arc<dyn RedisStore>,
            Arc::clone(&platform) as Arc<dyn PlatformClient>,
            Arc::clone(&upstream) as Arc<dyn UpstreamTransport>,
            Arc::clone(&custody) as Arc<dyn lightcone::custody::CustodyProvider>,
        ));
        let Ok((agent_addr, _)) = spawn_agent_server(SocketAddr::from(([127, 0, 0, 1], 0)), Arc::clone(&gateway))
        else {
            return Self::start();
        };
        let Ok((admin_addr, _)) = spawn_admin_server(SocketAddr::from(([127, 0, 0, 1], 0)), Arc::clone(&gateway))
        else {
            return Self::start();
        };
        Self { agent_addr, admin_addr, redis, platform, upstream, custody, gateway }
    }

    fn auth_header() -> String {
        format!("Bearer run-{RUN_ID}:{RUN_TOKEN}")
    }

    fn post_anthropic(&self, body: &Value) -> TestHttpReply {
        let auth = Self::auth_header();
        let bytes = serde_json::to_vec(body).unwrap_or_default();
        send_http(
            self.agent_addr,
            "POST",
            "/anthropic/v1/messages",
            &[("Authorization", &auth), ("Content-Type", "application/json")],
            &bytes,
        )
    }

    fn post_chat(&self, body: &Value) -> TestHttpReply {
        let auth = Self::auth_header();
        let bytes = serde_json::to_vec(body).unwrap_or_default();
        send_http(
            self.agent_addr,
            "POST",
            "/openai/v1/chat/completions",
            &[("Authorization", &auth), ("Content-Type", "application/json")],
            &bytes,
        )
    }
}

#[test]
fn dual_port_healthcheck_and_admin_auth() {
    let h = Harness::start();
    // Built-in healthcheck against live agent port
    assert!(run_healthcheck(h.agent_addr.port()).is_ok());
    // Admin /healthz open, /stats requires constant-time bearer auth
    assert_eq!(send_http(h.admin_addr, "GET", "/healthz", &[], &[]).status, 200);
    assert_eq!(send_http(h.admin_addr, "GET", "/stats", &[], &[]).status, 401);
    assert_eq!(send_http(h.admin_addr, "GET", "/stats", &[("Authorization", "Bearer wrong")], &[]).status, 401);
    let admin_auth = format!("Bearer {ADMIN_TOKEN}");
    let ok_stats = send_http(h.admin_addr, "GET", "/stats", &[("Authorization", &admin_auth)], &[]);
    assert_eq!(ok_stats.status, 200);
    let stats: Value = serde_json::from_slice(&ok_stats.body).unwrap_or(Value::Null);
    assert_eq!(stats.get("custody"), Some(&Value::Bool(true)));
    assert_eq!(stats.get("inflight"), Some(&json!(0)));
    let text = String::from_utf8_lossy(&ok_stats.body);
    assert!(!text.contains(RUN_ID) && !text.contains("claude"));
}

#[test]
fn authentication_revocation_and_models_listing() {
    let h = Harness::start();

    // Missing / malformed credentials rejected before calling platform
    for hdrs in [
        vec![],
        vec![("Authorization", "Bearer nonsense")],
        vec![("Authorization", "Bearer run-not-a-uuid:tok")],
        vec![("Authorization", "Bearer run-11111111-2222-3333-4444-555555555555:wrong")],
    ] {
        let r = send_http(
            h.agent_addr,
            "POST",
            "/anthropic/v1/messages",
            &hdrs,
            br#"{"model":"claude","max_tokens":8,"messages":[]}"#,
        );
        assert_eq!(r.status, 401);
        assert_eq!(r.headers.get("x-should-retry").map(String::as_str), Some("false"));
    }
    assert_eq!(h.platform.calls.lock().map_or(99, |c| c.len()), 0);

    // x-api-key header works too
    let x_key = format!("run-{RUN_ID}:{RUN_TOKEN}");
    let r_key = send_http(
        h.agent_addr,
        "POST",
        "/anthropic/v1/messages",
        &[("x-api-key", &x_key), ("Content-Type", "application/json")],
        br#"{"model":"claude","max_tokens":16,"messages":[{"role":"user","content":"hi"}]}"#,
    );
    assert_eq!(r_key.status, 200);

    // Models listing (Anthropic & combined OpenAI)
    let auth = Harness::auth_header();
    let ant_models = send_http(h.agent_addr, "GET", "/anthropic/v1/models", &[("Authorization", &auth)], &[]);
    assert_eq!(ant_models.status, 200);
    let ant_json: Value = serde_json::from_slice(&ant_models.body).unwrap_or(Value::Null);
    assert_eq!(ant_json.get("has_more"), Some(&Value::Bool(false)));
    assert_eq!(ant_json.get("data").and_then(Value::as_array).map(Vec::len), Some(1));

    let oai_models = send_http(h.agent_addr, "GET", "/openai/v1/models", &[("Authorization", &auth)], &[]);
    assert_eq!(oai_models.status, 200);
    let oai_json: Value = serde_json::from_slice(&oai_models.body).unwrap_or(Value::Null);
    assert_eq!(oai_json.get("data").and_then(Value::as_array).map(Vec::len), Some(3));

    // Unserved path -> 404
    assert_eq!(send_http(h.agent_addr, "POST", "/openai/v1/files", &[("Authorization", &auth)], b"{}").status, 404);

    // Revocation takes effect immediately without waiting for grant cache
    h.redis.revoke_run(RUN_ID);
    let after_revoke = h.post_anthropic(&json!({"model": "claude", "max_tokens": 16, "messages": []}));
    assert_eq!(after_revoke.status, 401);
}

#[test]
fn request_rebuild_ledger_booking_and_budget_cap_latching() {
    let h = Harness::start();
    let r = h.post_anthropic(&json!({
        "model": "claude",
        "max_tokens": 512,
        "messages": [{"role": "user", "content": "hi"}],
        "service_tier": "priority"
    }));
    assert_eq!(r.status, 200);
    assert!(r.headers.contains_key("x-aegis-request-id"));

    // Verify upstream received rebuilt payload, provider secret, static header, and dropped service_tier
    if let Ok(reqs) = h.upstream.requests.lock()
        && let Some(req) = reqs.first()
    {
        assert_eq!(
            req.headers.get("authorization").map(String::as_str),
            Some(format!("Bearer {PROVIDER_SECRET}").as_str())
        );
        assert_eq!(req.headers.get("x-team").map(String::as_str), Some("soc"));
        assert_eq!(req.headers.get("accept-encoding").map(String::as_str), Some("identity"));
        let sent: Value = serde_json::from_slice(&req.payload).unwrap_or(Value::Null);
        assert_eq!(sent.get("model").and_then(Value::as_str), Some("claude-up"));
        assert!(sent.get("service_tier").is_none());
    }

    // Verify ledger booked exact tokens and cost: 100*1 + 50*2 + 1000*0.1 = 300 micro-USD
    if let Ok(st) = h.redis.state.lock()
        && let Some(acct) = st.ledgers.get(RUN_ID)
    {
        assert_eq!((acct.input, acct.output, acct.cache_read), (100, 50, 1000));
        assert_eq!(acct.cost_micro_usd, 300);
        assert_eq!((acct.reserved_micro_usd, acct.reserved_tokens), (0, 0));
        assert_eq!((acct.requests, acct.settled), (1, 1));
    }

    // Now set a tiny budget cap that cannot afford MIN_OUTPUT_TOKENS -> latches budget:cap + model_budget!
    if let Ok(mut g) = h.platform.grant.lock()
        && let Some(limits) = g.get_mut("limits").and_then(Value::as_object_mut)
    {
        limits.insert("run_usd_cap".to_owned(), json!(0.0001));
    }
    h.gateway.clear_caches();
    let refused = h.post_anthropic(
        &json!({"model": "claude", "max_tokens": 512, "messages": [{"role": "user", "content": "hi"}]}),
    );
    assert_eq!(refused.status, 403);
    assert_eq!(refused.headers.get("x-aegis-error-code").map(String::as_str), Some(CODE_BUDGET));
    assert_eq!(refused.headers.get("x-aegis-gateway-decision").map(String::as_str), Some("blocked"));
    assert!(!refused.headers.contains_key("x-aegis-stop"));
    if let Ok(st) = h.redis.state.lock() {
        assert_eq!(st.latches.get(RUN_ID).map(String::as_str), Some("budget:cap"));
        assert_eq!(st.cancels.get(RUN_ID).map(String::as_str), Some(MARKER_BUDGET));
    }
}

#[test]
fn emergency_stop_and_repeat_row_suppression() {
    let h = Harness::start();
    if let Ok(mut st) = h.redis.state.lock() {
        st.emergency_stop = Some(r#"{"reason":"drill"}"#.to_owned());
    }
    for _ in 0..4 {
        let r = h.post_anthropic(&json!({"model": "claude", "max_tokens": 16, "messages": []}));
        assert_eq!(r.status, 403);
        assert_eq!(r.headers.get("x-aegis-error-code").map(String::as_str), Some(CODE_BLOCKED));
    }
    if let Ok(st) = h.redis.state.lock() {
        let rows = st.denied.get(RUN_ID).map_or(0, Vec::len);
        assert_eq!(rows, 1);
    }
}

#[test]
fn cloudflare_guardrail_block_flag_reframe_and_stop_retry() {
    let h = Harness::start();
    let gw_ct = h.custody.encrypt(GATEWAY_TOKEN).unwrap_or_default();
    if let Ok(mut g) = h.platform.grant.lock()
        && let Some(obj) = g.as_object_mut()
    {
        obj.insert(
            "gateway".to_owned(),
            json!({
                "id": "gw-1",
                "name": "edge-guard",
                "kind": CLOUDFLARE,
                "config": {"account_id": "0123456789abcdef0123456789abcdef", "gateway_id": "soc-prod"},
                "provider_slug": "openai",
                "key_mode": "pass_through",
                "log_payloads": false,
                "cache_enabled": false,
                "auth_ciphertext": gw_ct
            }),
        );
    }
    h.gateway.clear_caches();

    // 1. Flagged whole response to stream=true -> reframed as SSE, flag recorded, run NOT stopped!
    h.upstream.set_handler(Box::new(|_, _| {
        let finding =
            json!({"action": "FLAG", "findings": [{"policy_ids": ["pii_watch"], "check": "RESPONSE"}]}).to_string();
        Ok(MockUpstream::json_response(200, &chat_ok_reply(), &[("cf-aig-dlp", &finding)]))
    }));
    let reframed =
        h.post_chat(&json!({"model": "gpt", "stream": true, "messages": [{"role": "user", "content": "hi"}]}));
    assert_eq!(reframed.status, 200);
    assert!(reframed.headers.get("content-type").is_some_and(|v| v.starts_with("text/event-stream")));
    assert!(String::from_utf8_lossy(&reframed.body).contains("[DONE]"));
    if let Ok(st) = h.redis.state.lock() {
        assert_eq!(st.ledgers.get(RUN_ID).map(|a| a.flags), Some(1));
        let ev = st.events.get(RUN_ID).and_then(|v| v.first());
        assert_eq!(ev.and_then(|e| e.get("reframed")).map(String::as_str), Some("1"));
        assert_eq!(ev.and_then(|e| e.get("flagged")).map(String::as_str), Some("1"));
        assert_eq!(ev.and_then(|e| e.get("route")).map(String::as_str), Some(CLOUDFLARE));
    }

    // 2. Prompt block 2016 while Redis writes are temporarily failing -> holds in-process and retries until written!
    let redis_clone = Arc::clone(&h.redis);
    h.upstream.set_handler(Box::new(move |_, _| {
        if let Ok(mut st) = redis_clone.state.lock() {
            st.fail_writes = true;
        }
        let body = json!({
            "success": false,
            "errors": [{"code": 2016, "message": format!("Blocked with {PROVIDER_SECRET} and {GATEWAY_TOKEN}")}]
        });
        Ok(MockUpstream::json_response(400, &body, &[]))
    }));
    let blocked = h.post_chat(&json!({"model": "gpt", "messages": [{"role": "user", "content": "jailbreak"}]}));
    assert_eq!(blocked.status, 403);
    assert_eq!(blocked.headers.get("x-aegis-error-code").map(String::as_str), Some(CODE_BLOCKED));
    assert_eq!(blocked.headers.get("x-aegis-stop").map(String::as_str), Some("guardrail"));
    assert_eq!(h.gateway.unwritten_count(), 1);

    // While Redis is still failing, the run is ALREADY refused in-process without dialing upstream!
    let upstream_before = h.upstream.requests.lock().map_or(0, |r| r.len());
    let blocked_again = h.post_chat(&json!({"model": "gpt", "messages": [{"role": "user", "content": "again"}]}));
    assert_eq!(blocked_again.status, 403);
    assert_eq!(blocked_again.headers.get("x-aegis-stop").map(String::as_str), Some("guardrail"));
    assert_eq!(h.upstream.requests.lock().map_or(0, |r| r.len()), upstream_before);

    // Restore Redis -> background stop-retry loop flushes latch, cancel marker, and scrubbed denied row!
    if let Ok(mut st) = h.redis.state.lock() {
        st.fail_writes = false;
    }
    // Wait briefly for retry thread (or re-trigger on call if retries finished)
    thread::sleep(Duration::from_millis(80));
    if h.gateway.unwritten_count() > 0 {
        let _ = h.post_chat(&json!({"model": "gpt", "messages": []}));
        thread::sleep(Duration::from_millis(80));
    }
    assert_eq!(h.gateway.unwritten_count(), 0);
    if let Ok(st) = h.redis.state.lock() {
        assert_eq!(st.latches.get(RUN_ID).map(String::as_str), Some("blocked:guardrail"));
        assert_eq!(st.cancels.get(RUN_ID).map(String::as_str), Some(MARKER_BLOCKED));
        let denied_json = serde_json::to_string(&st.denied.get(RUN_ID)).unwrap_or_default();
        assert!(!denied_json.contains(PROVIDER_SECRET));
        assert!(!denied_json.contains(GATEWAY_TOKEN));
        assert!(denied_json.contains("[redacted]"));
    }
}

#[test]
fn streaming_sse_keepalive_and_hold_renewal() {
    let cfg = Config {
        platform_token: ADMIN_TOKEN.to_owned(),
        keepalive_seconds: 0.02,
        hold_renew_seconds: 0.02,
        ..Config::default()
    };
    let h = Harness::start_with_config(cfg);

    let ev1 =
        b"data: {\"id\":\"1\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"hi\"},\"finish_reason\":null}]}\n\n"
            .to_vec();
    let ev2 = b"data: {\"id\":\"1\",\"choices\":[],\"usage\":{\"prompt_tokens\":50,\"completion_tokens\":10}}\n\ndata: [DONE]\n\n".to_vec();
    let split = 10usize;
    let part_a = ev1.get(..split).unwrap_or(&[]).to_vec();
    let part_b = ev1.get(split..).unwrap_or(&[]).to_vec();

    h.upstream.set_handler(Box::new(move |_, _| {
        let mut headers = BTreeMap::new();
        headers.insert("content-type".to_owned(), "text/event-stream".to_owned());
        let mut steps = VecDeque::new();
        // Mid-event timeout tick must NOT inject keep-alive!
        steps.push_back(ScriptStep::Data(part_a.clone()));
        steps.push_back(ScriptStep::Pause(Duration::from_millis(25)));
        steps.push_back(ScriptStep::Data(part_b.clone()));
        // Boundary timeout tick MUST inject keep-alive AND trigger hold renewal!
        steps.push_back(ScriptStep::Pause(Duration::from_millis(25)));
        steps.push_back(ScriptStep::Data(ev2.clone()));
        Ok(Box::new(MockUpstreamResponse { status: 200, headers, steps }))
    }));

    let r = h.post_chat(&json!({"model": "gpt", "stream": true, "messages": [{"role": "user", "content": "hi"}]}));
    assert_eq!(r.status, 200);
    let body_str = String::from_utf8_lossy(&r.body);
    // Keep-alive appears AFTER ev1, never inside ev1!
    let ev1_str = String::from_utf8_lossy(&ev1);
    assert!(body_str.starts_with(&format!("{ev1_str}: keep-alive\n\n")));
    assert!(body_str.contains("[DONE]"));

    if let Ok(st) = h.redis.state.lock() {
        assert!(st.renew_calls >= 1);
        assert_eq!(st.ledgers.get(RUN_ID).map(|a| (a.input, a.output)), Some((50, 10)));
    }
    assert_eq!(h.gateway.inflight_count(), 0);
}

#[test]
fn secret_scrubbing_and_provider_401_masking() {
    let h = Harness::start();
    // Provider 401 -> 403 aegis_provider_auth, never echoes provider message
    h.upstream.set_handler(Box::new(|_, _| {
        Ok(MockUpstream::json_response(401, &json!({"error": {"message": "Incorrect API key"}}), &[]))
    }));
    let r401 = h.post_anthropic(&json!({"model": "claude", "max_tokens": 16, "messages": []}));
    assert_eq!(r401.status, 403);
    assert!(!String::from_utf8_lossy(&r401.body).contains("Incorrect API key"));

    // Provider 500 quoting secret -> secret scrubbed with [redacted]
    h.upstream.set_handler(Box::new(|_, _| {
        Ok(MockUpstream::json_response(500, &json!({"error": format!("bad {PROVIDER_SECRET}")}), &[]))
    }));
    let r500 = h.post_anthropic(&json!({"model": "claude", "max_tokens": 16, "messages": []}));
    assert_eq!(r500.status, 500);
    let text = String::from_utf8_lossy(&r500.body);
    assert!(!text.contains(PROVIDER_SECRET) && text.contains("[redacted]"));

    // Redirect 302 -> 502 (never followed)
    h.upstream.set_handler(Box::new(|_, _| {
        Ok(MockUpstream::json_response(302, &json!({}), &[("location", "https://elsewhere.invalid/v1")]))
    }));
    let r302 = h.post_anthropic(&json!({"model": "claude", "max_tokens": 16, "messages": []}));
    assert_eq!(r302.status, 502);
}

#[test]
fn resp2_client_roundtrip_over_loopback_tcp() {
    let Ok(listener) = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0))) else {
        return;
    };
    let Ok(addr) = listener.local_addr() else {
        return;
    };
    let _server = thread::spawn(move || {
        for stream in listener.incoming().take(1).flatten() {
            let mut reader = BufReader::new(stream.try_clone().unwrap_or(stream));
            // Read GET command (array of 2) -> return bulk string
            for _ in 0..5 {
                let mut line = String::new();
                let _ = reader.read_line(&mut line);
            }
            let _ = reader.get_mut().write_all(b"$18\r\n{\"token_hash\":\"x\"}\r\n");
            let _ = reader.get_mut().flush();
            // Read MGET command (array of 3) -> return 2-element array [null, "halted"]
            for _ in 0..7 {
                let mut line = String::new();
                let _ = reader.read_line(&mut line);
            }
            let _ = reader.get_mut().write_all(b"*2\r\n$-1\r\n$6\r\nhalted\r\n");
            let _ = reader.get_mut().flush();
        }
    });

    let url = format!("redis://127.0.0.1:{}/0", addr.port());
    let client = RespClient::new(&url);
    assert!(client.is_ok());
    let Ok(client) = client else { return };
    assert_eq!(client.get_policy(RUN_ID), Ok(Some(r#"{"token_hash":"x"}"#.to_owned())));
    assert_eq!(client.get_standing(RUN_ID, "autonomy:emergency_stop"), Ok((None, Some("halted".to_owned()))));
}

#[test]
fn response_stage_guardrail_block_books_worst_case_estimate() {
    let h = Harness::start();
    let gw_ct = h.custody.encrypt(GATEWAY_TOKEN).unwrap_or_default();
    if let Ok(mut g) = h.platform.grant.lock()
        && let Some(obj) = g.as_object_mut()
    {
        obj.insert(
            "gateway".to_owned(),
            json!({
                "id": "gw-1",
                "name": "edge-guard",
                "kind": CLOUDFLARE,
                "config": {"account_id": "0123456789abcdef0123456789abcdef", "gateway_id": "soc-prod"},
                "provider_slug": "openai",
                "key_mode": "pass_through",
                "auth_ciphertext": gw_ct
            }),
        );
    }
    h.gateway.clear_caches();
    h.upstream.set_handler(Box::new(|_, _| {
        let body = json!({"success": false, "errors": [{"code": 2017, "message": "Response blocked"}]});
        Ok(MockUpstream::json_response(400, &body, &[]))
    }));
    let req_body =
        json!({"model": "gpt", "max_completion_tokens": 500, "messages": [{"role": "user", "content": "hi"}]});
    let est_in =
        usage::estimate_input(u64::try_from(serde_json::to_vec(&req_body).unwrap_or_default().len()).unwrap_or(0), 0);
    let r = h.post_chat(&req_body);
    assert_eq!(r.status, 403);
    if let Ok(st) = h.redis.state.lock()
        && let Some(acct) = st.ledgers.get(RUN_ID)
    {
        assert_eq!(acct.input, est_in);
        assert_eq!(acct.output, 500);
        assert_eq!(acct.estimated, 1);
        assert!(acct.cost_micro_usd > 0);
        assert_eq!(acct.reserved_micro_usd, 0);
    }
}

#[test]
fn stream_idle_timeout_and_upstream_stream_error_emit_sse_errors() {
    let cfg = Config {
        platform_token: ADMIN_TOKEN.to_owned(),
        keepalive_seconds: 0.01,
        stream_idle_seconds: 0.04,
        ..Config::default()
    };
    let h = Harness::start_with_config(cfg);

    // 1. Idle timeout emits Anthropic SSE error event and marks outcome=timeout.
    h.upstream.set_handler(Box::new(|_, _| {
        let mut headers = BTreeMap::new();
        headers.insert("content-type".to_owned(), "text/event-stream".to_owned());
        let mut steps = VecDeque::new();
        steps.push_back(ScriptStep::Data(b"event: ping\ndata: {\"type\":\"ping\"}\n\n".to_vec()));
        steps.push_back(ScriptStep::Pause(Duration::from_millis(60)));
        steps.push_back(ScriptStep::TimeoutTick);
        Ok(Box::new(MockUpstreamResponse { status: 200, headers, steps }))
    }));
    let r_idle = h.post_anthropic(&json!({"model": "claude", "max_tokens": 32, "stream": true, "messages": []}));
    assert_eq!(r_idle.status, 200);
    let body = String::from_utf8_lossy(&r_idle.body);
    assert!(body.contains("event: error") && body.contains("stopped sending"));

    // 2. Mid-stream upstream error emits SSE error event and marks outcome=upstream_error.
    h.upstream.set_handler(Box::new(|_, _| {
        let mut headers = BTreeMap::new();
        headers.insert("content-type".to_owned(), "text/event-stream".to_owned());
        let mut steps = VecDeque::new();
        steps.push_back(ScriptStep::Err("connection reset".to_owned()));
        Ok(Box::new(MockUpstreamResponse { status: 200, headers, steps }))
    }));
    let r_err = h.post_anthropic(&json!({"model": "claude", "max_tokens": 32, "stream": true, "messages": []}));
    assert_eq!(r_err.status, 200);
    assert!(String::from_utf8_lossy(&r_err.body).contains("closed the stream"));
}

#[test]
fn budget_held_returns_429_without_latching_and_request_cap_latches() {
    let h = Harness::start();
    // Seed a live hold that consumes the USD cap -> 429 retry-after=2 without latching!
    if let Ok(mut st) = h.redis.state.lock() {
        let acct = st.ledgers.entry(RUN_ID.to_owned()).or_default();
        acct.holds.insert("req_live".to_owned(), (1_000_000, 0, 0, epoch_secs_f64() + 600.0));
    }
    if let Ok(mut g) = h.platform.grant.lock()
        && let Some(limits) = g.get_mut("limits").and_then(Value::as_object_mut)
    {
        limits.insert("run_usd_cap".to_owned(), json!(1.0));
    }
    h.gateway.clear_caches();
    let held = h.post_anthropic(&json!({"model": "claude", "max_tokens": 64, "messages": []}));
    assert_eq!(held.status, 429);
    assert_eq!(held.headers.get("retry-after").map(String::as_str), Some("2"));
    assert_eq!(held.headers.get("x-should-retry").map(String::as_str), Some("true"));
    if let Ok(st) = h.redis.state.lock() {
        assert!(!st.latches.contains_key(RUN_ID));
    }

    // Now clear holds and enforce max_requests = 1 -> 1st succeeds, 2nd latches budget:requests!
    if let Ok(mut st) = h.redis.state.lock()
        && let Some(acct) = st.ledgers.get_mut(RUN_ID)
    {
        acct.holds.clear();
        acct.reserved_micro_usd = 0;
    }
    if let Ok(mut g) = h.platform.grant.lock()
        && let Some(limits) = g.get_mut("limits").and_then(Value::as_object_mut)
    {
        limits.insert("max_requests".to_owned(), json!(1));
    }
    h.gateway.clear_caches();
    assert_eq!(h.post_anthropic(&json!({"model": "claude", "max_tokens": 64, "messages": []})).status, 200);
    let capped = h.post_anthropic(&json!({"model": "claude", "max_tokens": 64, "messages": []}));
    assert_eq!(capped.status, 403);
    if let Ok(st) = h.redis.state.lock() {
        assert_eq!(st.latches.get(RUN_ID).map(String::as_str), Some("budget:requests"));
        assert_eq!(st.cancels.get(RUN_ID).map(String::as_str), Some(MARKER_BUDGET));
    }
}

#[test]
fn caller_abandonment_before_first_byte_books_worst_case() {
    let h = Harness::start();
    let reached = Arc::new(AtomicBool::new(false));
    let reached_clone = Arc::clone(&reached);
    h.upstream.set_handler(Box::new(move |_, disconnect| {
        reached_clone.store(true, Ordering::Release);
        for _ in 0..100 {
            if disconnect.is_disconnected() {
                return Err(UpstreamOpenError::Abandoned);
            }
            thread::sleep(Duration::from_millis(10));
        }
        Ok(MockUpstream::json_response(200, &anthropic_ok_reply(), &[]))
    }));

    let body_val = json!({"model": "claude", "max_tokens": 512, "messages": []});
    let body_bytes = serde_json::to_vec(&body_val).unwrap_or_default();
    let est_in = usage::estimate_input(u64::try_from(body_bytes.len()).unwrap_or(0), 0);

    let sock_ok = TcpStream::connect(h.agent_addr);
    assert!(sock_ok.is_ok());
    if let Ok(mut sock) = sock_ok {
        let req = format!(
            "POST /anthropic/v1/messages HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            Harness::auth_header(),
            body_bytes.len()
        );
        let _ = sock.write_all(req.as_bytes());
        let _ = sock.write_all(&body_bytes);
        let _ = sock.flush();
        for _ in 0..100 {
            if reached.load(Ordering::Acquire) {
                break;
            }
            thread::sleep(Duration::from_millis(5));
        }
        drop(sock);
    }

    for _ in 0..100 {
        if h.gateway.inflight_count() == 0
            && h.redis.state.lock().ok().and_then(|s| s.ledgers.get(RUN_ID).map(|a| a.settled)) == Some(1)
        {
            break;
        }
        thread::sleep(Duration::from_millis(15));
    }

    let st_lock = h.redis.state.lock();
    assert!(st_lock.is_ok());
    if let Ok(st) = st_lock {
        let acct = st.ledgers.get(RUN_ID);
        assert!(acct.is_some());
        if let Some(acct) = acct {
            assert_eq!((acct.input, acct.output, acct.estimated, acct.settled), (est_in, 512, 1, 1));
            assert_eq!((acct.reserved_micro_usd, acct.reserved_tokens), (0, 0));
        }
        assert_eq!(
            st.events.get(RUN_ID).and_then(|v| v.first()).and_then(|e| e.get("outcome")).map(String::as_str),
            Some("client_closed")
        );
        assert!(st.denied.get(RUN_ID).is_none_or(Vec::is_empty));
    }
}

#[test]
fn caller_abandonment_mid_buffered_body_books_worst_case() {
    let h = Harness::start();
    let trickle_started = Arc::new(AtomicBool::new(false));
    let ts_clone = Arc::clone(&trickle_started);
    h.upstream.set_handler(Box::new(move |_, _| {
        ts_clone.store(true, Ordering::Release);
        let mut headers = BTreeMap::new();
        headers.insert("content-type".to_owned(), "application/json".to_owned());
        let mut steps = VecDeque::new();
        steps.push_back(ScriptStep::Data(br#"{"id":"msg_1","type":"message","#.to_vec()));
        for _ in 0..20 {
            steps.push_back(ScriptStep::Pause(Duration::from_millis(25)));
        }
        Ok(Box::new(MockUpstreamResponse { status: 200, headers, steps }))
    }));

    let body_val = json!({"model": "claude", "max_tokens": 512, "messages": []});
    let body_bytes = serde_json::to_vec(&body_val).unwrap_or_default();
    let est_in = usage::estimate_input(u64::try_from(body_bytes.len()).unwrap_or(0), 0);

    let sock_ok = TcpStream::connect(h.agent_addr);
    assert!(sock_ok.is_ok());
    if let Ok(mut sock) = sock_ok {
        let req = format!(
            "POST /anthropic/v1/messages HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            Harness::auth_header(),
            body_bytes.len()
        );
        let _ = sock.write_all(req.as_bytes());
        let _ = sock.write_all(&body_bytes);
        let _ = sock.flush();
        for _ in 0..100 {
            if trickle_started.load(Ordering::Acquire) {
                break;
            }
            thread::sleep(Duration::from_millis(5));
        }
        thread::sleep(Duration::from_millis(20));
        drop(sock);
    }

    for _ in 0..100 {
        if h.gateway.inflight_count() == 0
            && h.redis.state.lock().ok().and_then(|s| s.ledgers.get(RUN_ID).map(|a| a.settled)) == Some(1)
        {
            break;
        }
        thread::sleep(Duration::from_millis(15));
    }

    let st_lock = h.redis.state.lock();
    assert!(st_lock.is_ok());
    if let Ok(st) = st_lock {
        let acct = st.ledgers.get(RUN_ID);
        assert!(acct.is_some());
        if let Some(acct) = acct {
            assert_eq!((acct.input, acct.output, acct.estimated, acct.settled), (est_in, 512, 1, 1));
            assert_eq!((acct.reserved_micro_usd, acct.reserved_tokens), (0, 0));
        }
        assert_eq!(
            st.events.get(RUN_ID).and_then(|v| v.first()).and_then(|e| e.get("outcome")).map(String::as_str),
            Some("client_closed")
        );
    }
}

#[test]
fn unsendable_header_refuses_for_good_and_records_refused_outcome_before_finish() {
    let h = Harness::start();
    if let Ok(mut g) = h.platform.grant.lock()
        && let Some(prov) = g.get_mut("provider").and_then(Value::as_object_mut)
    {
        prov.insert("static_headers".to_owned(), json!({"X-Team": "s\u{00e9}curit\u{00e9}"}));
    }
    h.gateway.clear_caches();

    let r = h.post_anthropic(&json!({"model": "claude", "max_tokens": 32, "messages": []}));
    assert_eq!(r.status, 403);
    assert_eq!(r.headers.get("x-should-retry").map(String::as_str), Some("false"));
    assert_eq!(h.upstream.requests.lock().map_or(99, |v| v.len()), 0);
    assert_eq!(h.gateway.inflight_count(), 0);
    if let Ok(st) = h.redis.state.lock() {
        assert_eq!(
            st.denied.get(RUN_ID).and_then(|v| v.first()).and_then(|d| d.get("reason")).map(String::as_str),
            Some("route_invalid")
        );
        // Critical parity check: event outcome recorded in finish() must be refused:route_invalid, NOT "ok"!
        assert_eq!(
            st.events.get(RUN_ID).and_then(|v| v.first()).and_then(|e| e.get("outcome")).map(String::as_str),
            Some("refused:route_invalid")
        );
        assert_eq!(st.ledgers.get(RUN_ID).map(|a| a.reserved_micro_usd), Some(0));
    }
}

#[derive(Debug)]
struct CountingCustody {
    inner: StaticCustody,
    decrypt_calls: AtomicU64,
}

impl CustodyProvider for CountingCustody {
    fn custody_available(&self) -> bool {
        self.inner.custody_available()
    }

    fn decrypt_gateway_secret(&self, ciphertext: &str) -> Result<String, CustodyUnavailable> {
        self.decrypt_calls.fetch_add(1, Ordering::Relaxed);
        self.inner.decrypt_gateway_secret(ciphertext)
    }
}

#[test]
fn cached_grant_decrypts_provider_secret_once_across_calls_and_redacts_debug() {
    let static_custody = StaticCustody::new(CUSTODY_KEY).unwrap_or_else(|_| StaticCustody::unavailable());
    let platform = Arc::new(MockPlatform::new(&static_custody));
    let counting = Arc::new(CountingCustody { inner: static_custody, decrypt_calls: AtomicU64::new(0) });
    let redis = Arc::new(MockRedis::default());
    redis.install_run(RUN_ID, RUN_TOKEN, 3600.0);
    let upstream =
        Arc::new(MockUpstream::new(Box::new(|_, _| Ok(MockUpstream::json_response(200, &anthropic_ok_reply(), &[])))));
    let gw = Arc::new(Gateway::new(
        Config { platform_token: ADMIN_TOKEN.to_owned(), ..Config::default() },
        Arc::clone(&redis) as Arc<dyn RedisStore>,
        Arc::clone(&platform) as Arc<dyn PlatformClient>,
        Arc::clone(&upstream) as Arc<dyn UpstreamTransport>,
        Arc::clone(&counting) as Arc<dyn CustodyProvider>,
    ));
    let Ok((agent_addr, _)) = spawn_agent_server(SocketAddr::from(([127, 0, 0, 1], 0)), Arc::clone(&gw)) else {
        return;
    };

    let auth = Harness::auth_header();
    let payload = br#"{"model":"claude","max_tokens":16,"messages":[]}"#;
    for _ in 0..5 {
        let r = send_http(
            agent_addr,
            "POST",
            "/anthropic/v1/messages",
            &[("Authorization", &auth), ("Content-Type", "application/json")],
            payload,
        );
        assert_eq!(r.status, 200);
    }
    // 5 requests during GRANT_TTL: 1 platform resolve + 1 Fernet decrypt!
    assert_eq!(platform.calls.lock().map_or(99, |c| c.len()), 1);
    assert_eq!(counting.decrypt_calls.load(Ordering::Relaxed), 1);

    // Verify UpstreamRequest Debug redacts secrets!
    if let Ok(reqs) = upstream.requests.lock()
        && let Some(req) = reqs.first()
    {
        let dbg = format!("{req:?}");
        assert!(!dbg.contains(PROVIDER_SECRET));
        assert!(dbg.contains("[REDACTED]"));
    }
}

#[test]
fn http_hardening_rejects_smuggling_bad_json_and_wrong_methods() {
    let h = Harness::start();
    let auth = Harness::auth_header();

    // 1. Ambiguous Content-Length + Transfer-Encoding: chunked -> 400 Bad Request
    if let Ok(mut sock) = TcpStream::connect(h.agent_addr) {
        let _ = sock.write_all(
            b"POST /anthropic/v1/messages HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 2\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
        );
        let _ = sock.flush();
        let mut resp = String::new();
        let _ = sock.read_to_string(&mut resp);
        assert!(resp.starts_with("HTTP/1.1 400 "));
    }

    // 2. Non-chunked Transfer-Encoding -> 400 Bad Request
    if let Ok(mut sock) = TcpStream::connect(h.agent_addr) {
        let _ = sock
            .write_all(b"POST /anthropic/v1/messages HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: gzip\r\n\r\n");
        let _ = sock.flush();
        let mut resp = String::new();
        let _ = sock.read_to_string(&mut resp);
        assert!(resp.starts_with("HTTP/1.1 400 "));
    }

    // 3. Space before colon in header name -> 400 Bad Request
    if let Ok(mut sock) = TcpStream::connect(h.agent_addr) {
        let _ = sock.write_all(b"GET /healthz HTTP/1.1\r\nHost : 127.0.0.1\r\n\r\n");
        let _ = sock.flush();
        let mut resp = String::new();
        let _ = sock.read_to_string(&mut resp);
        assert!(resp.starts_with("HTTP/1.1 400 "));
    }

    // 4. Method Not Allowed -> 405 with Allow header
    let wrong_method = send_http(h.agent_addr, "GET", "/anthropic/v1/messages", &[("Authorization", &auth)], &[]);
    assert_eq!(wrong_method.status, 405);
    assert_eq!(wrong_method.headers.get("allow").map(String::as_str), Some("POST"));

    // 5. Malformed JSON, NaN, 1e999, -1e999, deep nesting, non-object JSON -> 400
    let deep = "[".repeat(1000);
    for raw in [
        b"{not json".as_slice(),
        br#"{"model": NaN}"#.as_slice(),
        br#"{"model":"gpt","temperature":1e999,"messages":[]}"#.as_slice(),
        br#"{"model":"gpt","temperature":-1e999,"messages":[]}"#.as_slice(),
        b"[]".as_slice(),
        br#""x""#.as_slice(),
        deep.as_bytes(),
    ] {
        let r = send_http(
            h.agent_addr,
            "POST",
            "/openai/v1/chat/completions",
            &[("Authorization", &auth), ("Content-Type", "application/json")],
            raw,
        );
        assert_eq!(r.status, 400);
    }

    // 6. Compressed request body -> 400
    let gzip_r = send_http(
        h.agent_addr,
        "POST",
        "/openai/v1/chat/completions",
        &[("Authorization", &auth), ("Content-Type", "application/json"), ("Content-Encoding", "gzip")],
        br#"{"model":"gpt","messages":[]}"#,
    );
    assert_eq!(gzip_r.status, 400);
}

#[test]
fn dial_pool_reuses_and_isolates_by_policy_key() {
    let Ok(listener) = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0))) else {
        return;
    };
    let Ok(addr) = listener.local_addr() else {
        return;
    };
    let _accept = thread::spawn(move || {
        for _ in listener.incoming().take(1).flatten() {
            thread::sleep(Duration::from_millis(200));
        }
    });

    let pool = DialPool::new();
    let key_a = PoolKey {
        scheme: "http".to_owned(),
        host: "127.0.0.1".to_owned(),
        port: addr.port(),
        allowed_cidrs: vec!["10.0.0.0/8".to_owned()],
        is_internal: true,
        proxy_url: None,
    };
    let key_b = PoolKey { allowed_cidrs: vec!["172.16.0.0/12".to_owned()], ..key_a.clone() };

    if let Ok(sock) = TcpStream::connect(addr) {
        pool.put(key_a.clone(), DialStream::Plain(sock), false);
    }
    // Different policy CIDR scope must NOT receive socket from key_a!
    assert!(pool.take(&key_b).is_none());
    // Same policy scope DOES reuse socket!
    assert!(pool.take(&key_a).is_some());
    assert!(pool.take(&key_a).is_none());
}

#[test]
fn f1_idle_connections_cannot_starve_other_peers_or_healthcheck() {
    let custody = Arc::new(StaticCustody::new(CUSTODY_KEY).unwrap_or_else(|_| StaticCustody::unavailable()));
    let redis = Arc::new(MockRedis::default());
    redis.install_run(RUN_ID, RUN_TOKEN, 3600.0);
    let platform = Arc::new(MockPlatform::new(&custody));
    let upstream =
        Arc::new(MockUpstream::new(Box::new(|_, _| Ok(MockUpstream::json_response(200, &anthropic_ok_reply(), &[])))));
    let config = Config {
        platform_token: ADMIN_TOKEN.to_owned(),
        agent_head_deadline: Duration::from_millis(350),
        max_inflight: 32,
        ..Config::default()
    };
    let gw = Arc::new(Gateway::new(
        config,
        Arc::clone(&redis) as Arc<dyn RedisStore>,
        Arc::clone(&platform) as Arc<dyn PlatformClient>,
        Arc::clone(&upstream) as Arc<dyn UpstreamTransport>,
        Arc::clone(&custody) as Arc<dyn CustodyProvider>,
    ));
    // Bind dual-stack [::]:0 so ::1 and 127.0.0.1 present distinct peer IPs to the listener.
    let dual_stack = spawn_agent_server(SocketAddr::from(([0u16; 8], 0)), Arc::clone(&gw));
    let (port, has_dual_stack) = if let Ok((bound, _)) = dual_stack {
        (bound.port(), true)
    } else {
        let Ok((bound, _)) = spawn_agent_server(SocketAddr::from(([127, 0, 0, 1], 0)), Arc::clone(&gw)) else {
            return;
        };
        (bound.port(), false)
    };

    // 1. Open 24 idle connections from one peer IP (::1 if dual-stack, else 127.0.0.1) — exceeds MAX_PRE_HEAD_PER_IP=16.
    let attacker_target = if has_dual_stack {
        SocketAddr::from(([0, 0, 0, 0, 0, 0, 0, 1], port))
    } else {
        SocketAddr::from(([127, 0, 0, 1], port))
    };
    let mut attacker_conns = Vec::new();
    for _ in 0..24 {
        if let Ok(s) = TcpStream::connect(attacker_target) {
            let _ = s.set_read_timeout(Some(Duration::from_millis(800)));
            attacker_conns.push(s);
        }
    }
    thread::sleep(Duration::from_millis(40));

    // When dual-stack is available, a distinct peer (127.0.0.1) succeeds immediately with 200 OK AND healthcheck passes!
    if has_dual_stack {
        let auth = Harness::auth_header();
        let ok = send_http(
            SocketAddr::from(([127, 0, 0, 1], port)),
            "POST",
            "/anthropic/v1/messages",
            &[("Authorization", &auth), ("Content-Type", "application/json")],
            br#"{"model":"claude","max_tokens":16,"messages":[{"role":"user","content":"hi"}]}"#,
        );
        assert_eq!(ok.status, 200);
        assert!(run_healthcheck(port).is_ok());
    }

    // 2. Excess connections above per-IP limit got immediate 503s, and held idle connections expire quickly with 408.
    let mut saw_503 = 0usize;
    let mut saw_408 = 0usize;
    for mut s in attacker_conns {
        let mut resp = String::new();
        let _ = s.read_to_string(&mut resp);
        if resp.starts_with("HTTP/1.1 503 ") {
            saw_503 = saw_503.saturating_add(1);
        } else if resp.starts_with("HTTP/1.1 408 ") {
            saw_408 = saw_408.saturating_add(1);
        }
    }
    assert!(saw_503 >= 8, "expected excess idle connections above per-IP cap to get immediate 503 (got {saw_503})");
    assert!(saw_408 >= 1, "expected held idle connections to expire with 408 on short head deadline (got {saw_408})");

    // 3. After the short head deadline expires, the listener immediately serves requests and healthcheck cleanly.
    assert!(run_healthcheck(port).is_ok());
}

#[test]
fn f2_run_token_cap_counts_prompt_cache_tokens() {
    let h = Harness::start();
    if let Ok(mut g) = h.platform.grant.lock()
        && let Some(limits) = g.get_mut("limits").and_then(Value::as_object_mut)
    {
        limits.insert("run_token_cap".to_owned(), json!(500));
        limits.insert("run_usd_cap".to_owned(), Value::Null);
    }
    h.gateway.clear_caches();

    // Unmetered/cached response: tiny uncached input/output (10 + 10), large cache_read (1000).
    h.upstream.set_handler(Box::new(|_, _| {
        Ok(MockUpstream::json_response(
            200,
            &json!({
                "id": "msg_cache",
                "type": "message",
                "role": "assistant",
                "model": "claude-up",
                "content": [{"type": "text", "text": "ok"}],
                "stop_reason": "end_turn",
                "usage": {
                    "input_tokens": 10,
                    "output_tokens": 10,
                    "cache_read_input_tokens": 1000,
                    "cache_creation_input_tokens": 0
                }
            }),
            &[],
        ))
    }));

    let first = h.post_anthropic(&json!({
        "model": "claude",
        "max_tokens": 256,
        "messages": [{"role": "user", "content": "hi"}]
    }));
    assert_eq!(first.status, 200);

    // Total metered tokens = 10 + 10 + 1000 = 1020 > 500 -> run must be latched immediately!
    if let Ok(st) = h.redis.state.lock() {
        assert_eq!(st.latches.get(RUN_ID).map(String::as_str), Some("budget:cap"));
    }

    let second = h.post_anthropic(&json!({
        "model": "claude",
        "max_tokens": 256,
        "messages": [{"role": "user", "content": "again"}]
    }));
    assert_eq!(second.status, 403);
    assert_eq!(second.headers.get("x-aegis-error-code").map(String::as_str), Some(CODE_BUDGET));
}

#[test]
fn f3_json_complexity_and_body_memory_budget_rejected() {
    // 1. Element-heavy JSON array on count_tokens rejected with 400 before parsing full Value tree.
    let h = Harness::start();
    let mut raw = String::from(r#"{"model":"claude","messages":["#);
    for i in 0..200_005 {
        if i > 0 {
            raw.push(',');
        }
        raw.push('0');
    }
    raw.push_str("]}");

    let auth = Harness::auth_header();
    let r = send_http(
        h.agent_addr,
        "POST",
        "/anthropic/v1/messages/count_tokens",
        &[("Authorization", &auth), ("Content-Type", "application/json")],
        raw.as_bytes(),
    );
    assert_eq!(r.status, 400);
    assert_eq!(h.upstream.requests.lock().map_or(99, |v| v.len()), 0);

    // 2. Process-wide body memory budget returns 429 when exceeded.
    let small_mem = Harness::start_with_config(Config {
        platform_token: ADMIN_TOKEN.to_owned(),
        max_inflight_body_bytes: 2048,
        ..Config::default()
    });
    let big_text = "x".repeat(4096);
    let r_mem = small_mem.post_anthropic(&json!({
        "model": "claude",
        "max_tokens": 16,
        "messages": [{"role": "user", "content": big_text}]
    }));
    assert_eq!(r_mem.status, 429);
    assert_eq!(r_mem.headers.get("retry-after").map(String::as_str), Some("1"));
}

#[test]
fn f4_huge_unknown_json_key_is_truncated_in_redis_event_stream() {
    let h = Harness::start();
    let huge_key = "a".repeat(100_000);
    let mut body = serde_json::Map::new();
    body.insert("model".to_owned(), json!("claude"));
    body.insert("max_tokens".to_owned(), json!(64));
    body.insert("messages".to_owned(), json!([{"role": "user", "content": "hi"}]));
    body.insert(huge_key, json!(0));

    let r = h.post_anthropic(&Value::Object(body));
    assert_eq!(r.status, 200);

    if let Ok(st) = h.redis.state.lock() {
        let ev = st.events.get(RUN_ID).and_then(|v| v.first());
        let dropped = ev.and_then(|e| e.get("dropped")).map_or("", String::as_str);
        assert!(dropped.len() <= 4096, "dropped event field too large: {} bytes", dropped.len());
        let parsed: Vec<String> = serde_json::from_str(dropped).unwrap_or_default();
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed.first().map(|s| s.chars().count()), Some(64));
    }
}

#[test]
fn f5_upstream_first_byte_and_buffered_timeout_book_worst_case_output() {
    // 1. First-byte timeout before status line -> books input_estimate + ceiling!
    let h = Harness::start();
    h.upstream.set_handler(Box::new(|_, _| Err(UpstreamOpenError::Timeout("timed out".to_owned()))));

    let req_body = json!({"model": "claude", "max_tokens": 1000, "messages": [{"role": "user", "content": "hi"}]});
    let est_in =
        usage::estimate_input(u64::try_from(serde_json::to_vec(&req_body).unwrap_or_default().len()).unwrap_or(0), 0);
    let r = h.post_anthropic(&req_body);
    assert_eq!(r.status, 504);

    if let Ok(st) = h.redis.state.lock()
        && let Some(acct) = st.ledgers.get(RUN_ID)
    {
        assert_eq!((acct.input, acct.output, acct.estimated, acct.settled), (est_in, 1000, 1, 1));
        assert!(acct.cost_micro_usd >= 2000);
        assert_eq!((acct.reserved_micro_usd, acct.reserved_tokens), (0, 0));
    }

    // 2. Buffered body timeout after status 200 -> also books worst-case output!
    let h2 = Harness::start_with_config(Config {
        platform_token: ADMIN_TOKEN.to_owned(),
        connect_timeout_seconds: 0.01,
        request_timeout_seconds: 0.05,
        ..Config::default()
    });
    h2.upstream.set_handler(Box::new(|_, _| {
        let mut headers = BTreeMap::new();
        headers.insert("content-type".to_owned(), "application/json".to_owned());
        let mut steps = VecDeque::new();
        steps.push_back(ScriptStep::Data(br#"{"id":"msg_1","type":"message","#.to_vec()));
        steps.push_back(ScriptStep::Pause(Duration::from_millis(80)));
        Ok(Box::new(MockUpstreamResponse { status: 200, headers, steps }))
    }));
    let r2 = h2.post_anthropic(&req_body);
    assert_eq!(r2.status, 504);
    if let Ok(st) = h2.redis.state.lock()
        && let Some(acct) = st.ledgers.get(RUN_ID)
    {
        assert_eq!((acct.input, acct.output, acct.estimated, acct.settled), (est_in, 1000, 1, 1));
    }
}

#[test]
fn f6_inline_pdf_and_cache_control_reservation_enforces_cap() {
    // 1. Tiny base64 PDF cannot bypass run_usd_cap via base64-length pricing.
    let h = Harness::start();
    if let Ok(mut g) = h.platform.grant.lock()
        && let Some(limits) = g.get_mut("limits").and_then(Value::as_object_mut)
    {
        // $0.05 = 50,000 micro-USD; a 200k-token PDF ceiling at 1.0 micro-USD/tok = 200,000 micro-USD > 50,000!
        limits.insert("run_usd_cap".to_owned(), json!(0.05));
    }
    h.gateway.clear_caches();

    let pdf_r = h.post_anthropic(&json!({
        "model": "claude",
        "max_tokens": 16,
        "messages": [{
            "role": "user",
            "content": [{
                "type": "document",
                "source": {"type": "base64", "media_type": "application/pdf", "data": "JVBERi0xLjQK"}
            }]
        }]
    }));
    assert_eq!(pdf_r.status, 403);
    assert_eq!(pdf_r.headers.get("x-aegis-error-code").map(String::as_str), Some(CODE_BUDGET));
    assert_eq!(h.upstream.requests.lock().map_or(99, |v| v.len()), 0);

    // 2. 1h cache_control reserves at cache_write_long rate (1.25 * 1.6 = 2.0 micro-USD/tok), not 1.0!
    let h2 = Harness::start();
    let prompt = "word ".repeat(600); // ~3000 bytes -> ~1000 input tokens
    let body = json!({
        "model": "claude",
        "max_tokens": 256,
        "cache_control": {"type": "ephemeral", "ttl": "1h"},
        "messages": [{"role": "user", "content": prompt}]
    });
    // Base input ~1000*1 + output 256*2 = ~1512 micro-USD; with 1h cache_write_long: ~1000*2 + 512 = ~2512 micro-USD.
    // Set cap at 0.0020 USD (2000 micro-USD): would pass under 1x input pricing, must fail under 2x cache_write_long!
    if let Ok(mut g) = h2.platform.grant.lock()
        && let Some(limits) = g.get_mut("limits").and_then(Value::as_object_mut)
    {
        limits.insert("run_usd_cap".to_owned(), json!(0.0020));
    }
    h2.gateway.clear_caches();

    let cc_r = h2.post_anthropic(&body);
    assert_eq!(cc_r.status, 403);
    assert_eq!(cc_r.headers.get("x-aegis-error-code").map(String::as_str), Some(CODE_BUDGET));
    assert_eq!(h2.upstream.requests.lock().map_or(99, |v| v.len()), 0);
}

#[test]
#[allow(clippy::too_many_lines)]
fn f8_abandoned_and_cutoff_sse_stream_books_worst_case_output() {
    // 1. Client disconnects mid-SSE stream after Anthropic message_start (saw_usage=true, output_tokens=1, complete=false)
    //    -> must book ceiling (2000) for output, NOT 1 or visible text!
    let h = Harness::start_with_config(Config {
        platform_token: ADMIN_TOKEN.to_owned(),
        keepalive_seconds: 0.02,
        ..Config::default()
    });
    let sent_start = Arc::new(AtomicBool::new(false));
    let ss_clone = Arc::clone(&sent_start);
    h.upstream.set_handler(Box::new(move |_, _| {
        ss_clone.store(true, Ordering::Release);
        let mut headers = BTreeMap::new();
        headers.insert("content-type".to_owned(), "text/event-stream".to_owned());
        let mut steps = VecDeque::new();
        steps.push_back(ScriptStep::Data(
            b"event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_1\",\"model\":\"claude-up\",\"usage\":{\"input_tokens\":100,\"cache_read_input_tokens\":500,\"output_tokens\":1}}}\n\n"
                .to_vec(),
        ));
        steps.push_back(ScriptStep::Data(
            b"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"hi\"}}\n\n"
                .to_vec(),
        ));
        for _ in 0..40 {
            steps.push_back(ScriptStep::Pause(Duration::from_millis(20)));
        }
        Ok(Box::new(MockUpstreamResponse { status: 200, headers, steps }))
    }));

    let body_val = json!({"model": "claude", "max_tokens": 2000, "stream": true, "messages": [{"role": "user", "content": "think hard"}]});
    let body_bytes = serde_json::to_vec(&body_val).unwrap_or_default();

    let sock_ok = TcpStream::connect(h.agent_addr);
    assert!(sock_ok.is_ok());
    if let Ok(mut sock) = sock_ok {
        let _ = sock.set_read_timeout(Some(Duration::from_secs(2)));
        let req = format!(
            "POST /anthropic/v1/messages HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            Harness::auth_header(),
            body_bytes.len()
        );
        let _ = sock.write_all(req.as_bytes());
        let _ = sock.write_all(&body_bytes);
        let _ = sock.flush();
        // Wait until response headers + first SSE event arrive, then hang up mid-stream!
        let mut buf = [0u8; 512];
        let _ = sock.read(&mut buf);
        for _ in 0..50 {
            if sent_start.load(Ordering::Acquire) {
                break;
            }
            thread::sleep(Duration::from_millis(5));
        }
        thread::sleep(Duration::from_millis(20));
        drop(sock);
    }

    for _ in 0..100 {
        if h.gateway.inflight_count() == 0
            && h.redis.state.lock().ok().and_then(|s| s.ledgers.get(RUN_ID).map(|a| a.settled)) == Some(1)
        {
            break;
        }
        thread::sleep(Duration::from_millis(15));
    }

    if let Ok(st) = h.redis.state.lock() {
        let acct = st.ledgers.get(RUN_ID);
        assert!(acct.is_some());
        if let Some(acct) = acct {
            assert_eq!(acct.output, 2000, "abandoned SSE stream must book ceiling output");
            assert_eq!(acct.input, 100);
            assert_eq!(acct.cache_read, 500);
            assert_eq!(acct.estimated, 1);
            assert_eq!((acct.reserved_micro_usd, acct.reserved_tokens), (0, 0));
        }
        assert_eq!(
            st.events.get(RUN_ID).and_then(|v| v.first()).and_then(|e| e.get("outcome")).map(String::as_str),
            Some("client_closed")
        );
    }

    // 2. Gateway-initiated stream cut (idle timeout before completion) also books ceiling!
    let h2 = Harness::start_with_config(Config {
        platform_token: ADMIN_TOKEN.to_owned(),
        keepalive_seconds: 0.01,
        stream_idle_seconds: 0.04,
        ..Config::default()
    });
    h2.upstream.set_handler(Box::new(|_, _| {
        let mut headers = BTreeMap::new();
        headers.insert("content-type".to_owned(), "text/event-stream".to_owned());
        let mut steps = VecDeque::new();
        steps.push_back(ScriptStep::Data(
            b"data: {\"id\":\"1\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"x\"},\"finish_reason\":null}]}\n\n"
                .to_vec(),
        ));
        steps.push_back(ScriptStep::Pause(Duration::from_millis(60)));
        steps.push_back(ScriptStep::TimeoutTick);
        Ok(Box::new(MockUpstreamResponse { status: 200, headers, steps }))
    }));

    let r_cut = h2.post_chat(&json!({
        "model": "gpt",
        "stream": true,
        "max_completion_tokens": 1500,
        "messages": [{"role": "user", "content": "reason"}]
    }));
    assert_eq!(r_cut.status, 200);
    if let Ok(st) = h2.redis.state.lock()
        && let Some(acct) = st.ledgers.get(RUN_ID)
    {
        assert_eq!(acct.output, 1500, "idle-timeout cut SSE stream must book ceiling output");
        assert_eq!(acct.estimated, 1);
    }
}

#[test]
fn f9_completed_chat_stream_without_usage_books_ceiling() {
    let h = Harness::start();
    if let Ok(mut g) = h.platform.grant.lock()
        && let Some(gpt) = g.get_mut("models").and_then(|m| m.get_mut("gpt")).and_then(Value::as_object_mut)
    {
        gpt.insert("compat".to_owned(), json!({"usage_in_stream": false}));
    }
    h.gateway.clear_caches();

    // Stream finishes cleanly with [DONE] and tiny visible text ("yes"), but NO usage chunk!
    h.upstream.set_handler(Box::new(|_, _| {
        let mut headers = BTreeMap::new();
        headers.insert("content-type".to_owned(), "text/event-stream".to_owned());
        let mut steps = VecDeque::new();
        steps.push_back(ScriptStep::Data(
            b"data: {\"id\":\"1\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"yes\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n"
                .to_vec(),
        ));
        Ok(Box::new(MockUpstreamResponse { status: 200, headers, steps }))
    }));

    let r = h.post_chat(&json!({
        "model": "gpt",
        "stream": true,
        "max_completion_tokens": 1200,
        "messages": [{"role": "user", "content": "think deeply and answer yes or no"}]
    }));
    assert_eq!(r.status, 200);

    if let Ok(st) = h.redis.state.lock()
        && let Some(acct) = st.ledgers.get(RUN_ID)
    {
        assert_eq!(acct.output, 1200, "stream without provider usage must book output ceiling, not visible text");
        assert_eq!(acct.estimated, 1);
    }
}

#[test]
fn f10_provider_tool_fees_reserved_and_billed_against_usd_cap() {
    let h = Harness::start();
    if let Ok(mut g) = h.platform.grant.lock() {
        if let Some(params) = g.get_mut("params").and_then(Value::as_object_mut) {
            params.insert("provider_tools".to_owned(), json!(["web_search"]));
        }
        if let Some(limits) = g.get_mut("limits").and_then(Value::as_object_mut) {
            // $0.03 = 30,000 micro-USD.
            limits.insert("run_usd_cap".to_owned(), json!(0.03));
        }
    }
    h.gateway.clear_caches();

    // 1. max_uses: 10 reserves 10 * $0.01 = $0.10 > $0.03 cap -> refused before reaching upstream!
    let denied = h.post_anthropic(&json!({
        "model": "claude",
        "max_tokens": 64,
        "tools": [{"type": "web_search_20260209", "name": "web_search", "max_uses": 10}],
        "messages": [{"role": "user", "content": "search everything"}]
    }));
    assert_eq!(denied.status, 403);
    assert_eq!(denied.headers.get("x-aegis-error-code").map(String::as_str), Some(CODE_BUDGET));
    assert_eq!(h.upstream.requests.lock().map_or(99, |v| v.len()), 0);

    // 2. Fresh run: max_uses: 1 passes reserve ($0.01), but upstream reports 4 server_tool_use calls ($0.04) -> latches!
    let h2 = Harness::start();
    if let Ok(mut g) = h2.platform.grant.lock() {
        if let Some(params) = g.get_mut("params").and_then(Value::as_object_mut) {
            params.insert("provider_tools".to_owned(), json!(["web_search"]));
        }
        if let Some(limits) = g.get_mut("limits").and_then(Value::as_object_mut) {
            limits.insert("run_usd_cap".to_owned(), json!(0.03));
        }
    }
    h2.gateway.clear_caches();
    h2.upstream.set_handler(Box::new(|_, _| {
        Ok(MockUpstream::json_response(
            200,
            &json!({
                "id": "msg_ws",
                "type": "message",
                "role": "assistant",
                "model": "claude-up",
                "content": [{"type": "text", "text": "done"}],
                "stop_reason": "end_turn",
                "usage": {
                    "input_tokens": 50,
                    "output_tokens": 10,
                    "server_tool_use": {"web_search_requests": 4}
                }
            }),
            &[],
        ))
    }));

    let ok = h2.post_anthropic(&json!({
        "model": "claude",
        "max_tokens": 64,
        "tools": [{"type": "web_search_20260209", "name": "web_search", "max_uses": 1}],
        "messages": [{"role": "user", "content": "search once"}]
    }));
    assert_eq!(ok.status, 200);
    if let Ok(st) = h2.redis.state.lock() {
        let cost = st.ledgers.get(RUN_ID).map_or(0, |a| a.cost_micro_usd);
        assert!(cost >= 40_000, "expected provider tool fees to be billed (got {cost} micro-USD)");
        assert_eq!(st.latches.get(RUN_ID).map(String::as_str), Some("budget:cap"));
    }
}

#[test]
fn f11_admin_listener_limits_idle_connections_per_ip() {
    let custody = Arc::new(StaticCustody::new(CUSTODY_KEY).unwrap_or_else(|_| StaticCustody::unavailable()));
    let redis = Arc::new(MockRedis::default());
    let platform = Arc::new(MockPlatform::new(&custody));
    let upstream =
        Arc::new(MockUpstream::new(Box::new(|_, _| Ok(MockUpstream::json_response(200, &anthropic_ok_reply(), &[])))));
    let gw = Arc::new(Gateway::new(
        Config {
            platform_token: ADMIN_TOKEN.to_owned(),
            admin_head_deadline: Duration::from_millis(300),
            ..Config::default()
        },
        Arc::clone(&redis) as Arc<dyn RedisStore>,
        Arc::clone(&platform) as Arc<dyn PlatformClient>,
        Arc::clone(&upstream) as Arc<dyn UpstreamTransport>,
        Arc::clone(&custody) as Arc<dyn CustodyProvider>,
    ));

    let dual_stack = spawn_admin_server(SocketAddr::from(([0u16; 8], 0)), Arc::clone(&gw));
    let (port, has_dual_stack) = if let Ok((bound, _)) = dual_stack {
        (bound.port(), true)
    } else {
        let Ok((bound, _)) = spawn_admin_server(SocketAddr::from(([127, 0, 0, 1], 0)), Arc::clone(&gw)) else {
            return;
        };
        (bound.port(), false)
    };

    let attacker_target = if has_dual_stack {
        SocketAddr::from(([0, 0, 0, 0, 0, 0, 0, 1], port))
    } else {
        SocketAddr::from(([127, 0, 0, 1], port))
    };
    let mut idle_conns = Vec::new();
    for _ in 0..16 {
        if let Ok(s) = TcpStream::connect(attacker_target) {
            let _ = s.set_read_timeout(Some(Duration::from_millis(700)));
            idle_conns.push(s);
        }
    }
    thread::sleep(Duration::from_millis(40));

    if has_dual_stack {
        let admin_auth = format!("Bearer {ADMIN_TOKEN}");
        assert_eq!(send_http(SocketAddr::from(([127, 0, 0, 1], port)), "GET", "/healthz", &[], &[]).status, 200);
        assert_eq!(
            send_http(
                SocketAddr::from(([127, 0, 0, 1], port)),
                "GET",
                "/stats",
                &[("Authorization", &admin_auth)],
                &[],
            )
            .status,
            200
        );
    }

    let mut saw_503 = 0usize;
    let mut saw_408 = 0usize;
    for mut s in idle_conns {
        let mut resp = String::new();
        let _ = s.read_to_string(&mut resp);
        if resp.starts_with("HTTP/1.1 503 ") {
            saw_503 = saw_503.saturating_add(1);
        } else if resp.starts_with("HTTP/1.1 408 ") {
            saw_408 = saw_408.saturating_add(1);
        }
    }
    assert!(saw_503 >= 8, "expected per-IP excess idle admin conns to get 503 (got {saw_503})");
    assert!(saw_408 >= 1, "expected held idle admin conns to expire with 408 (got {saw_408})");
}
