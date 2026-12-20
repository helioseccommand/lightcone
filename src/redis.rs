//! Pooled pure-stdlib RESP2 Redis client and Lua budget ledger operations.
//!
//! Mirrors `gravitywell/src/redis.rs` and carries the exact atomic Lua scripts from
//! `infra/model-gateway/gateway.py` (`_HELD_LUA`, `_RESERVE_LUA`, `_SETTLE_LUA`, `_RENEW_LUA`).

use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::config::{
    CANCEL_PREFIX, DENIED_PREFIX, EVENTS_PREFIX, EVIDENCE_TTL_SECS, LATCH_PREFIX, LEDGER_TTL_SECS, POLICY_PREFIX,
    USAGE_PREFIX,
};

const REDIS_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const REDIS_IO_TIMEOUT: Duration = Duration::from_secs(5);
const REDIS_MAX_IDLE_CONNS: usize = 16;
const REDIS_MAX_IDLE_AGE: Duration = Duration::from_secs(60);
const MAX_RESP_LINE_BYTES: usize = 64 * 1024;
const MAX_RESP_BULK_BYTES: usize = 16 * 1024 * 1024;
const MAX_RESP_ARRAY_LEN: usize = 1024;

pub const HELD_LUA: &str = r"
local function held(h, now)
  local usd, tokens = 0, 0
  local flat = redis.call('HGETALL', h)
  for i = 1, #flat, 2 do
    if string.sub(flat[i], 1, 5) == 'hold:' then
      local u, tin, tout, till = string.match(flat[i + 1], '^(%d+):(%d+):(%d+):([%d%.]+)$')
      if u and tonumber(till) >= now then
        usd = usd + tonumber(u)
        tokens = tokens + tonumber(tin) + tonumber(tout)
      else
        redis.call('HDEL', h, flat[i])
      end
    end
  end
  redis.call('HSET', h, 'reserved_micro_usd', string.format('%.0f', usd), 'reserved_tokens', string.format('%.0f', tokens))
  return usd, tokens
end
";

pub const RESERVE_LUA: &str = r"
local function held(h, now)
  local usd, tokens = 0, 0
  local flat = redis.call('HGETALL', h)
  for i = 1, #flat, 2 do
    if string.sub(flat[i], 1, 5) == 'hold:' then
      local u, tin, tout, till = string.match(flat[i + 1], '^(%d+):(%d+):(%d+):([%d%.]+)$')
      if u and tonumber(till) >= now then
        usd = usd + tonumber(u)
        tokens = tokens + tonumber(tin) + tonumber(tout)
      else
        redis.call('HDEL', h, flat[i])
      end
    end
  end
  redis.call('HSET', h, 'reserved_micro_usd', string.format('%.0f', usd), 'reserved_tokens', string.format('%.0f', tokens))
  return usd, tokens
end
local h = KEYS[1]
local function num(f) return tonumber(redis.call('HGET', h, f) or '0') end
local now = tonumber(ARGV[10])
local held_usd, held_tokens = held(h, now)
redis.call('EXPIRE', h, tonumber(ARGV[9]))
local max_requests = tonumber(ARGV[8])
if max_requests > 0 and num('requests') >= max_requests then return {'requests', 0, 0, 0} end
local usd_cap, token_cap = tonumber(ARGV[1]), tonumber(ARGV[2])
local in_cost, in_tokens = tonumber(ARGV[3]), tonumber(ARGV[4])
local out_rate, want, floor = tonumber(ARGV[5]), tonumber(ARGV[6]), tonumber(ARGV[7])
if usd_cap >= 0 then
  local free = usd_cap - num('cost_micro_usd') - held_usd - in_cost
  if out_rate > 0 then
    local afford = math.floor(free / out_rate)
    if afford < want then want = afford end
  elseif free < 0 then
    want = -1
  end
end
if token_cap >= 0 then
  local free = token_cap - num('input') - num('output') - num('cache_read') - num('cache_write') - held_tokens - in_tokens
  if free < want then want = free end
end
if want < floor then
  if held_usd > 0 or held_tokens > 0 then return {'busy', 0, 0, 0} end
  return {'budget', 0, 0, 0}
end
local reserve_usd = math.ceil(in_cost + want * out_rate)
redis.call('HSET', h, 'hold:' .. ARGV[12],
  string.format('%.0f:%.0f:%.0f:%.3f', reserve_usd, in_tokens, want, now + tonumber(ARGV[11])))
redis.call('HSET', h, 'reserved_micro_usd', string.format('%.0f', held_usd + reserve_usd),
  'reserved_tokens', string.format('%.0f', held_tokens + in_tokens + want))
redis.call('HINCRBY', h, 'requests', 1)
return {'ok', want, reserve_usd, in_tokens + want}
";

pub const SETTLE_LUA: &str = r"
local function held(h, now)
  local usd, tokens = 0, 0
  local flat = redis.call('HGETALL', h)
  for i = 1, #flat, 2 do
    if string.sub(flat[i], 1, 5) == 'hold:' then
      local u, tin, tout, till = string.match(flat[i + 1], '^(%d+):(%d+):(%d+):([%d%.]+)$')
      if u and tonumber(till) >= now then
        usd = usd + tonumber(u)
        tokens = tokens + tonumber(tin) + tonumber(tout)
      else
        redis.call('HDEL', h, flat[i])
      end
    end
  end
  redis.call('HSET', h, 'reserved_micro_usd', string.format('%.0f', usd), 'reserved_tokens', string.format('%.0f', tokens))
  return usd, tokens
end
local h = KEYS[1]
if redis.call('EXISTS', h) == 0 then return {-1, -1} end
redis.call('HINCRBY', h, 'input', ARGV[1])
redis.call('HINCRBY', h, 'output', ARGV[2])
redis.call('HINCRBY', h, 'cache_read', ARGV[3])
redis.call('HINCRBY', h, 'cache_write', ARGV[4])
local cost = redis.call('HINCRBY', h, 'cost_micro_usd', ARGV[5])
redis.call('HDEL', h, 'hold:' .. ARGV[6])
held(h, tonumber(ARGV[7]))
if ARGV[8] == '1' then redis.call('HINCRBY', h, 'estimated', 1) end
redis.call('HINCRBY', h, 'settled', 1)
redis.call('EXPIRE', h, tonumber(ARGV[9]))
local tokens = tonumber(redis.call('HGET', h, 'input') or '0')
  + tonumber(redis.call('HGET', h, 'output') or '0')
  + tonumber(redis.call('HGET', h, 'cache_read') or '0')
  + tonumber(redis.call('HGET', h, 'cache_write') or '0')
return {cost, tokens}
";

pub const RENEW_LUA: &str = r"
local h, f = KEYS[1], 'hold:' .. ARGV[1]
local v = redis.call('HGET', h, f)
if not v then return 0 end
local u, tin, tout, till = string.match(v, '^(%d+):(%d+):(%d+):([%d%.]+)$')
if not u or tonumber(till) >= tonumber(ARGV[2]) then return 0 end
redis.call('HSET', h, f, u .. ':' .. tin .. ':' .. tout .. ':' .. ARGV[2])
return 1
";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedisUrl {
    pub host: String,
    pub port: u16,
    pub username: Option<String>,
    pub password: Option<String>,
    pub db: u32,
}

impl RedisUrl {
    pub fn parse(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        if trimmed.starts_with("rediss://") {
            return Err("TLS rediss:// URLs are not supported".to_owned());
        }
        let rest = trimmed.strip_prefix("redis://").ok_or_else(|| "REDIS_URL must start with redis://".to_owned())?;
        let without_query = rest.split_once('?').map_or(rest, |(a, _)| a);
        let (authority, db) = match without_query.split_once('/') {
            Some((auth, path)) => {
                let db_str = path.trim();
                let db = if db_str.is_empty() {
                    0
                } else {
                    db_str.parse::<u32>().map_err(|_| format!("invalid Redis DB index '{db_str}'"))?
                };
                (auth, db)
            }
            None => (without_query, 0),
        };

        let (username, password, hostport) = match authority.rsplit_once('@') {
            Some((userinfo, hp)) => {
                let (u, p) = if let Some((u_raw, p_raw)) = userinfo.split_once(':') {
                    let u = if u_raw.is_empty() { None } else { Some(percent_decode(u_raw)) };
                    (u, Some(percent_decode(p_raw)))
                } else {
                    let u = if userinfo.is_empty() { None } else { Some(percent_decode(userinfo)) };
                    (u, None)
                };
                (u, p, hp)
            }
            None => (None, None, authority),
        };

        let (host, port) = if let Some(bracketed) = hostport.strip_prefix('[') {
            let (h, after) =
                bracketed.split_once(']').ok_or_else(|| "unclosed IPv6 literal in REDIS_URL".to_owned())?;
            let port = if after.is_empty() {
                6379
            } else {
                let p_str = after.strip_prefix(':').ok_or_else(|| "invalid port separator in REDIS_URL".to_owned())?;
                p_str.parse::<u16>().map_err(|_| format!("invalid Redis port '{p_str}'"))?
            };
            (h.to_owned(), port)
        } else if let Some((h, p_str)) = hostport.rsplit_once(':') {
            let port = p_str.parse::<u16>().map_err(|_| format!("invalid Redis port '{p_str}'"))?;
            (h.to_owned(), port)
        } else {
            (hostport.to_owned(), 6379)
        };

        if host.is_empty() || port == 0 {
            return Err("REDIS_URL missing host or valid port".to_owned());
        }
        Ok(Self { host, port, username, password, db })
    }
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while let Some(&b) = bytes.get(i) {
        if b == b'%'
            && let (Some(&h1), Some(&h2)) = (bytes.get(i.saturating_add(1)), bytes.get(i.saturating_add(2)))
            && let (Some(d1), Some(d2)) = (hex_val(h1), hex_val(h2))
        {
            out.push((d1 << 4) | d2);
            i = i.saturating_add(3);
            continue;
        }
        out.push(b);
        i = i.saturating_add(1);
    }
    String::from_utf8_lossy(&out).into_owned()
}

const fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b.saturating_sub(b'0')),
        b'a'..=b'f' => Some(b.saturating_sub(b'a').saturating_add(10)),
        b'A'..=b'F' => Some(b.saturating_sub(b'A').saturating_add(10)),
        _ => None,
    }
}

#[derive(Debug, Clone)]
pub struct ReserveParams<'a> {
    pub run_id: &'a str,
    pub request_id: &'a str,
    pub usd_cap: i64,
    pub token_cap: i64,
    pub in_cost: u64,
    pub in_tokens: u64,
    pub out_rate: f64,
    pub want: u64,
    pub floor: u64,
    pub max_requests: i64,
    pub now_epoch: f64,
    pub hold_seconds: f64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReserveVerdict {
    Ok { granted: u64, held_usd: u64, held_tokens: u64 },
    Busy,
    Requests,
    Budget,
}

#[derive(Debug, Clone)]
pub struct SettleParams<'a> {
    pub run_id: &'a str,
    pub request_id: &'a str,
    pub input: u64,
    pub output: u64,
    pub cache_read: u64,
    pub cache_write: u64,
    pub cost_micro_usd: u64,
    pub now_epoch: f64,
    pub estimated: bool,
}

pub trait RedisStore: Send + Sync {
    fn get_policy(&self, run_id: &str) -> Result<Option<String>, String>;
    fn get_standing(&self, run_id: &str, emergency_stop_key: &str) -> Result<(Option<String>, Option<String>), String>;
    fn reserve(&self, params: &ReserveParams<'_>) -> Result<ReserveVerdict, String>;
    fn renew_hold(&self, run_id: &str, request_id: &str, until_epoch: f64) -> Result<bool, String>;
    /// Returns `Ok(None)` if the run's ledger key was already deleted (`{-1, -1}`).
    fn settle(&self, params: &SettleParams<'_>) -> Result<Option<(u64, u64)>, String>;
    fn record_event(&self, run_id: &str, fields: &[(String, String)], increment_flags: bool) -> Result<(), String>;
    fn record_denied(&self, run_id: &str, fields: &[(String, String)]) -> Result<(), String>;
    fn latch(&self, run_id: &str, reason: &str, marker: &str) -> Result<(), String>;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RespValue {
    Simple(String),
    Int(i64),
    Bulk(String),
    Null,
    Array(Vec<Self>),
}

impl RespValue {
    fn as_opt_string(&self) -> Option<String> {
        match self {
            Self::Bulk(s) | Self::Simple(s) => Some(s.clone()),
            Self::Int(n) => Some(n.to_string()),
            Self::Null | Self::Array(_) => None,
        }
    }

    fn as_i64(&self) -> Option<i64> {
        match self {
            Self::Int(n) => Some(*n),
            Self::Bulk(s) | Self::Simple(s) => s.parse::<i64>().ok(),
            Self::Null | Self::Array(_) => None,
        }
    }

    fn as_u64(&self) -> Option<u64> {
        self.as_i64().and_then(|v| u64::try_from(v).ok())
    }
}

#[derive(Debug)]
struct RespConn {
    reader: BufReader<TcpStream>,
    last_used: Instant,
}

impl RespConn {
    fn connect(url: &RedisUrl) -> Result<Self, String> {
        let mut addrs = (url.host.as_str(), url.port)
            .to_socket_addrs()
            .map_err(|e| format!("cannot resolve Redis host '{}': {e}", url.host))?;
        let mut last_err = None;
        let mut stream_opt = None;
        for addr in &mut addrs {
            match TcpStream::connect_timeout(&addr, REDIS_CONNECT_TIMEOUT) {
                Ok(s) => {
                    stream_opt = Some(s);
                    break;
                }
                Err(e) => last_err = Some(e),
            }
        }
        let Some(stream) = stream_opt else {
            let err = last_err.map_or_else(|| "no addresses returned".to_owned(), |e| e.to_string());
            return Err(format!("Redis connect failed: {err}"));
        };
        let _ = stream.set_read_timeout(Some(REDIS_IO_TIMEOUT));
        let _ = stream.set_write_timeout(Some(REDIS_IO_TIMEOUT));
        let _ = stream.set_nodelay(true);
        let mut conn = Self { reader: BufReader::new(stream), last_used: Instant::now() };

        if let Some(password) = &url.password {
            if let Some(username) = &url.username {
                conn.command(&[b"AUTH", username.as_bytes(), password.as_bytes()])?;
            } else {
                conn.command(&[b"AUTH", password.as_bytes()])?;
            }
        }
        if url.db != 0 {
            let db_str = url.db.to_string();
            conn.command(&[b"SELECT", db_str.as_bytes()])?;
        }
        Ok(conn)
    }

    fn command(&mut self, args: &[&[u8]]) -> Result<RespValue, String> {
        let mut buf = Vec::with_capacity(256);
        encode_cmd(args, &mut buf);
        self.write_all(&buf)?;
        self.read_reply()
    }

    fn write_all(&mut self, data: &[u8]) -> Result<(), String> {
        let stream = self.reader.get_mut();
        stream.write_all(data).map_err(|e| format!("Redis write error: {e}"))?;
        stream.flush().map_err(|e| format!("Redis flush error: {e}"))
    }

    fn read_line_trimmed(&mut self) -> Result<String, String> {
        let mut line = Vec::new();
        loop {
            let avail = match self.reader.fill_buf() {
                Ok(buf) => buf,
                Err(err) if err.kind() == ErrorKind::Interrupted => continue,
                Err(err) => return Err(format!("Redis read error: {err}")),
            };
            if avail.is_empty() {
                return Err("Redis closed connection".to_owned());
            }
            let (take, done) = match avail.iter().position(|&b| b == b'\n') {
                Some(pos) => (pos.saturating_add(1), true),
                None => (avail.len(), false),
            };
            if line.len().saturating_add(take) > MAX_RESP_LINE_BYTES {
                return Err("RESP header line exceeds 64 KiB limit".to_owned());
            }
            if let Some(slice) = avail.get(0..take) {
                line.extend_from_slice(slice);
            }
            self.reader.consume(take);
            if done {
                break;
            }
        }
        if line.ends_with(b"\n") {
            let _ = line.pop();
        }
        if line.ends_with(b"\r") {
            let _ = line.pop();
        }
        Ok(String::from_utf8_lossy(&line).into_owned())
    }

    fn read_reply(&mut self) -> Result<RespValue, String> {
        self.read_reply_depth(0)
    }

    fn read_reply_depth(&mut self, depth: u8) -> Result<RespValue, String> {
        if depth > 8 {
            return Err("RESP nesting too deep".to_owned());
        }
        let line = self.read_line_trimmed()?;
        let mut chars = line.chars();
        let prefix = chars.next().ok_or_else(|| "empty RESP reply".to_owned())?;
        let rest = chars.as_str();
        match prefix {
            '+' => Ok(RespValue::Simple(rest.to_owned())),
            '-' => Err(format!("Redis error: {rest}")),
            ':' => rest.parse::<i64>().map(RespValue::Int).map_err(|_| format!("invalid RESP integer '{rest}'")),
            '$' => {
                let len = rest.parse::<isize>().map_err(|_| format!("invalid RESP bulk length '{rest}'"))?;
                if len < 0 {
                    return Ok(RespValue::Null);
                }
                let ulen = usize::try_from(len).map_err(|_| "negative RESP bulk length".to_owned())?;
                if ulen > MAX_RESP_BULK_BYTES {
                    return Err("RESP bulk string exceeds 16 MiB limit".to_owned());
                }
                let mut data = vec![0u8; ulen];
                self.reader.read_exact(&mut data).map_err(|e| format!("Redis read bulk error: {e}"))?;
                let mut crlf = [0u8; 2];
                self.reader.read_exact(&mut crlf).map_err(|e| format!("Redis read CRLF error: {e}"))?;
                Ok(RespValue::Bulk(String::from_utf8_lossy(&data).into_owned()))
            }
            '*' => {
                let len = rest.parse::<isize>().map_err(|_| format!("invalid RESP array length '{rest}'"))?;
                if len < 0 {
                    return Ok(RespValue::Null);
                }
                let ulen = usize::try_from(len).map_err(|_| "negative RESP array length".to_owned())?;
                if ulen > MAX_RESP_ARRAY_LEN {
                    return Err("RESP array exceeds element limit".to_owned());
                }
                let mut items = Vec::with_capacity(ulen);
                for _ in 0..ulen {
                    items.push(self.read_reply_depth(depth.saturating_add(1))?);
                }
                Ok(RespValue::Array(items))
            }
            other => Err(format!("unexpected RESP prefix '{other}'")),
        }
    }
}

pub fn encode_cmd(args: &[&[u8]], buf: &mut Vec<u8>) {
    buf.push(b'*');
    buf.extend_from_slice(args.len().to_string().as_bytes());
    buf.extend_from_slice(b"\r\n");
    for arg in args {
        buf.push(b'$');
        buf.extend_from_slice(arg.len().to_string().as_bytes());
        buf.extend_from_slice(b"\r\n");
        buf.extend_from_slice(arg);
        buf.extend_from_slice(b"\r\n");
    }
}

#[derive(Debug)]
pub struct RespClient {
    url: RedisUrl,
    max_idle_age: Duration,
    pool: Mutex<Vec<RespConn>>,
}

impl RespClient {
    pub fn new(raw_url: &str) -> Result<Self, String> {
        let url = RedisUrl::parse(raw_url)?;
        Ok(Self { url, max_idle_age: REDIS_MAX_IDLE_AGE, pool: Mutex::new(Vec::new()) })
    }

    #[must_use]
    pub const fn with_max_idle_age(mut self, max_idle_age: Duration) -> Self {
        self.max_idle_age = max_idle_age;
        self
    }

    fn take_conn(&self) -> Option<RespConn> {
        let now = Instant::now();
        let mut guard = self.pool.lock().ok()?;
        while let Some(conn) = guard.pop() {
            if now.saturating_duration_since(conn.last_used) <= self.max_idle_age {
                return Some(conn);
            }
        }
        None
    }

    fn return_conn(&self, mut conn: RespConn) {
        conn.last_used = Instant::now();
        if let Ok(mut guard) = self.pool.lock()
            && guard.len() < REDIS_MAX_IDLE_CONNS
        {
            guard.push(conn);
        }
    }

    fn run_once<T, F>(&self, f: F) -> Result<T, String>
    where
        F: FnOnce(&mut RespConn) -> Result<T, String>,
    {
        let mut conn = match self.take_conn() {
            Some(c) => c,
            None => RespConn::connect(&self.url)?,
        };
        match f(&mut conn) {
            Ok(val) => {
                self.return_conn(conn);
                Ok(val)
            }
            Err(err) => Err(err),
        }
    }

    fn run_idempotent<T, F>(&self, mut f: F) -> Result<T, String>
    where
        F: FnMut(&mut RespConn) -> Result<T, String>,
    {
        if let Some(mut conn) = self.take_conn()
            && let Ok(val) = f(&mut conn)
        {
            self.return_conn(conn);
            return Ok(val);
        }
        let mut fresh = RespConn::connect(&self.url)?;
        let val = f(&mut fresh)?;
        self.return_conn(fresh);
        Ok(val)
    }
}

impl RedisStore for RespClient {
    fn get_policy(&self, run_id: &str) -> Result<Option<String>, String> {
        let key = format!("{POLICY_PREFIX}{run_id}");
        self.run_idempotent(|conn| match conn.command(&[b"GET", key.as_bytes()])? {
            RespValue::Bulk(s) | RespValue::Simple(s) => Ok(Some(s)),
            RespValue::Null => Ok(None),
            RespValue::Int(n) => Ok(Some(n.to_string())),
            RespValue::Array(_) => Err("unexpected RESP array for GET".to_owned()),
        })
    }

    fn get_standing(&self, run_id: &str, emergency_stop_key: &str) -> Result<(Option<String>, Option<String>), String> {
        let latch_key = format!("{LATCH_PREFIX}{run_id}");
        self.run_idempotent(|conn| {
            match conn.command(&[b"MGET", latch_key.as_bytes(), emergency_stop_key.as_bytes()])? {
                RespValue::Array(items) => {
                    let latched = items.first().and_then(RespValue::as_opt_string);
                    let halted = items.get(1).and_then(RespValue::as_opt_string);
                    Ok((latched, halted))
                }
                other => Err(format!("unexpected RESP reply for MGET: {other:?}")),
            }
        })
    }

    fn reserve(&self, params: &ReserveParams<'_>) -> Result<ReserveVerdict, String> {
        let key = format!("{USAGE_PREFIX}{}", params.run_id);
        let usd_cap = params.usd_cap.to_string();
        let token_cap = params.token_cap.to_string();
        let in_cost = params.in_cost.to_string();
        let in_tokens = params.in_tokens.to_string();
        let out_rate = format!("{:?}", params.out_rate);
        let want = params.want.to_string();
        let floor = params.floor.to_string();
        let max_req = params.max_requests.to_string();
        let ttl = LEDGER_TTL_SECS.to_string();
        let now = format!("{:?}", params.now_epoch);
        let hold = format!("{:?}", params.hold_seconds);

        let reply = self.run_once(|conn| {
            conn.command(&[
                b"EVAL",
                RESERVE_LUA.as_bytes(),
                b"1",
                key.as_bytes(),
                usd_cap.as_bytes(),
                token_cap.as_bytes(),
                in_cost.as_bytes(),
                in_tokens.as_bytes(),
                out_rate.as_bytes(),
                want.as_bytes(),
                floor.as_bytes(),
                max_req.as_bytes(),
                ttl.as_bytes(),
                now.as_bytes(),
                hold.as_bytes(),
                params.request_id.as_bytes(),
            ])
        })?;
        let RespValue::Array(items) = reply else {
            return Err("unexpected RESP reply for reserve EVAL".to_owned());
        };
        let verdict = items.first().and_then(RespValue::as_opt_string).unwrap_or_default();
        match verdict.as_str() {
            "ok" => {
                let granted = items.get(1).and_then(RespValue::as_u64).unwrap_or(0);
                let held_usd = items.get(2).and_then(RespValue::as_u64).unwrap_or(0);
                let held_tokens = items.get(3).and_then(RespValue::as_u64).unwrap_or(0);
                Ok(ReserveVerdict::Ok { granted, held_usd, held_tokens })
            }
            "busy" => Ok(ReserveVerdict::Busy),
            "requests" => Ok(ReserveVerdict::Requests),
            _ => Ok(ReserveVerdict::Budget),
        }
    }

    fn renew_hold(&self, run_id: &str, request_id: &str, until_epoch: f64) -> Result<bool, String> {
        let key = format!("{USAGE_PREFIX}{run_id}");
        let until = format!("{until_epoch:.3}");
        let reply = self.run_idempotent(|conn| {
            conn.command(&[
                b"EVAL",
                RENEW_LUA.as_bytes(),
                b"1",
                key.as_bytes(),
                request_id.as_bytes(),
                until.as_bytes(),
            ])
        })?;
        Ok(reply.as_i64() == Some(1))
    }

    fn settle(&self, params: &SettleParams<'_>) -> Result<Option<(u64, u64)>, String> {
        let key = format!("{USAGE_PREFIX}{}", params.run_id);
        let input = params.input.to_string();
        let output = params.output.to_string();
        let cache_read = params.cache_read.to_string();
        let cache_write = params.cache_write.to_string();
        let cost = params.cost_micro_usd.to_string();
        let now = format!("{:?}", params.now_epoch);
        let estimated = if params.estimated { "1" } else { "0" };
        let ttl = LEDGER_TTL_SECS.to_string();

        let reply = self.run_once(|conn| {
            conn.command(&[
                b"EVAL",
                SETTLE_LUA.as_bytes(),
                b"1",
                key.as_bytes(),
                input.as_bytes(),
                output.as_bytes(),
                cache_read.as_bytes(),
                cache_write.as_bytes(),
                cost.as_bytes(),
                params.request_id.as_bytes(),
                now.as_bytes(),
                estimated.as_bytes(),
                ttl.as_bytes(),
            ])
        })?;
        let RespValue::Array(items) = reply else {
            return Err("unexpected RESP reply for settle EVAL".to_owned());
        };
        let total_cost = items.first().and_then(RespValue::as_i64).unwrap_or(-1);
        let total_tokens = items.get(1).and_then(RespValue::as_i64).unwrap_or(-1);
        if total_cost < 0 {
            return Ok(None);
        }
        Ok(Some((u64::try_from(total_cost).unwrap_or(0), u64::try_from(total_tokens).unwrap_or(0))))
    }

    fn record_event(&self, run_id: &str, fields: &[(String, String)], increment_flags: bool) -> Result<(), String> {
        let key = format!("{EVENTS_PREFIX}{run_id}");
        let ttl = LEDGER_TTL_SECS.to_string();
        let mut xadd_args: Vec<&[u8]> = Vec::with_capacity(fields.len().saturating_mul(2).saturating_add(6));
        xadd_args.extend_from_slice(&[b"XADD", key.as_bytes(), b"MAXLEN", b"~", b"5000", b"*"]);
        for (k, v) in fields {
            xadd_args.push(k.as_bytes());
            xadd_args.push(v.as_bytes());
        }
        let mut buf = Vec::with_capacity(1024);
        encode_cmd(&xadd_args, &mut buf);
        encode_cmd(&[b"EXPIRE", key.as_bytes(), ttl.as_bytes()], &mut buf);
        let mut replies = 2usize;
        let usage_key = format!("{USAGE_PREFIX}{run_id}");
        if increment_flags {
            encode_cmd(&[b"HINCRBY", usage_key.as_bytes(), b"flags", b"1"], &mut buf);
            replies = 3;
        }
        self.run_once(|conn| {
            conn.write_all(&buf)?;
            for _ in 0..replies {
                let _ = conn.read_reply()?;
            }
            Ok(())
        })
    }

    fn record_denied(&self, run_id: &str, fields: &[(String, String)]) -> Result<(), String> {
        let key = format!("{DENIED_PREFIX}{run_id}");
        let ttl = EVIDENCE_TTL_SECS.to_string();
        let mut xadd_args: Vec<&[u8]> = Vec::with_capacity(fields.len().saturating_mul(2).saturating_add(6));
        xadd_args.extend_from_slice(&[b"XADD", key.as_bytes(), b"MAXLEN", b"~", b"500", b"*"]);
        for (k, v) in fields {
            xadd_args.push(k.as_bytes());
            xadd_args.push(v.as_bytes());
        }
        let mut buf = Vec::with_capacity(512);
        encode_cmd(&xadd_args, &mut buf);
        encode_cmd(&[b"EXPIRE", key.as_bytes(), ttl.as_bytes()], &mut buf);
        self.run_once(|conn| {
            conn.write_all(&buf)?;
            let _ = conn.read_reply()?;
            let _ = conn.read_reply()?;
            Ok(())
        })
    }

    fn latch(&self, run_id: &str, reason: &str, marker: &str) -> Result<(), String> {
        let latch_key = format!("{LATCH_PREFIX}{run_id}");
        let cancel_key = format!("{CANCEL_PREFIX}{run_id}");
        let latch_ttl = LEDGER_TTL_SECS.to_string();
        let cancel_ttl = EVIDENCE_TTL_SECS.to_string();
        let mut buf = Vec::with_capacity(256);
        encode_cmd(&[b"SET", latch_key.as_bytes(), reason.as_bytes(), b"EX", latch_ttl.as_bytes(), b"NX"], &mut buf);
        encode_cmd(&[b"SET", cancel_key.as_bytes(), marker.as_bytes(), b"EX", cancel_ttl.as_bytes(), b"NX"], &mut buf);
        self.run_idempotent(|conn| {
            conn.write_all(&buf)?;
            let _ = conn.read_reply()?;
            let _ = conn.read_reply()?;
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_redis_urls() {
        let u = RedisUrl::parse("redis://redis:6379/0");
        assert_eq!(u, Ok(RedisUrl { host: "redis".to_owned(), port: 6379, username: None, password: None, db: 0 }));

        let auth = RedisUrl::parse("redis://user:p%40ss@127.0.0.1:6380/2");
        assert_eq!(
            auth,
            Ok(RedisUrl {
                host: "127.0.0.1".to_owned(),
                port: 6380,
                username: Some("user".to_owned()),
                password: Some("p@ss".to_owned()),
                db: 2,
            })
        );

        assert!(RedisUrl::parse("rediss://redis:6379/0").is_err());
        assert!(RedisUrl::parse("http://redis:6379").is_err());
    }
}
