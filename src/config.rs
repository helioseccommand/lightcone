//! Configuration, constants, logging, and time/ID utilities for `lightcone`.

use std::fmt::Write as _;
use std::sync::atomic::{AtomicU8, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub const POLICY_PREFIX: &str = "agent:model:policy:";
pub const USAGE_PREFIX: &str = "agent:model:usage:";
pub const EVENTS_PREFIX: &str = "agent:model:events:";
pub const DENIED_PREFIX: &str = "agent:model:denied:";
pub const LATCH_PREFIX: &str = "agent:model:latch:";
pub const CANCEL_PREFIX: &str = "agent:run:cancel:";
pub const DEFAULT_EMERGENCY_STOP_KEY: &str = "autonomy:emergency_stop";

pub const MARKER_BUDGET: &str = "model_budget";
pub const MARKER_BLOCKED: &str = "model_blocked";
pub const LATCH_GUARDRAIL: &str = "blocked:guardrail";

pub const LEDGER_TTL_SECS: u64 = 48 * 3600;
pub const EVIDENCE_TTL_SECS: u64 = 7200;

pub const HARD_MAX_BODY_BYTES: usize = 32 * 1024 * 1024;
pub const MAX_RESPONSE_BYTES: usize = 64 * 1024 * 1024;
pub const DEFAULT_MAX_INFLIGHT_BODY_BYTES: usize = 128 * 1024 * 1024;
pub const DEFAULT_AGENT_HEAD_DEADLINE: Duration = Duration::from_secs(5);
pub const DEFAULT_ADMIN_HEAD_DEADLINE: Duration = Duration::from_secs(2);
pub const MIN_OUTPUT_TOKENS: u64 = 256;
pub const HOLD_SLACK_SECONDS: f64 = 60.0;
pub const MAX_UPSTREAMS: usize = 64;
pub const REPEAT_ROW_SECONDS: f64 = 60.0;
pub const USER_AGENT: &str = "lightcone-model-gateway/1";

pub const INTERNAL_ALLOW_ENV: &str = "MODEL_GATEWAY_INTERNAL_ALLOW";

pub const DEFAULT_STOP_RETRY_DELAYS: [Duration; 7] = [
    Duration::from_millis(500),
    Duration::from_secs(1),
    Duration::from_secs(2),
    Duration::from_secs(5),
    Duration::from_secs(10),
    Duration::from_secs(30),
    Duration::from_secs(60),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum LogLevel {
    Debug = 1,
    Info = 2,
    Warn = 3,
    Error = 4,
}

static LOG_THRESHOLD: AtomicU8 = AtomicU8::new(LogLevel::Info as u8);

impl LogLevel {
    #[must_use]
    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_uppercase().as_str() {
            "DEBUG" => Self::Debug,
            "WARN" | "WARNING" => Self::Warn,
            "ERROR" | "CRITICAL" => Self::Error,
            _ => Self::Info,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Debug => "DEBUG",
            Self::Info => "INFO",
            Self::Warn => "WARN",
            Self::Error => "ERROR",
        }
    }
}

pub fn set_log_level(level: LogLevel) {
    LOG_THRESHOLD.store(level as u8, Ordering::Relaxed);
}

pub fn log_line(level: LogLevel, message: &str) {
    if (level as u8) < LOG_THRESHOLD.load(Ordering::Relaxed) {
        return;
    }
    let secs = epoch_secs_f64();
    eprintln!("[{secs:.3}] [{}] lightcone: {message}", level.as_str());
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetEnvironment {
    Dev,
    Demo,
    Uat,
    Prod,
}

impl TargetEnvironment {
    pub fn from_env() -> Result<Self, String> {
        let raw = std::env::var("TARGET_ENVIRONMENT").unwrap_or_else(|_| "DEV".to_owned());
        Self::parse(&raw)
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_uppercase().as_str() {
            "" | "DEV" => Ok(Self::Dev),
            "DEMO" => Ok(Self::Demo),
            "UAT" => Ok(Self::Uat),
            "PROD" => Ok(Self::Prod),
            other => Err(format!(
                "TARGET_ENVIRONMENT={other:?} is not a recognized environment; expected one of DEMO, DEV, PROD, UAT"
            )),
        }
    }

    #[must_use]
    pub const fn is_strict(self) -> bool {
        matches!(self, Self::Uat | Self::Prod)
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Dev => "DEV",
            Self::Demo => "DEMO",
            Self::Uat => "UAT",
            Self::Prod => "PROD",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Config {
    pub redis_url: String,
    pub platform_url: String,
    pub platform_token: String,
    pub agent_port: u16,
    pub admin_port: u16,
    pub platform_timeout: Duration,
    pub grant_ttl: Duration,
    pub max_inflight: usize,
    pub agent_head_deadline: Duration,
    pub admin_head_deadline: Duration,
    pub max_inflight_body_bytes: usize,
    pub keepalive_seconds: f64,
    pub stream_idle_seconds: f64,
    pub request_timeout_seconds: f64,
    pub connect_timeout_seconds: f64,
    pub hold_renew_seconds: f64,
    pub upstream_proxy: Option<String>,
    pub emergency_stop_key: String,
    pub stop_retry_delays: Vec<Duration>,
    pub repeat_row_seconds: f64,
    pub log_level: LogLevel,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            redis_url: "redis://redis:6379/0".to_owned(),
            platform_url: "http://backend:8000".to_owned(),
            platform_token: String::new(),
            agent_port: 8810,
            admin_port: 8811,
            platform_timeout: Duration::from_secs(10),
            grant_ttl: Duration::from_secs(15),
            max_inflight: 64,
            agent_head_deadline: DEFAULT_AGENT_HEAD_DEADLINE,
            admin_head_deadline: DEFAULT_ADMIN_HEAD_DEADLINE,
            max_inflight_body_bytes: DEFAULT_MAX_INFLIGHT_BODY_BYTES,
            keepalive_seconds: 15.0,
            stream_idle_seconds: 300.0,
            request_timeout_seconds: 600.0,
            connect_timeout_seconds: 15.0,
            hold_renew_seconds: 60.0,
            upstream_proxy: None,
            emergency_stop_key: DEFAULT_EMERGENCY_STOP_KEY.to_owned(),
            stop_retry_delays: DEFAULT_STOP_RETRY_DELAYS.to_vec(),
            repeat_row_seconds: REPEAT_ROW_SECONDS,
            log_level: LogLevel::Info,
        }
    }
}

impl Config {
    #[must_use]
    pub fn from_env() -> Self {
        let log_level = std::env::var("LOG_LEVEL").map_or(LogLevel::Info, |v| LogLevel::parse(&v));
        set_log_level(log_level);

        let redis_url = env_non_empty("REDIS_URL").unwrap_or_else(|| "redis://redis:6379/0".to_owned());
        // Standing Heliosphere convention: prefer HELIOSPHERE_API_URL, fall back to legacy AEGIS_API_URL.
        let platform_url = env_non_empty("HELIOSPHERE_API_URL")
            .or_else(|| env_non_empty("AEGIS_API_URL"))
            .unwrap_or_else(|| "http://backend:8000".to_owned())
            .trim_end_matches('/')
            .to_owned();
        let platform_token = std::env::var("MODEL_GATEWAY_ADMIN_TOKEN").unwrap_or_default();

        let agent_port = env_u16("MODEL_AGENT_PORT", 8810);
        let admin_port = env_u16("MODEL_ADMIN_PORT", 8811);
        let platform_timeout = Duration::from_secs_f64(env_pos_f64("MODEL_PLATFORM_TIMEOUT", 10.0));
        let grant_ttl = Duration::from_secs_f64(env_pos_f64("MODEL_GRANT_TTL", 15.0));
        let max_inflight = env_usize("MODEL_MAX_INFLIGHT", 64);
        let agent_head_deadline = Duration::from_secs_f64(env_pos_f64(
            "MODEL_HEAD_DEADLINE_SECONDS",
            DEFAULT_AGENT_HEAD_DEADLINE.as_secs_f64(),
        ));
        let admin_head_deadline = Duration::from_secs_f64(env_pos_f64(
            "MODEL_ADMIN_HEAD_DEADLINE_SECONDS",
            DEFAULT_ADMIN_HEAD_DEADLINE.as_secs_f64(),
        ));
        let max_inflight_body_bytes = env_usize("MODEL_MAX_INFLIGHT_BODY_BYTES", DEFAULT_MAX_INFLIGHT_BODY_BYTES);
        let keepalive_seconds = env_pos_f64("MODEL_KEEPALIVE_SECONDS", 15.0);
        let stream_idle_seconds = env_pos_f64("MODEL_STREAM_IDLE_SECONDS", 300.0);
        let request_timeout_seconds = env_pos_f64("MODEL_REQUEST_TIMEOUT_SECONDS", 600.0);
        let connect_timeout_seconds = env_pos_f64("MODEL_CONNECT_TIMEOUT_SECONDS", 15.0);
        let hold_renew_seconds = env_pos_f64("MODEL_HOLD_RENEW_SECONDS", 60.0);
        let upstream_proxy = env_non_empty("MODEL_GATEWAY_UPSTREAM_PROXY");

        Self {
            redis_url,
            platform_url,
            platform_token,
            agent_port,
            admin_port,
            platform_timeout,
            grant_ttl,
            max_inflight,
            agent_head_deadline,
            admin_head_deadline,
            max_inflight_body_bytes,
            keepalive_seconds,
            stream_idle_seconds,
            request_timeout_seconds,
            connect_timeout_seconds,
            hold_renew_seconds,
            upstream_proxy,
            emergency_stop_key: DEFAULT_EMERGENCY_STOP_KEY.to_owned(),
            stop_retry_delays: DEFAULT_STOP_RETRY_DELAYS.to_vec(),
            repeat_row_seconds: REPEAT_ROW_SECONDS,
            log_level,
        }
    }
}

fn env_non_empty(name: &str) -> Option<String> {
    std::env::var(name).ok().map(|s| s.trim().to_owned()).filter(|s| !s.is_empty())
}

fn env_u16(name: &str, default: u16) -> u16 {
    std::env::var(name).ok().and_then(|v| v.trim().parse::<u16>().ok()).filter(|&v| v > 0).unwrap_or(default)
}

fn env_usize(name: &str, default: usize) -> usize {
    std::env::var(name).ok().and_then(|v| v.trim().parse::<usize>().ok()).filter(|&v| v > 0).unwrap_or(default)
}

fn env_pos_f64(name: &str, default: f64) -> f64 {
    std::env::var(name)
        .ok()
        .and_then(|v| v.trim().parse::<f64>().ok())
        .filter(|&v| v.is_finite() && v > 0.0)
        .unwrap_or(default)
}

#[must_use]
pub fn epoch_secs_f64() -> f64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0.0, |d| d.as_secs_f64())
}

#[must_use]
pub fn epoch_secs_u64() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// Validates a lowercase hyphenated UUID (`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`).
#[must_use]
pub fn is_valid_run_uuid(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.len() != 36 {
        return false;
    }
    for (idx, &b) in bytes.iter().enumerate() {
        let is_dash = matches!(idx, 8 | 13 | 18 | 23);
        if is_dash {
            if b != b'-' {
                return false;
            }
        } else if !matches!(b, b'0'..=b'9' | b'a'..=b'f') {
            return false;
        }
    }
    true
}

/// Generates `"req_<24 lowercase hex>"` matching Python's `"req_" + uuid.uuid4().hex[:24]`.
#[must_use]
pub fn new_request_id() -> String {
    let mut raw = [0u8; 12];
    if getrandom::getrandom(&mut raw).is_err() {
        // Monotonic fallback only if OS CSPRNG fails (should never happen on Linux).
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0u128, |d| d.as_nanos());
        let bytes = nanos.to_be_bytes();
        if let Some(tail) = bytes.get(4..16) {
            raw.copy_from_slice(tail);
        }
    }
    let mut out = String::with_capacity(28);
    out.push_str("req_");
    for b in raw {
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// Parses an ISO-8601 timestamp (`YYYY-MM-DD[T ]HH:MM:SS[.frac][Z|+HH:MM|-HH:MM]`) into Unix epoch seconds.
pub fn parse_iso8601_epoch_secs(raw: &str) -> Result<f64, String> {
    let s = raw.trim();
    let bytes = s.as_bytes();
    if bytes.len() < 19 {
        return Err("timestamp too short".to_owned());
    }
    let year = parse_i64_slice(s, 0, 4)?;
    if bytes.get(4) != Some(&b'-') || bytes.get(7) != Some(&b'-') {
        return Err("invalid date separator".to_owned());
    }
    let month = parse_u32_slice(s, 5, 7)?;
    let day = parse_u32_slice(s, 8, 10)?;
    if !matches!(bytes.get(10), Some(b'T' | b't' | b' ')) {
        return Err("invalid date-time separator".to_owned());
    }
    let hour = parse_u32_slice(s, 11, 13)?;
    if bytes.get(13) != Some(&b':') || bytes.get(16) != Some(&b':') {
        return Err("invalid time separator".to_owned());
    }
    let minute = parse_u32_slice(s, 14, 16)?;
    let second = parse_u32_slice(s, 17, 19)?;

    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || minute > 59 || second > 60 {
        return Err("timestamp field out of range".to_owned());
    }
    let max_day = days_in_month(year, month);
    if day > max_day {
        return Err("day out of range for month".to_owned());
    }

    let mut pos = 19usize;
    let mut frac = 0.0f64;
    if bytes.get(pos) == Some(&b'.') {
        pos = pos.saturating_add(1);
        let frac_start = pos;
        let mut scale = 0.1f64;
        while let Some(&b) = bytes.get(pos) {
            if !b.is_ascii_digit() {
                break;
            }
            frac += f64::from(b.saturating_sub(b'0')) * scale;
            scale *= 0.1;
            pos = pos.saturating_add(1);
        }
        if pos == frac_start {
            return Err("empty fractional seconds".to_owned());
        }
    }

    let tz_offset_secs: i64 = match bytes.get(pos) {
        None => 0,
        Some(b'Z' | b'z') => {
            if pos.saturating_add(1) != bytes.len() {
                return Err("trailing characters after Z".to_owned());
            }
            0
        }
        Some(&sign @ (b'+' | b'-')) => {
            let rest = bytes.get(pos.saturating_add(1)..).ok_or_else(|| "truncated timezone".to_owned())?;
            let (tz_h, tz_m) = if rest.len() == 5 && rest.get(2) == Some(&b':') {
                (
                    parse_u32_slice(s, pos.saturating_add(1), pos.saturating_add(3))?,
                    parse_u32_slice(s, pos.saturating_add(4), pos.saturating_add(6))?,
                )
            } else if rest.len() == 4 {
                (
                    parse_u32_slice(s, pos.saturating_add(1), pos.saturating_add(3))?,
                    parse_u32_slice(s, pos.saturating_add(3), pos.saturating_add(5))?,
                )
            } else {
                return Err("invalid timezone offset".to_owned());
            };
            if tz_h > 23 || tz_m > 59 {
                return Err("timezone offset out of range".to_owned());
            }
            let total = i64::from(tz_h).saturating_mul(3600).saturating_add(i64::from(tz_m).saturating_mul(60));
            if sign == b'-' { total.saturating_neg() } else { total }
        }
        Some(_) => return Err("unexpected trailing timezone character".to_owned()),
    };

    let days = days_from_civil(year, month, day);
    let secs = days
        .saturating_mul(86_400)
        .saturating_add(i64::from(hour).saturating_mul(3600))
        .saturating_add(i64::from(minute).saturating_mul(60))
        .saturating_add(i64::from(second))
        .saturating_sub(tz_offset_secs);
    #[allow(clippy::cast_precision_loss)]
    Ok(secs as f64 + frac)
}

fn parse_u32_slice(s: &str, start: usize, end: usize) -> Result<u32, String> {
    let part = s.get(start..end).ok_or_else(|| "slice out of bounds".to_owned())?;
    if !part.bytes().all(|b| b.is_ascii_digit()) {
        return Err("expected ASCII digits".to_owned());
    }
    part.parse::<u32>().map_err(|_| "invalid integer".to_owned())
}

fn parse_i64_slice(s: &str, start: usize, end: usize) -> Result<i64, String> {
    let part = s.get(start..end).ok_or_else(|| "slice out of bounds".to_owned())?;
    if !part.bytes().all(|b| b.is_ascii_digit()) {
        return Err("expected ASCII digits".to_owned());
    }
    part.parse::<i64>().map_err(|_| "invalid integer".to_owned())
}

const fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

const fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Howard Hinnant's civil-to-days algorithm (days since 1970-01-01).
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = if month <= 2 { year.saturating_sub(1) } else { year };
    let era = if y >= 0 { y } else { y.saturating_sub(399) }.saturating_div(400);
    let yoe = y.saturating_sub(era.saturating_mul(400));
    let m = i64::from(month);
    let d = i64::from(day);
    let mp = if m > 2 { m.saturating_sub(3) } else { m.saturating_add(9) };
    let doy = mp.saturating_mul(153).saturating_add(2).saturating_div(5).saturating_add(d).saturating_sub(1);
    let doe = yoe
        .saturating_mul(365)
        .saturating_add(yoe.saturating_div(4))
        .saturating_sub(yoe.saturating_div(100))
        .saturating_add(doy);
    era.saturating_mul(146_097).saturating_add(doe).saturating_sub(719_468)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_run_uuids() {
        assert!(is_valid_run_uuid("01234567-89ab-cdef-0123-456789abcdef"));
        assert!(!is_valid_run_uuid("01234567-89AB-cdef-0123-456789abcdef"));
        assert!(!is_valid_run_uuid("not-a-uuid"));
        assert!(!is_valid_run_uuid("01234567-89ab-cdef-0123-456789abcde"));
    }

    #[test]
    fn generates_request_ids() {
        let a = new_request_id();
        let b = new_request_id();
        assert!(a.starts_with("req_"));
        assert_eq!(a.len(), 28);
        assert_ne!(a, b);
    }

    #[test]
    fn parses_iso8601_timestamps() {
        let z = parse_iso8601_epoch_secs("1970-01-01T00:00:00Z");
        assert_eq!(z, Ok(0.0));
        let plus = parse_iso8601_epoch_secs("2026-12-18T12:30:45.500000+00:00");
        assert!(plus.is_ok());
        let off = parse_iso8601_epoch_secs("2026-12-18T14:30:45.500000+02:00");
        assert_eq!(plus, off);
        assert!(parse_iso8601_epoch_secs("2026-02-30T00:00:00Z").is_err());
        assert!(parse_iso8601_epoch_secs("not-a-date").is_err());
    }
}
