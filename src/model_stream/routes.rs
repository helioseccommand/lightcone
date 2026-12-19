//! Upstream routing (direct, Cloudflare AI Gateway, generic) and guardrail verdict classification.
//!
//! Exact Rust port of `backend/aegiscommand/services/agent_runtime/model_stream/routes.py`.
//! A route through a third-party gateway is a security control: nothing here can fall back
//! to a provider's direct `base_url`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde_json::{Map, Value};

use super::{Dialect, Operation};

pub const DIRECT: &str = "direct";
pub const CLOUDFLARE: &str = "cloudflare_ai_gateway";
pub const GENERIC: &str = "generic";

pub const KEY_PASS_THROUGH: &str = "pass_through";
pub const KEY_STORED: &str = "stored";

pub const CLOUDFLARE_BASE: &str = "https://gateway.ai.cloudflare.com/v1";
pub const CLOUDFLARE_DLP_HEADER: &str = "cf-aig-dlp";

pub const BLOCKED: &str = "blocked";
pub const FLAGGED: &str = "flagged";

const MAX_VERDICT_BODY: usize = 64 * 1024 * 1024;
const MAX_VERDICT_HEADER: usize = 16 * 1024;

const REQUEST_HEADERS: [&str; 10] = [
    "content-type",
    "content-length",
    "accept",
    "accept-encoding",
    "user-agent",
    "host",
    "connection",
    "transfer-encoding",
    "anthropic-version",
    "anthropic-beta",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteError {
    pub message: String,
}

impl RouteError {
    #[must_use]
    pub fn new(message: impl Into<String>) -> Self {
        Self { message: message.into() }
    }
}

impl fmt::Display for RouteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for RouteError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Route {
    pub kind: String,
    pub url: String,
    pub base: String,
    pub headers: BTreeMap<String, String>,
    pub provider_auth: bool,
    pub gateway_name: Option<String>,
}

impl Route {
    #[must_use]
    pub fn guarded(&self) -> bool {
        self.kind != DIRECT
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verdict {
    pub outcome: String,
    pub stage: String,
    pub source: String,
    pub code: Option<String>,
    pub detail: Option<String>,
}

#[must_use]
pub const fn path_for(dialect: Dialect, operation: Operation) -> Option<&'static str> {
    match (dialect, operation) {
        (Dialect::AnthropicMessages, Operation::Generate) => Some("/v1/messages"),
        (Dialect::AnthropicMessages, Operation::CountTokens) => Some("/v1/messages/count_tokens"),
        (Dialect::OpenAiChat, Operation::Generate) => Some("/chat/completions"),
        (Dialect::OpenAiResponses, Operation::Generate) => Some("/responses"),
        _ => None,
    }
}

/// `[0-9a-f]{32}`
#[must_use]
pub fn is_valid_cloudflare_account(s: &str) -> bool {
    s.len() == 32 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// `[A-Za-z0-9][A-Za-z0-9_-]{0,63}`
#[must_use]
pub fn is_valid_gateway_id(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.is_empty() || bytes.len() > 64 {
        return false;
    }
    let Some(&first) = bytes.first() else {
        return false;
    };
    if !first.is_ascii_alphanumeric() {
        return false;
    }
    bytes.get(1..).unwrap_or(&[]).iter().all(|&b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// `[A-Za-z0-9][A-Za-z0-9_-]{0,63}`
#[must_use]
pub fn is_valid_byok_alias(s: &str) -> bool {
    is_valid_gateway_id(s)
}

/// `[a-z0-9][a-z0-9-]{0,63}(?:/[a-z0-9][a-z0-9._-]{0,31}){0,2}`
#[must_use]
pub fn is_valid_provider_slug(s: &str) -> bool {
    if s.is_empty() {
        return false;
    }
    let mut count = 0usize;
    for (idx, seg) in s.split('/').enumerate() {
        count = count.saturating_add(1);
        if count > 3 || seg.is_empty() {
            return false;
        }
        let bytes = seg.as_bytes();
        let Some(&first) = bytes.first() else {
            return false;
        };
        if !matches!(first, b'a'..=b'z' | b'0'..=b'9') {
            return false;
        }
        if idx == 0 {
            if bytes.len() > 64 {
                return false;
            }
            if !bytes.get(1..).unwrap_or(&[]).iter().all(|&b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-')) {
                return false;
            }
        } else {
            if bytes.len() > 32 {
                return false;
            }
            if !bytes
                .get(1..)
                .unwrap_or(&[])
                .iter()
                .all(|&b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-'))
            {
                return false;
            }
        }
    }
    true
}

const fn is_header_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~'
        )
}

fn own_header(name: &str, label: &str) -> Result<String, RouteError> {
    if name.is_empty() || name.len() > 64 || !name.bytes().all(is_header_tchar) {
        return Err(RouteError::new(format!("the gateway's {label} header is not a header it can have to itself")));
    }
    let lowered = name.to_ascii_lowercase();
    if REQUEST_HEADERS.contains(&lowered.as_str()) {
        return Err(RouteError::new(format!("the gateway's {label} header is not a header it can have to itself")));
    }
    Ok(lowered)
}

fn plain_https(raw: &str, label: &str) -> Result<String, RouteError> {
    let trimmed = raw.trim().trim_end_matches('/');
    let Some(rest) = trimmed.strip_prefix("https://") else {
        return Err(RouteError::new(format!("{label} must be a plain https address")));
    };
    if rest.contains('?') || rest.contains('#') {
        return Err(RouteError::new(format!("{label} must be a plain https address")));
    }
    let authority = rest.split_once('/').map_or(rest, |(a, _)| a);
    if authority.is_empty() || authority.contains('@') {
        return Err(RouteError::new(format!("{label} must be a plain https address")));
    }
    let host = if let Some(bracketed) = authority.strip_prefix('[') {
        let Some((h, after)) = bracketed.split_once(']') else {
            return Err(RouteError::new(format!("{label} must be a plain https address")));
        };
        if !after.is_empty() && !after.starts_with(':') {
            return Err(RouteError::new(format!("{label} must be a plain https address")));
        }
        h
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        if p.parse::<u16>().is_err() {
            return Err(RouteError::new(format!("{label} must be a plain https address")));
        }
        h
    } else {
        authority
    };
    if host.is_empty() {
        return Err(RouteError::new(format!("{label} must be a plain https address")));
    }
    Ok(trimmed.to_owned())
}

fn attribution(run_id: Option<&str>, agent_id: Option<&str>) -> Option<String> {
    let mut map = Map::new();
    if let Some(r) = run_id
        && !r.is_empty()
    {
        map.insert("run".to_owned(), Value::String(r.to_owned()));
    }
    if let Some(a) = agent_id
        && !a.is_empty()
    {
        map.insert("agent".to_owned(), Value::String(a.to_owned()));
    }
    if map.is_empty() { None } else { serde_json::to_string(&Value::Object(map)).ok() }
}

fn provider_header(provider: &Map<String, Value>) -> Option<String> {
    let scheme = provider.get("auth_scheme").and_then(Value::as_str).unwrap_or("none");
    match scheme {
        "bearer" => Some("authorization".to_owned()),
        "x_api_key" => Some("x-api-key".to_owned()),
        "header" => provider
            .get("auth_header_name")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_ascii_lowercase),
        _ => None,
    }
}

fn key_mode(gateway: &Map<String, Value>) -> Result<&'static str, RouteError> {
    match gateway.get("key_mode").and_then(Value::as_str) {
        Some(KEY_PASS_THROUGH) => Ok(KEY_PASS_THROUGH),
        Some(KEY_STORED) => Ok(KEY_STORED),
        _ => Err(RouteError::new("the gateway's key mode is not one this platform knows")),
    }
}

fn build_cloudflare(
    gateway: &Map<String, Value>,
    path: &str,
    secret: Option<&str>,
    run_id: Option<&str>,
    agent_id: Option<&str>,
) -> Result<Route, RouteError> {
    let empty = Map::new();
    let config = gateway.get("config").and_then(Value::as_object).unwrap_or(&empty);
    let account = config.get("account_id").and_then(Value::as_str).unwrap_or("");
    let gateway_id = config.get("gateway_id").and_then(Value::as_str).unwrap_or("");
    let slug = gateway.get("provider_slug").and_then(Value::as_str).unwrap_or("");

    if !is_valid_cloudflare_account(account) {
        return Err(RouteError::new("the Cloudflare account id is not a 32-character account id"));
    }
    if !is_valid_gateway_id(gateway_id) {
        return Err(RouteError::new("the Cloudflare gateway id is not a gateway id"));
    }
    if !is_valid_provider_slug(slug) {
        return Err(RouteError::new(
            "the provider's name in the Cloudflare gateway URL is missing or not a provider name",
        ));
    }
    let stored = key_mode(gateway)? == KEY_STORED;
    let non_empty_secret = secret.filter(|s| !s.is_empty());
    if stored && non_empty_secret.is_none() {
        return Err(RouteError::new(
            "a key stored at the gateway needs the gateway's own token: Cloudflare substitutes one only on an authenticated gateway",
        ));
    }

    let mut headers = BTreeMap::new();
    if let Some(tok) = non_empty_secret {
        headers.insert("cf-aig-authorization".to_owned(), format!("Bearer {tok}"));
    }
    headers.insert("cf-aig-no-wholesale".to_owned(), "true".to_owned());
    if gateway.get("cache_enabled") != Some(&Value::Bool(true)) {
        headers.insert("cf-aig-skip-cache".to_owned(), "true".to_owned());
    }
    if gateway.get("log_payloads") != Some(&Value::Bool(true)) {
        headers.insert("cf-aig-collect-log-payload".to_owned(), "false".to_owned());
    }
    if let Some(tags) = attribution(run_id, agent_id) {
        headers.insert("cf-aig-metadata".to_owned(), tags);
    }
    if let Some(alias_val) = config.get("byok_alias")
        && !alias_val.is_null()
    {
        let alias = value_to_plain_string(alias_val);
        if !is_valid_byok_alias(&alias) {
            return Err(RouteError::new("the stored key's alias is not an alias"));
        }
        if stored {
            headers.insert("cf-aig-byok-alias".to_owned(), alias);
        }
    }

    let base = format!("{CLOUDFLARE_BASE}/{account}/{gateway_id}/{slug}");
    let url = format!("{base}{path}");
    let gateway_name = gateway.get("name").and_then(Value::as_str).filter(|s| !s.is_empty()).map(ToOwned::to_owned);
    Ok(Route { kind: CLOUDFLARE.to_owned(), url, base, headers, provider_auth: !stored, gateway_name })
}

fn build_generic(
    provider: &Map<String, Value>,
    gateway: &Map<String, Value>,
    dialect: Dialect,
    path: &str,
    secret: Option<&str>,
    run_id: Option<&str>,
    agent_id: Option<&str>,
) -> Result<Route, RouteError> {
    let empty = Map::new();
    let config = gateway.get("config").and_then(Value::as_object).unwrap_or(&empty);
    let templates = config.get("url_templates").and_then(Value::as_object).unwrap_or(&empty);
    let Some(raw_template) = templates.get(dialect.as_str()) else {
        return Err(RouteError::new(format!("the gateway has no address for {}", dialect.as_str())));
    };
    let template_str = value_to_plain_string(raw_template);
    let base = plain_https(&template_str, &format!("the gateway's address for {}", dialect.as_str()))?;
    let stored = key_mode(gateway)? == KEY_STORED;

    let mut headers = BTreeMap::new();
    let raw_auth_header =
        config.get("auth_header").and_then(Value::as_str).filter(|s| !s.is_empty()).unwrap_or("authorization");
    let auth_name = own_header(raw_auth_header, "token")?;

    if let Some(tok) = secret.filter(|s| !s.is_empty()) {
        let prefix = match config.get("auth_prefix") {
            None | Some(Value::Null) => "Bearer ".to_owned(),
            Some(v) => value_to_plain_string(v),
        };
        headers.insert(auth_name.clone(), format!("{prefix}{tok}"));
        if !stored && provider_header(provider).as_deref() == Some(auth_name.as_str()) {
            return Err(RouteError::new(format!(
                "the gateway's token and the provider's key would travel in the same header ({auth_name}): \
                 store the key at the gateway, or give the gateway's token a header of its own"
            )));
        }
    }

    if let Some(meta_val) = config.get("metadata_header")
        && !meta_val.is_null()
    {
        let meta_str = value_to_plain_string(meta_val);
        if !meta_str.is_empty() {
            let tagged = own_header(&meta_str, "metadata")?;
            if tagged == auth_name || (!stored && provider_header(provider).as_deref() == Some(tagged.as_str())) {
                return Err(RouteError::new("the gateway's metadata header is one a secret already travels in"));
            }
            if let Some(tags) = attribution(run_id, agent_id) {
                headers.insert(tagged, tags);
            }
        }
    }

    let url = format!("{base}{path}");
    let gateway_name = gateway.get("name").and_then(Value::as_str).filter(|s| !s.is_empty()).map(ToOwned::to_owned);
    Ok(Route { kind: GENERIC.to_owned(), url, base, headers, provider_auth: !stored, gateway_name })
}

pub fn build(
    provider: &Map<String, Value>,
    gateway: Option<&Map<String, Value>>,
    dialect: Dialect,
    operation: Operation,
    gateway_secret: Option<&str>,
    run_id: Option<&str>,
    agent_id: Option<&str>,
) -> Result<Route, RouteError> {
    let Some(path) = path_for(dialect, operation) else {
        return Err(RouteError::new(format!(
            "there is no {:?} operation for {:?}",
            operation.as_str(),
            dialect.as_str()
        )));
    };
    let Some(gw) = gateway else {
        let base = provider.get("base_url").and_then(Value::as_str).unwrap_or("").trim().trim_end_matches('/');
        if base.is_empty() {
            return Err(RouteError::new("this provider has no address to call"));
        }
        return Ok(Route {
            kind: DIRECT.to_owned(),
            url: format!("{base}{path}"),
            base: base.to_owned(),
            headers: BTreeMap::new(),
            provider_auth: true,
            gateway_name: None,
        });
    };
    match gw.get("kind").and_then(Value::as_str) {
        Some(CLOUDFLARE) => build_cloudflare(gw, path, gateway_secret, run_id, agent_id),
        Some(GENERIC) => build_generic(provider, gw, dialect, path, gateway_secret, run_id, agent_id),
        _ => Err(RouteError::new("the gateway is of a kind this platform does not route through")),
    }
}

// ---- verdicts ---------------------------------------------------------------------------

fn value_to_plain_string(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Bool(b) => if *b { "true" } else { "false" }.to_owned(),
        Value::Number(n) => n.to_string(),
        _ => String::new(),
    }
}

fn scalar_text(v: &Value) -> Option<String> {
    match v {
        Value::Bool(b) => Some(if *b { "true" } else { "false" }.to_owned()),
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

fn parse_verdict_json(body: Option<&[u8]>) -> Option<Value> {
    let bytes = body?;
    if bytes.is_empty() || bytes.len() > MAX_VERDICT_BODY {
        return None;
    }
    serde_json::from_slice::<Value>(bytes).ok()
}

fn extract_errors(payload: &Value) -> Vec<&Map<String, Value>> {
    match payload {
        Value::Array(items) => items.iter().filter_map(Value::as_object).collect(),
        Value::Object(map) => {
            let mut found = Vec::new();
            for name in ["errors", "error"] {
                if let Some(val) = map.get(name) {
                    if let Some(obj) = val.as_object() {
                        found.push(obj);
                    } else if let Some(arr) = val.as_array() {
                        found.extend(arr.iter().filter_map(Value::as_object));
                    }
                }
            }
            if map.contains_key("code") {
                found.push(map);
            }
            found
        }
        _ => Vec::new(),
    }
}

fn find_header<'a>(headers: &'a BTreeMap<String, String>, name: &str) -> Option<&'a str> {
    if let Some(v) = headers.get(name) {
        return Some(v.as_str());
    }
    for (k, v) in headers {
        if k.eq_ignore_ascii_case(name) {
            return Some(v.as_str());
        }
    }
    None
}

fn at_path<'a>(payload: &'a Value, path: &str) -> Option<&'a Value> {
    let mut current = payload;
    for part in path.split('.') {
        match current {
            Value::Object(map) => {
                current = map.get(part)?;
            }
            Value::Array(arr) => {
                let idx = part.parse::<usize>().ok()?;
                current = arr.get(idx)?;
            }
            _ => return None,
        }
    }
    Some(current)
}

fn cloudflare_block_code(code: &str) -> Option<(&'static str, &'static str)> {
    match code {
        "2016" => Some(("prompt", "guardrails")),
        "2017" => Some(("response", "guardrails")),
        "2029" => Some(("prompt", "dlp")),
        "2030" => Some(("response", "dlp")),
        _ => None,
    }
}

fn cloudflare_verdict(status: u16, headers: &BTreeMap<String, String>, body: Option<&[u8]>) -> Option<Verdict> {
    if status >= 400
        && let Some(payload) = parse_verdict_json(body)
    {
        for err in extract_errors(&payload) {
            if let Some(code) = err.get("code").and_then(scalar_text)
                && let Some((stage, source)) = cloudflare_block_code(&code)
            {
                let detail = err.get("message").and_then(Value::as_str).map(|s| s.chars().take(300).collect());
                return Some(Verdict {
                    outcome: BLOCKED.to_owned(),
                    stage: stage.to_owned(),
                    source: source.to_owned(),
                    code: Some(code),
                    detail,
                });
            }
        }
    }

    let raw = find_header(headers, CLOUDFLARE_DLP_HEADER)?;
    if raw.is_empty() || raw.len() > MAX_VERDICT_HEADER {
        return None;
    }
    let finding = serde_json::from_str::<Value>(raw).ok()?;
    let finding_obj = finding.as_object()?;
    let action = finding_obj.get("action").and_then(Value::as_str)?;
    if !matches!(action, "BLOCK" | "FLAG") {
        return None;
    }
    let mut checks = BTreeSet::new();
    let mut policies = BTreeSet::new();
    if let Some(Value::Array(items)) = finding_obj.get("findings") {
        for item in items {
            if let Some(obj) = item.as_object() {
                if let Some(check) = obj.get("check") {
                    checks.insert(value_to_plain_string(check));
                }
                if let Some(Value::Array(pids)) = obj.get("policy_ids") {
                    for pid in pids {
                        if let Some(p) = pid.as_str() {
                            policies.insert(p.to_owned());
                        }
                    }
                }
            }
        }
    }
    let stage = if checks.len() == 1 && checks.contains("RESPONSE") { "response" } else { "prompt" };
    let joined: String = policies.into_iter().collect::<Vec<_>>().join(", ");
    let detail = if joined.is_empty() { None } else { Some(joined.chars().take(300).collect()) };
    Some(Verdict {
        outcome: if action == "BLOCK" { BLOCKED } else { FLAGGED }.to_owned(),
        stage: stage.to_owned(),
        source: "dlp".to_owned(),
        code: None,
        detail,
    })
}

fn signature_verdict(config: &Map<String, Value>, status: u16, body: Option<&[u8]>) -> Option<Verdict> {
    let signatures = config.get("block_signatures").and_then(Value::as_array)?;
    let mut parsed_body: Option<Option<Value>> = None;
    for raw_sig in signatures {
        let Some(sig) = raw_sig.as_object() else {
            continue;
        };
        let wants_status = sig.get("status").and_then(Value::as_u64).and_then(|v| u16::try_from(v).ok());
        let path = sig.get("json_path").and_then(Value::as_str).filter(|s| !s.is_empty());
        if wants_status.is_none() && path.is_none() {
            continue;
        }
        if let Some(expected_status) = wants_status
            && expected_status != status
        {
            continue;
        }
        if let Some(p) = path {
            let payload_ref = parsed_body.get_or_insert_with(|| parse_verdict_json(body));
            let Some(payload) = payload_ref.as_ref() else {
                continue;
            };
            let Some(found) = at_path(payload, p) else {
                continue;
            };
            if found.is_null() {
                continue;
            }
            if let Some(expected) = sig.get("equals")
                && !expected.is_null()
                && scalar_text(found) != scalar_text(expected)
            {
                continue;
            }
        }
        let stage = match sig.get("stage").and_then(Value::as_str) {
            Some("response") => "response",
            _ => "prompt",
        };
        let outcome = if sig.get("verdict").and_then(Value::as_str) == Some(FLAGGED) { FLAGGED } else { BLOCKED };
        return Some(Verdict {
            outcome: outcome.to_owned(),
            stage: stage.to_owned(),
            source: "signature".to_owned(),
            code: wants_status.map(|s| s.to_string()),
            detail: None,
        });
    }
    None
}

#[must_use]
pub fn classify(
    gateway: Option<&Map<String, Value>>,
    status: u16,
    headers: &BTreeMap<String, String>,
    body: Option<&[u8]>,
) -> Option<Verdict> {
    let gw = gateway?;
    match gw.get("kind").and_then(Value::as_str) {
        Some(CLOUDFLARE) => cloudflare_verdict(status, headers, body),
        Some(GENERIC) => {
            let empty = Map::new();
            let config = gw.get("config").and_then(Value::as_object).unwrap_or(&empty);
            signature_verdict(config, status, body)
        }
        _ => None,
    }
}
