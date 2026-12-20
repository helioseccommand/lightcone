//! Request parameter policy: parses, validates, and rebuilds requests strictly from allowlists.
//!
//! Exact Rust port of `backend/aegiscommand/services/agent_runtime/model_stream/policy.py`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde_json::{Map, Value, json};

use super::Dialect;
use super::errors::ErrorKind;
use super::usage::InlineMedia;

pub const DEFAULT_OUTPUT_CEILING: u64 = 32_000;
pub const DEFAULT_ANTHROPIC_VERSION: &str = "2023-06-01";
pub const MAX_DROPPED_KEY_CHARS: usize = 64;
const MAX_DROPPED_KEYS: usize = 64;
const DEFAULT_PROVIDER_TOOL_RESERVE_USES: u64 = 5;

const RESPONSES_INPUT_ITEM_TYPES: [&str; 14] = [
    "message",
    "function_call",
    "function_call_output",
    "custom_tool_call",
    "custom_tool_call_output",
    "local_shell_call",
    "local_shell_call_output",
    "shell_call",
    "shell_call_output",
    "apply_patch_call",
    "apply_patch_call_output",
    "computer_call",
    "computer_call_output",
    "reasoning",
];

pub const REMOTE_MCP: &str = "remote_mcp";
pub const WEB_FETCH: &str = "web_fetch";
pub const CODE_EXECUTION: &str = "code_execution";

const ANTHROPIC_KEYS: [&str; 16] = [
    "messages",
    "max_tokens",
    "system",
    "stop_sequences",
    "stream",
    "temperature",
    "top_p",
    "top_k",
    "tools",
    "tool_choice",
    "thinking",
    "output_config",
    "output_format",
    "cache_control",
    "context_management",
    "fallback_credit_token",
];

const ANTHROPIC_COUNT_KEYS: [&str; 8] =
    ["messages", "system", "tools", "tool_choice", "thinking", "output_config", "output_format", "context_management"];

const ANTHROPIC_CLIENT_TOOLS: [&str; 4] = ["bash_", "text_editor_", "computer_", "memory_"];

pub const ANTHROPIC_BETAS: [&str; 14] = [
    "interleaved-thinking-2025-05-14",
    "fine-grained-tool-streaming-2025-05-14",
    "token-efficient-tools-2025-02-19",
    "output-128k-2025-02-19",
    "prompt-caching-2024-07-31",
    "extended-cache-ttl-2025-04-11",
    "context-management-2025-06-27",
    "structured-outputs-2025-11-13",
    "effort-2025-11-24",
    "computer-use-2025-01-24",
    "computer-use-2025-11-24",
    "task-budgets-2026-03-13",
    "fallback-credit-2026-06-01",
    "fallback-credit-2026-07-01",
];

const CHAT_KEYS: [&str; 24] = [
    "messages",
    "stream",
    "temperature",
    "top_p",
    "presence_penalty",
    "frequency_penalty",
    "logit_bias",
    "logprobs",
    "top_logprobs",
    "stop",
    "seed",
    "response_format",
    "tools",
    "tool_choice",
    "parallel_tool_calls",
    "functions",
    "function_call",
    "reasoning_effort",
    "verbosity",
    "user",
    "safety_identifier",
    "prompt_cache_key",
    "prompt_cache_retention",
    "prediction",
];

const CHAT_CLIENT_TOOLS: [&str; 2] = ["function", "custom"];

const RESPONSES_KEYS: [&str; 18] = [
    "input",
    "instructions",
    "stream",
    "temperature",
    "top_p",
    "max_tool_calls",
    "tools",
    "tool_choice",
    "parallel_tool_calls",
    "reasoning",
    "text",
    "truncation",
    "include",
    "user",
    "safety_identifier",
    "prompt_cache_key",
    "prompt_cache_retention",
    "top_logprobs",
];

const RESPONSES_CLIENT_TOOLS: [&str; 7] =
    ["function", "custom", "local_shell", "apply_patch", "computer_use_preview", "computer_use", "computer"];

pub const CONTROLLED_PARAMS: [&str; 39] = [
    "model",
    "messages",
    "input",
    "system",
    "instructions",
    "tools",
    "tool_choice",
    "functions",
    "function_call",
    "stream",
    "stream_options",
    "max_tokens",
    "max_completion_tokens",
    "max_output_tokens",
    "metadata",
    "mcp_servers",
    "container",
    "fallbacks",
    "speed",
    "service_tier",
    "inference_geo",
    "store",
    "n",
    "modalities",
    "audio",
    "web_search_options",
    "background",
    "previous_response_id",
    "conversation",
    "prompt",
    "plugins",
    "models",
    "route",
    "provider",
    "transforms",
    "search_parameters",
    "web_search",
    "extra_body",
    "extra_headers",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    pub code: String,
    pub message: String,
    pub kind: ErrorKind,
}

impl Refusal {
    #[must_use]
    pub fn invalid(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self { code: code.into(), message: message.into(), kind: ErrorKind::InvalidRequest }
    }

    #[must_use]
    pub fn with_kind(code: impl Into<String>, message: impl Into<String>, kind: ErrorKind) -> Self {
        Self { code: code.into(), message: message.into(), kind }
    }
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for Refusal {}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum CacheWriteTier {
    #[default]
    None,
    Short,
    Long,
}

#[derive(Debug, Clone)]
pub struct Decision {
    pub body: Map<String, Value>,
    pub model: String,
    pub upstream_model: String,
    pub stream: bool,
    pub output_field: Option<String>,
    pub requested_output: Option<u64>,
    pub dropped: Vec<String>,
    pub headers: BTreeMap<String, String>,
    pub inline_bytes: u64,
    pub inline_media: InlineMedia,
    pub cache_write_tier: CacheWriteTier,
    pub reserved_provider_tool_uses: u64,
}

impl Decision {
    pub fn set_output_ceiling(&mut self, tokens: u64) {
        if let Some(ref field) = self.output_field {
            self.body.insert(field.clone(), json!(tokens));
        }
    }
}

/// Strips optional `(?:_preview)?(?:_\d{8}|_\d{4}_\d{2}_\d{2}|_\d{4}-\d{2}-\d{2})?$` suffix.
#[must_use]
pub fn tool_family(tool_type: &str) -> &str {
    let mut s = strip_dated_suffix(tool_type);
    if let Some(stripped) = s.strip_suffix("_preview") {
        s = stripped;
    }
    if s.is_empty() { tool_type } else { s }
}

fn strip_dated_suffix(s: &str) -> &str {
    let bytes = s.as_bytes();
    // _YYYY_MM_DD or _YYYY-MM-DD (11 bytes)
    if bytes.len() >= 11 {
        let split = bytes.len().saturating_sub(11);
        if let Some(tail) = bytes.get(split..)
            && tail.first() == Some(&b'_')
            && is_digits(tail.get(1..5))
            && is_digits(tail.get(6..8))
            && is_digits(tail.get(9..11))
            && ((tail.get(5) == Some(&b'_') && tail.get(8) == Some(&b'_'))
                || (tail.get(5) == Some(&b'-') && tail.get(8) == Some(&b'-')))
        {
            return s.get(..split).unwrap_or(s);
        }
    }
    // _YYYYMMDD (9 bytes)
    if bytes.len() >= 9 {
        let split = bytes.len().saturating_sub(9);
        if let Some(tail) = bytes.get(split..)
            && tail.first() == Some(&b'_')
            && is_digits(tail.get(1..9))
        {
            return s.get(..split).unwrap_or(s);
        }
    }
    s
}

fn is_digits(slice: Option<&[u8]>) -> bool {
    slice.is_some_and(|s| !s.is_empty() && s.iter().all(u8::is_ascii_digit))
}

fn is_valid_version(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 10
        && is_digits(b.get(0..4))
        && b.get(4) == Some(&b'-')
        && is_digits(b.get(5..7))
        && b.get(7) == Some(&b'-')
        && is_digits(b.get(8..10))
}

#[must_use]
pub fn valid_beta(name: &str) -> bool {
    let b = name.as_bytes();
    if b.len() < 3 || b.len() > 64 {
        return false;
    }
    let Some(&first) = b.first() else {
        return false;
    };
    if !matches!(first, b'a'..=b'z' | b'0'..=b'9') {
        return false;
    }
    b.get(1..).unwrap_or(&[]).iter().all(|&c| matches!(c, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'-'))
}

#[must_use]
pub fn valid_extra_param(name: &str) -> bool {
    let b = name.as_bytes();
    if b.is_empty() || b.len() > 64 {
        return false;
    }
    let Some(&first) = b.first() else {
        return false;
    };
    if !first.is_ascii_lowercase() {
        return false;
    }
    if !b.get(1..).unwrap_or(&[]).iter().all(|&c| matches!(c, b'a'..=b'z' | b'0'..=b'9' | b'_')) {
        return false;
    }
    !CONTROLLED_PARAMS.contains(&name)
}

fn positive_int(value: Option<&Value>, name: &str) -> Result<u64, Refusal> {
    match value {
        Some(Value::Number(n)) => {
            if let Some(u) = n.as_u64()
                && u >= 1
            {
                return Ok(u);
            }
            Err(Refusal::invalid("param.invalid", format!("{name}: expected a positive integer")))
        }
        _ => Err(Refusal::invalid("param.invalid", format!("{name}: expected a positive integer"))),
    }
}

fn flag(value: Option<&Value>, name: &str) -> Result<bool, Refusal> {
    match value {
        None | Some(Value::Null) => Ok(false),
        Some(Value::Bool(b)) => Ok(*b),
        _ => Err(Refusal::invalid("param.invalid", format!("{name}: expected true or false"))),
    }
}

fn as_list<'a>(value: Option<&'a Value>, name: &str) -> Result<&'a Vec<Value>, Refusal> {
    value.and_then(Value::as_array).ok_or_else(|| Refusal::invalid("param.invalid", format!("{name}: expected a list")))
}

fn provider_tool(family: &str, allowed: &BTreeSet<String>, where_at: &str) -> Result<(), Refusal> {
    if allowed.contains(family) {
        return Ok(());
    }
    if family == REMOTE_MCP {
        return Err(Refusal::invalid(
            "param.remote_mcp",
            format!(
                "{where_at}: a provider-side MCP connection is not allowed for this run; \
                 tools reach the run through the platform's own MCP servers"
            ),
        ));
    }
    Err(Refusal::invalid(
        "param.provider_tool",
        format!("{where_at}: the provider-executed tool '{family}' is not allowed by this run's security profile"),
    ))
}

fn push_dropped(dropped: &mut Vec<String>, key: &str) {
    if dropped.len() < MAX_DROPPED_KEYS {
        dropped.push(key.chars().take(MAX_DROPPED_KEY_CHARS).collect());
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InlineKind {
    Image,
    Document,
    Audio,
}

fn classify_data_url(url: &str) -> InlineKind {
    let rest = url.strip_prefix("data:").unwrap_or("");
    let header = rest.split_once(',').map_or(rest, |(h, _)| h);
    let mime = header.split_once(';').map_or(header, |(m, _)| m).trim();
    let lower: String = mime.chars().take(32).collect::<String>().to_ascii_lowercase();
    if lower.starts_with("image/") {
        InlineKind::Image
    } else if lower.starts_with("audio/") {
        InlineKind::Audio
    } else {
        InlineKind::Document
    }
}

fn classify_media_type(block_kind: &str, media_type: Option<&str>) -> InlineKind {
    let Some(mt) = media_type else {
        return InlineKind::Document;
    };
    let lower: String = mt.trim().chars().take(32).collect::<String>().to_ascii_lowercase();
    if block_kind == "image" && lower.starts_with("image/") {
        InlineKind::Image
    } else if lower.starts_with("audio/") {
        InlineKind::Audio
    } else {
        InlineKind::Document
    }
}

struct Scan<'a> {
    allowed: &'a BTreeSet<String>,
    media: InlineMedia,
    cache_write_tier: CacheWriteTier,
    provider_tool_uses: u64,
}

impl<'a> Scan<'a> {
    const fn new(allowed: &'a BTreeSet<String>) -> Self {
        Self {
            allowed,
            media: InlineMedia { bytes: 0, images: 0, documents: 0, audio: 0, audio_bytes: 0 },
            cache_write_tier: CacheWriteTier::None,
            provider_tool_uses: 0,
        }
    }

    const fn note_provider_tool_uses(&mut self, uses: u64) {
        self.provider_tool_uses = self.provider_tool_uses.saturating_add(uses);
    }

    fn inline_typed(&mut self, data: Option<&Value>, kind: InlineKind) {
        if let Some(Value::String(s)) = data
            && !s.is_empty()
        {
            let n = u64::try_from(s.chars().count()).unwrap_or(u64::MAX);
            self.media.bytes = self.media.bytes.saturating_add(n);
            match kind {
                InlineKind::Image => self.media.images = self.media.images.saturating_add(1),
                InlineKind::Document => self.media.documents = self.media.documents.saturating_add(1),
                InlineKind::Audio => {
                    self.media.audio = self.media.audio.saturating_add(1);
                    self.media.audio_bytes = self.media.audio_bytes.saturating_add(n);
                }
            }
        }
    }

    fn note_cache_control(&mut self, value: Option<&Value>) {
        if let Some(Value::Object(cc)) = value {
            if cc.get("ttl").and_then(Value::as_str) == Some("1h") {
                self.cache_write_tier = CacheWriteTier::Long;
            } else if self.cache_write_tier == CacheWriteTier::None {
                self.cache_write_tier = CacheWriteTier::Short;
            }
        }
    }
}

fn require_data_url(url: Option<&Value>, where_at: &str, scan: &mut Scan<'_>) -> Result<(), Refusal> {
    if let Some(Value::String(s)) = url
        && s.starts_with("data:")
    {
        let kind = classify_data_url(s);
        scan.inline_typed(url, kind);
        return Ok(());
    }
    if !scan.allowed.contains(WEB_FETCH) {
        return Err(Refusal::invalid(
            "param.url_source",
            format!("{where_at}: content the provider would fetch by URL is not allowed for this run; send it inline"),
        ));
    }
    Ok(())
}

fn stored_refusal(where_at: &str) -> Refusal {
    Refusal::invalid(
        "param.stored_state",
        format!(
            "{where_at}: references to content or state kept at the provider are not available through this gateway"
        ),
    )
}

fn is_remote(value: Option<&Value>) -> bool {
    let Some(Value::String(s)) = value else {
        return false;
    };
    let prefix: String = s.chars().take(8).collect();
    let lower = prefix.to_ascii_lowercase();
    lower.starts_with("http://") || lower.starts_with("https://")
}

fn is_truthy(value: Option<&Value>) -> bool {
    match value {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(Value::Number(n)) => n.as_f64().is_some_and(|v| v != 0.0),
        Some(Value::String(s)) => !s.is_empty(),
        Some(Value::Array(a)) => !a.is_empty(),
        Some(Value::Object(m)) => !m.is_empty(),
    }
}

fn named_urls(part: &Map<String, Value>, where_at: &str, scan: &mut Scan<'_>, deeper: bool) -> Result<(), Refusal> {
    for (name, value) in part {
        if name == "url" || name.ends_with("_url") {
            let target = value.as_object().and_then(|o| o.get("url")).unwrap_or(value);
            if target.is_string() {
                require_data_url(Some(target), &format!("{where_at}.{name}"), scan)?;
            }
        } else if name == "file_id" && is_truthy(Some(value)) {
            return Err(stored_refusal(where_at));
        } else if deeper && let Some(nested) = value.as_object() {
            named_urls(nested, &format!("{where_at}.{name}"), scan, false)?;
        }
    }
    Ok(())
}

// ---- Anthropic Messages -----------------------------------------------------------

fn anthropic_blocks(blocks: Option<&Value>, where_at: &str, scan: &mut Scan<'_>) -> Result<(), Refusal> {
    let Some(Value::Array(items)) = blocks else {
        return Ok(());
    };
    for (index, item) in items.iter().enumerate() {
        let Some(block) = item.as_object() else {
            continue;
        };
        scan.note_cache_control(block.get("cache_control"));
        let kind = block.get("type").and_then(Value::as_str).unwrap_or("");
        let here = format!("{where_at}[{index}]");
        if let Some(source) = block.get("source").and_then(Value::as_object) {
            let source_type = source.get("type").and_then(Value::as_str).unwrap_or("");
            if source_type == "file" || is_truthy(source.get("file_id")) {
                return Err(stored_refusal(&format!("{here}.source")));
            }
            if source_type == "url" || source.get("url").is_some_and(Value::is_string) {
                require_data_url(source.get("url"), &format!("{here}.source"), scan)?;
            } else if source_type == "content" {
                anthropic_blocks(source.get("content"), &format!("{here}.source.content"), scan)?;
            } else if source_type == "base64" {
                let media_kind = classify_media_type(kind, source.get("media_type").and_then(Value::as_str));
                scan.inline_typed(source.get("data"), media_kind);
            }
        }
        if kind == "tool_result" {
            anthropic_blocks(block.get("content"), &format!("{here}.content"), scan)?;
        } else if kind == "container_upload" {
            return Err(stored_refusal(&here));
        }
    }
    Ok(())
}

fn tool_reserved_uses(obj: &Map<String, Value>, fallback: u64) -> u64 {
    obj.get("max_uses").and_then(Value::as_u64).filter(|&n| n > 0).unwrap_or(fallback)
}

fn anthropic_tools(tools: &Value, allowed: &BTreeSet<String>, scan: &mut Scan<'_>) -> Result<(), Refusal> {
    for (index, tool) in as_list(Some(tools), "tools")?.iter().enumerate() {
        let Some(obj) = tool.as_object() else {
            return Err(Refusal::invalid("param.invalid", format!("tools[{index}]: expected an object")));
        };
        scan.note_cache_control(obj.get("cache_control"));
        let Some(kind_val) = obj.get("type") else {
            continue;
        };
        if kind_val.is_null() {
            continue;
        }
        let Some(kind) = kind_val.as_str() else {
            return Err(Refusal::invalid("param.invalid", format!("tools[{index}].type: expected a string")));
        };
        if kind == "custom" || ANTHROPIC_CLIENT_TOOLS.iter().any(|p| kind.starts_with(p)) {
            continue;
        }
        let family = if kind.starts_with("mcp_toolset") { REMOTE_MCP } else { tool_family(kind) };
        provider_tool(family, allowed, &format!("tools[{index}]"))?;
        scan.note_provider_tool_uses(tool_reserved_uses(obj, DEFAULT_PROVIDER_TOOL_RESERVE_USES));
    }
    Ok(())
}

fn grant_beta_prefixes(allowed: &BTreeSet<String>) -> Vec<&'static str> {
    let mut prefixes = Vec::new();
    if allowed.contains(REMOTE_MCP) {
        prefixes.push("mcp-client-");
    }
    if allowed.contains(CODE_EXECUTION) {
        prefixes.extend_from_slice(&["code-execution-", "files-api-", "skills-"]);
    }
    if allowed.contains(WEB_FETCH) {
        prefixes.push("web-fetch-");
    }
    if allowed.contains("web_search") {
        prefixes.push("web-search-");
    }
    prefixes
}

fn anthropic_headers(
    headers: &BTreeMap<String, String>,
    allowed: &BTreeSet<String>,
    extra_betas: &[String],
    dropped: &mut Vec<String>,
) -> BTreeMap<String, String> {
    let version = headers.get("anthropic-version").map_or("", |s| s.trim());
    let mut out = BTreeMap::new();
    out.insert(
        "anthropic-version".to_owned(),
        if is_valid_version(version) { version } else { DEFAULT_ANTHROPIC_VERSION }.to_owned(),
    );

    let mut permitted: BTreeSet<&str> = ANTHROPIC_BETAS.iter().copied().collect();
    for beta in extra_betas {
        if valid_beta(beta) {
            permitted.insert(beta.as_str());
        }
    }
    let prefixes = grant_beta_prefixes(allowed);
    let mut kept: Vec<String> = Vec::new();
    if let Some(raw_betas) = headers.get("anthropic-beta") {
        for part in raw_betas.split(',') {
            let beta = part.trim();
            if beta.is_empty() {
                continue;
            }
            if valid_beta(beta) && (permitted.contains(beta) || prefixes.iter().any(|p| beta.starts_with(p))) {
                if !kept.iter().any(|k| k == beta) {
                    kept.push(beta.to_owned());
                }
            } else if dropped.len() < MAX_DROPPED_KEYS {
                let short: String = beta.chars().take(MAX_DROPPED_KEY_CHARS).collect();
                dropped.push(format!("anthropic-beta:{short}"));
            }
        }
    }
    if !kept.is_empty() {
        out.insert("anthropic-beta".to_owned(), kept.join(","));
    }
    out
}

#[allow(clippy::too_many_lines)]
fn eval_anthropic(
    body: Map<String, Value>,
    entry: &Map<String, Value>,
    allowed: &BTreeSet<String>,
    headers: &BTreeMap<String, String>,
    count_only: bool,
) -> Result<Decision, Refusal> {
    let extra = extras(entry);
    let mut out = Map::new();
    let mut dropped = Vec::new();

    let allow_mcp = if is_truthy(body.get("mcp_servers")) {
        provider_tool(REMOTE_MCP, allowed, "mcp_servers")?;
        true
    } else {
        false
    };
    let allow_container = if let Some(container) = body.get("container")
        && !container.is_null()
    {
        provider_tool(CODE_EXECUTION, allowed, "container")?;
        true
    } else {
        false
    };
    if body.get("fallbacks").is_some_and(|v| !v.is_null()) {
        return Err(Refusal::invalid(
            "param.fallbacks",
            "fallbacks: server-side model fallback is not available through this gateway, because the \
             answering model decides the price; retry on the agent's fallback model instead",
        ));
    }
    if let Some(speed) = body.get("speed")
        && !speed.is_null()
        && speed.as_str() != Some("standard")
    {
        return Err(Refusal::invalid(
            "param.speed",
            "speed: a faster service level is billed at another rate and is not metered here",
        ));
    }

    let stream = if count_only { false } else { flag(body.get("stream"), "stream")? };
    let requested = if count_only { None } else { Some(positive_int(body.get("max_tokens"), "max_tokens")?) };

    for (key, value) in body {
        if matches!(key.as_str(), "model" | "fallbacks" | "speed") {
            continue;
        }
        if key == "mcp_servers" {
            if allow_mcp {
                out.insert(key, value);
            }
            continue;
        }
        if key == "container" {
            if allow_container {
                out.insert(key, value);
            }
            continue;
        }
        let allowed_key = if count_only {
            ANTHROPIC_COUNT_KEYS.contains(&key.as_str())
        } else {
            ANTHROPIC_KEYS.contains(&key.as_str())
        };
        if allowed_key || extra.contains(&key) {
            out.insert(key, value);
        } else if key == "metadata" && !count_only {
            if let Some(user_id) = value.as_object().and_then(|m| m.get("user_id")).and_then(Value::as_str)
                && !user_id.is_empty()
                && user_id.chars().count() <= 256
            {
                out.insert("metadata".to_owned(), json!({ "user_id": user_id }));
            }
        } else {
            push_dropped(&mut dropped, &key);
        }
    }

    let mut scan = Scan::new(allowed);
    if allow_mcp {
        scan.note_provider_tool_uses(DEFAULT_PROVIDER_TOOL_RESERVE_USES);
    }
    if allow_container {
        scan.note_provider_tool_uses(1);
    }
    scan.note_cache_control(out.get("cache_control"));
    anthropic_blocks(out.get("system"), "system", &mut scan)?;
    for (index, message) in as_list(out.get("messages"), "messages")?.iter().enumerate() {
        if let Some(obj) = message.as_object() {
            anthropic_blocks(obj.get("content"), &format!("messages[{index}].content"), &mut scan)?;
        }
    }
    if let Some(tools) = out.get("tools") {
        anthropic_tools(tools, allowed, &mut scan)?;
    }

    let extra_betas = betas(entry);
    let filtered_headers = anthropic_headers(headers, allowed, &extra_betas, &mut dropped);

    Ok(Decision {
        body: out,
        model: String::new(),
        upstream_model: String::new(),
        stream,
        output_field: if count_only { None } else { Some("max_tokens".to_owned()) },
        requested_output: requested,
        dropped,
        headers: filtered_headers,
        inline_bytes: scan.media.bytes,
        inline_media: scan.media,
        cache_write_tier: scan.cache_write_tier,
        reserved_provider_tool_uses: scan.provider_tool_uses,
    })
}

// ---- OpenAI Chat Completions ------------------------------------------------------

fn chat_parts(content: Option<&Value>, where_at: &str, scan: &mut Scan<'_>) -> Result<(), Refusal> {
    let Some(Value::Array(items)) = content else {
        return Ok(());
    };
    for (index, item) in items.iter().enumerate() {
        let Some(part) = item.as_object() else {
            continue;
        };
        let kind = part.get("type").and_then(Value::as_str).unwrap_or("");
        let here = format!("{where_at}[{index}]");
        match kind {
            "image_url" => {
                let image = part.get("image_url");
                let target = image.and_then(Value::as_object).and_then(|o| o.get("url")).or(image);
                require_data_url(target, &format!("{here}.image_url"), scan)?;
            }
            "file" => {
                if let Some(attached) = part.get("file").and_then(Value::as_object) {
                    if is_truthy(attached.get("file_id")) {
                        return Err(stored_refusal(&format!("{here}.file")));
                    }
                    let fd = attached.get("file_data");
                    if is_remote(fd) {
                        require_data_url(fd, &format!("{here}.file.file_data"), scan)?;
                    } else if let Some(Value::String(s)) = fd
                        && s.starts_with("data:")
                    {
                        scan.inline_typed(fd, classify_data_url(s));
                    } else {
                        scan.inline_typed(fd, InlineKind::Document);
                    }
                }
            }
            "input_audio" => {
                if let Some(audio) = part.get("input_audio").and_then(Value::as_object) {
                    scan.inline_typed(audio.get("data"), InlineKind::Audio);
                }
            }
            "text" | "refusal" => {}
            _ => {
                named_urls(part, &here, scan, true)?;
            }
        }
    }
    Ok(())
}

fn check_tool_stored_state(obj: &Map<String, Value>, where_at: &str) -> Result<(), Refusal> {
    if matches!(obj.get("type").and_then(Value::as_str), Some("container_reference" | "skill_reference"))
        || is_truthy(obj.get("container_id"))
        || is_truthy(obj.get("file_id"))
        || is_truthy(obj.get("file_ids"))
        || is_truthy(obj.get("skill_id"))
    {
        return Err(stored_refusal(where_at));
    }
    if let Some(Value::Array(skills)) = obj.get("skills") {
        for (i, skill) in skills.iter().enumerate() {
            if let Some(skill_obj) = skill.as_object() {
                check_tool_stored_state(skill_obj, &format!("{where_at}.skills[{i}]"))?;
            }
        }
    }
    Ok(())
}

fn responses_shell_tool(obj: &Map<String, Value>, allowed: &BTreeSet<String>, where_at: &str) -> Result<bool, Refusal> {
    check_tool_stored_state(obj, where_at)?;
    let mut hosted = false;
    if let Some(container) = obj.get("container")
        && !container.is_null()
    {
        if let Some(c_obj) = container.as_object() {
            check_tool_stored_state(c_obj, &format!("{where_at}.container"))?;
        }
        provider_tool(CODE_EXECUTION, allowed, where_at)?;
        hosted = true;
    }
    match obj.get("environment") {
        None | Some(Value::Null) => Ok(hosted),
        Some(Value::Object(env)) => {
            check_tool_stored_state(env, &format!("{where_at}.environment"))?;
            if env.get("type").and_then(Value::as_str) == Some("local") {
                Ok(hosted)
            } else {
                provider_tool(CODE_EXECUTION, allowed, where_at)?;
                Ok(true)
            }
        }
        Some(_) => Err(Refusal::invalid("param.invalid", format!("{where_at}.environment: expected an object"))),
    }
}

fn openai_tools(
    tools: &Value,
    client_tools: &[&str],
    allowed: &BTreeSet<String>,
    allow_responses_shell: bool,
    fallback_uses: u64,
    scan: &mut Scan<'_>,
) -> Result<(), Refusal> {
    for (index, tool) in as_list(Some(tools), "tools")?.iter().enumerate() {
        let Some(obj) = tool.as_object() else {
            return Err(Refusal::invalid("param.invalid", format!("tools[{index}]: expected an object")));
        };
        let Some(kind) = obj.get("type").and_then(Value::as_str) else {
            return Err(Refusal::invalid("param.invalid", format!("tools[{index}].type: expected a string")));
        };
        if allow_responses_shell && kind == "shell" {
            if responses_shell_tool(obj, allowed, &format!("tools[{index}]"))? {
                scan.note_provider_tool_uses(tool_reserved_uses(obj, fallback_uses));
            }
            continue;
        }
        if client_tools.contains(&kind) {
            continue;
        }
        let family = if kind == "mcp" { REMOTE_MCP } else { tool_family(kind) };
        provider_tool(family, allowed, &format!("tools[{index}]"))?;
        scan.note_provider_tool_uses(tool_reserved_uses(obj, fallback_uses));
    }
    Ok(())
}

#[allow(clippy::too_many_lines)]
fn eval_chat(
    body: Map<String, Value>,
    entry: &Map<String, Value>,
    allowed: &BTreeSet<String>,
) -> Result<Decision, Refusal> {
    let extra = extras(entry);
    let empty = Map::new();
    let compat = entry.get("compat").and_then(Value::as_object).unwrap_or(&empty);
    let mut out = Map::new();
    let mut dropped = Vec::new();

    if flag(body.get("store"), "store")? {
        return Err(Refusal::invalid(
            "param.store",
            "store: keeping the exchange at the provider is not allowed through this gateway",
        ));
    }
    if let Some(choices) = body.get("n")
        && !choices.is_null()
        && positive_int(Some(choices), "n")? != 1
    {
        return Err(Refusal::invalid(
            "param.n",
            "n: one completion per request; several multiply a cost the budget reserved once",
        ));
    }
    if let Some(modalities) = body.get("modalities")
        && !modalities.is_null()
        && modalities != &json!(["text"])
    {
        return Err(Refusal::invalid("param.modalities", "modalities: only text output is metered by this gateway"));
    }
    let allow_wso = if let Some(wso) = body.get("web_search_options")
        && !wso.is_null()
    {
        provider_tool("web_search", allowed, "web_search_options")?;
        true
    } else {
        false
    };

    let stream = flag(body.get("stream"), "stream")?;
    let output_field = compat
        .get("max_tokens_field")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or("max_completion_tokens")
        .to_owned();
    let newer = body.get("max_completion_tokens").filter(|v| !v.is_null());
    let older = body.get("max_tokens").filter(|v| !v.is_null());
    let requested = match (newer, older) {
        (Some(n), Some(o)) => {
            let n_val = positive_int(Some(n), "max_completion_tokens")?;
            let o_val = positive_int(Some(o), "max_tokens")?;
            let dropped_name = if output_field == "max_tokens" { "max_completion_tokens" } else { "max_tokens" };
            push_dropped(&mut dropped, dropped_name);
            Some(n_val.min(o_val))
        }
        (Some(n), None) => {
            let req = positive_int(Some(n), "max_completion_tokens")?;
            if output_field != "max_completion_tokens" {
                push_dropped(&mut dropped, "max_completion_tokens");
            }
            Some(req)
        }
        (None, Some(o)) => {
            let req = positive_int(Some(o), "max_tokens")?;
            if output_field != "max_tokens" {
                push_dropped(&mut dropped, "max_tokens");
            }
            Some(req)
        }
        (None, None) => None,
    };

    for (key, value) in body {
        if matches!(
            key.as_str(),
            "model" | "store" | "n" | "modalities" | "stream_options" | "max_tokens" | "max_completion_tokens"
        ) {
            continue;
        }
        if key == "web_search_options" {
            if allow_wso {
                out.insert(key, value);
            }
            continue;
        }
        if CHAT_KEYS.contains(&key.as_str()) || extra.contains(&key) {
            out.insert(key, value);
        } else {
            push_dropped(&mut dropped, &key);
        }
    }

    let mut scan = Scan::new(allowed);
    if allow_wso {
        scan.note_provider_tool_uses(1);
    }
    for (index, message) in as_list(out.get("messages"), "messages")?.iter().enumerate() {
        if let Some(obj) = message.as_object() {
            chat_parts(obj.get("content"), &format!("messages[{index}].content"), &mut scan)?;
        }
    }
    if let Some(tools) = out.get("tools") {
        openai_tools(tools, &CHAT_CLIENT_TOOLS, allowed, false, DEFAULT_PROVIDER_TOOL_RESERVE_USES, &mut scan)?;
    }

    if stream && compat.get("usage_in_stream") != Some(&Value::Bool(false)) {
        out.insert("stream_options".to_owned(), json!({ "include_usage": true }));
    }
    if let Some(req) = requested {
        out.insert(output_field.clone(), json!(req));
    }

    Ok(Decision {
        body: out,
        model: String::new(),
        upstream_model: String::new(),
        stream,
        output_field: Some(output_field),
        requested_output: requested,
        dropped,
        headers: BTreeMap::new(),
        inline_bytes: scan.media.bytes,
        inline_media: scan.media,
        cache_write_tier: CacheWriteTier::None,
        reserved_provider_tool_uses: scan.provider_tool_uses,
    })
}

// ---- OpenAI Responses -------------------------------------------------------------

fn responses_parts(content: Option<&Value>, where_at: &str, scan: &mut Scan<'_>) -> Result<(), Refusal> {
    let Some(content) = content else {
        return Ok(());
    };
    let (is_list, slice): (bool, Vec<&Value>) = match content {
        Value::Array(arr) => (true, arr.iter().collect()),
        Value::Object(_) => (false, vec![content]),
        _ => return Ok(()),
    };
    for (index, item) in slice.into_iter().enumerate() {
        let Some(part) = item.as_object() else {
            continue;
        };
        let kind = part.get("type").and_then(Value::as_str).unwrap_or("");
        let here = if is_list { format!("{where_at}[{index}]") } else { where_at.to_owned() };
        if is_truthy(part.get("file_id")) {
            return Err(stored_refusal(&here));
        }
        if kind == "input_image" && part.get("image_url").is_some_and(|v| !v.is_null()) {
            require_data_url(part.get("image_url"), &format!("{here}.image_url"), scan)?;
        } else if kind == "input_file" && part.get("file_url").is_some_and(|v| !v.is_null()) {
            require_data_url(part.get("file_url"), &format!("{here}.file_url"), scan)?;
        } else if kind == "input_file" {
            let fd = part.get("file_data");
            if is_remote(fd) {
                require_data_url(fd, &format!("{here}.file_data"), scan)?;
            } else if let Some(Value::String(s)) = fd
                && s.starts_with("data:")
            {
                scan.inline_typed(fd, classify_data_url(s));
            } else {
                scan.inline_typed(fd, InlineKind::Document);
            }
        } else if !matches!(
            kind,
            "input_text" | "output_text" | "refusal" | "input_image" | "summary_text" | "reasoning_text"
        ) {
            named_urls(part, &here, scan, true)?;
        }
    }
    Ok(())
}

fn validate_responses_input_item(obj: &Map<String, Value>, where_at: &str) -> Result<(), Refusal> {
    match obj.get("type") {
        None | Some(Value::Null) => {
            if is_truthy(obj.get("id")) {
                return Err(stored_refusal(where_at));
            }
            let has_role = obj.get("role").and_then(Value::as_str).is_some_and(|s| !s.is_empty());
            let has_content = obj.get("content").is_some_and(|v| !v.is_null());
            if !has_role || !has_content {
                return Err(Refusal::invalid(
                    "param.invalid",
                    format!("{where_at}: expected an inline message with 'role' and 'content' or a typed input item"),
                ));
            }
            Ok(())
        }
        Some(Value::String(kind)) => {
            if kind == "item_reference" {
                return Err(stored_refusal(where_at));
            }
            if !RESPONSES_INPUT_ITEM_TYPES.contains(&kind.as_str()) {
                if is_truthy(obj.get("id")) {
                    return Err(stored_refusal(where_at));
                }
                return Err(Refusal::invalid(
                    "param.invalid",
                    format!("{where_at}.type: unsupported input item type '{kind}'"),
                ));
            }
            if kind == "message" && obj.get("content").is_none_or(Value::is_null) {
                if is_truthy(obj.get("id")) {
                    return Err(stored_refusal(where_at));
                }
                return Err(Refusal::invalid("param.invalid", format!("{where_at}: message item requires 'content'")));
            }
            if kind == "reasoning"
                && is_truthy(obj.get("id"))
                && obj.get("encrypted_content").and_then(Value::as_str).is_none_or(str::is_empty)
            {
                return Err(stored_refusal(where_at));
            }
            Ok(())
        }
        Some(_) => Err(Refusal::invalid("param.invalid", format!("{where_at}.type: expected a string"))),
    }
}

fn eval_responses(
    body: Map<String, Value>,
    entry: &Map<String, Value>,
    allowed: &BTreeSet<String>,
) -> Result<Decision, Refusal> {
    let extra = extras(entry);
    let mut out = Map::new();
    let mut dropped = Vec::new();

    if flag(body.get("store"), "store")? {
        return Err(Refusal::invalid(
            "param.store",
            "store: keeping the exchange at the provider is not allowed through this gateway",
        ));
    }
    if flag(body.get("background"), "background")? {
        return Err(Refusal::invalid(
            "param.background",
            "background: a response that outlives its request cannot be metered or stopped",
        ));
    }
    for key in ["previous_response_id", "conversation", "prompt"] {
        if body.get(key).is_some_and(|v| !v.is_null()) {
            return Err(stored_refusal(key));
        }
    }

    let stream = flag(body.get("stream"), "stream")?;
    let requested = match body.get("max_output_tokens") {
        None | Some(Value::Null) => None,
        Some(v) => Some(positive_int(Some(v), "max_output_tokens")?),
    };
    let max_tool_calls = match body.get("max_tool_calls") {
        None | Some(Value::Null) => None,
        Some(v) => Some(positive_int(Some(v), "max_tool_calls")?),
    };

    for (key, value) in body {
        if matches!(
            key.as_str(),
            "model" | "store" | "background" | "previous_response_id" | "conversation" | "prompt" | "max_output_tokens"
        ) {
            continue;
        }
        if RESPONSES_KEYS.contains(&key.as_str()) || extra.contains(&key) {
            out.insert(key, value);
        } else if key == "stream_options"
            && let Some(opts) = value.as_object()
        {
            if let Some(Value::Bool(obf)) = opts.get("include_obfuscation") {
                out.insert("stream_options".to_owned(), json!({ "include_obfuscation": obf }));
            }
        } else {
            push_dropped(&mut dropped, &key);
        }
    }
    out.insert("store".to_owned(), Value::Bool(false));
    if let Some(n) = requested {
        out.insert("max_output_tokens".to_owned(), json!(n));
    }

    let mut scan = Scan::new(allowed);
    match out.get("input") {
        Some(Value::Array(items)) => {
            for (index, item) in items.iter().enumerate() {
                let here = format!("input[{index}]");
                let Some(obj) = item.as_object() else {
                    return Err(Refusal::invalid("param.invalid", format!("{here}: expected an object")));
                };
                validate_responses_input_item(obj, &here)?;
                responses_parts(obj.get("content"), &format!("{here}.content"), &mut scan)?;
                responses_parts(obj.get("output"), &format!("{here}.output"), &mut scan)?;
            }
        }
        Some(Value::String(_)) => {}
        _ => {
            return Err(Refusal::invalid("param.invalid", "input: expected text or a list of items"));
        }
    }
    if let Some(tools) = out.get("tools") {
        let fallback_uses = max_tool_calls.unwrap_or(DEFAULT_PROVIDER_TOOL_RESERVE_USES);
        openai_tools(tools, &RESPONSES_CLIENT_TOOLS, allowed, true, fallback_uses, &mut scan)?;
    }

    Ok(Decision {
        body: out,
        model: String::new(),
        upstream_model: String::new(),
        stream,
        output_field: Some("max_output_tokens".to_owned()),
        requested_output: requested,
        dropped,
        headers: BTreeMap::new(),
        inline_bytes: scan.media.bytes,
        inline_media: scan.media,
        cache_write_tier: CacheWriteTier::None,
        reserved_provider_tool_uses: scan.provider_tool_uses,
    })
}

fn extras(entry: &Map<String, Value>) -> BTreeSet<String> {
    let mut set = BTreeSet::new();
    if let Some(names) =
        entry.get("compat").and_then(Value::as_object).and_then(|c| c.get("extra_params")).and_then(Value::as_array)
    {
        for v in names {
            if let Some(name) = v.as_str()
                && valid_extra_param(name)
            {
                set.insert(name.to_owned());
            }
        }
    }
    set
}

fn betas(entry: &Map<String, Value>) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(names) =
        entry.get("compat").and_then(Value::as_object).and_then(|c| c.get("betas")).and_then(Value::as_array)
    {
        for v in names {
            if let Some(name) = v.as_str()
                && valid_beta(name)
            {
                out.push(name.to_owned());
            }
        }
    }
    out
}

pub fn evaluate(
    dialect: Dialect,
    body: &Value,
    models: &Map<String, Value>,
    provider_tools: &[String],
    headers: &BTreeMap<String, String>,
    count_only: bool,
) -> Result<Decision, Refusal> {
    evaluate_owned(dialect, body.clone(), models, provider_tools, headers, count_only)
}

pub fn evaluate_owned(
    dialect: Dialect,
    body: Value,
    models: &Map<String, Value>,
    provider_tools: &[String],
    headers: &BTreeMap<String, String>,
    count_only: bool,
) -> Result<Decision, Refusal> {
    let Value::Object(obj) = body else {
        return Err(Refusal::invalid("body.invalid", "the request body must be a JSON object"));
    };
    let Some(name) = obj.get("model").and_then(Value::as_str).map(ToOwned::to_owned) else {
        return Err(Refusal::invalid("model.missing", "model: field required"));
    };
    if name.is_empty() {
        return Err(Refusal::invalid("model.missing", "model: field required"));
    }
    let short_name: String = name.chars().take(200).collect();
    let Some(entry) = models.get(&name).and_then(Value::as_object) else {
        return Err(Refusal::with_kind(
            "model.not_granted",
            format!("model: '{short_name}' is not available to this run"),
            ErrorKind::NotFound,
        ));
    };
    if entry.get("dialect").and_then(Value::as_str) != Some(dialect.as_str()) {
        return Err(Refusal::invalid(
            "model.wrong_dialect",
            format!("model: '{short_name}' is not served on this endpoint"),
        ));
    }

    let allowed: BTreeSet<String> = provider_tools.iter().cloned().collect();
    let mut decision = match dialect {
        Dialect::AnthropicMessages => eval_anthropic(obj, entry, &allowed, headers, count_only)?,
        Dialect::OpenAiChat => eval_chat(obj, entry, &allowed)?,
        Dialect::OpenAiResponses => eval_responses(obj, entry, &allowed)?,
    };
    let upstream_model =
        entry.get("upstream_id").and_then(Value::as_str).filter(|s| !s.is_empty()).unwrap_or(&name).to_owned();
    decision.model = name;
    decision.body.insert("model".to_owned(), Value::String(upstream_model.clone()));
    decision.upstream_model = upstream_model;
    Ok(decision)
}

#[must_use]
pub fn output_ceiling(decision: &Decision, entry: &Map<String, Value>) -> u64 {
    if let Some(req) = decision.requested_output {
        return req;
    }
    if let Some(listed) = entry.get("max_output_tokens").and_then(Value::as_u64)
        && listed > 0
    {
        return listed;
    }
    DEFAULT_OUTPUT_CEILING
}
