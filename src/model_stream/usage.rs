//! Model response usage accounting, estimation, and cost calculation.
//!
//! Exact Rust port of `backend/aegiscommand/services/agent_runtime/model_stream/usage.py`.

use serde_json::{Map, Value};

use super::Dialect;
use super::sse::SseEvent;

pub const CHARS_PER_TOKEN_ESTIMATE: u64 = 3;
pub const INLINE_BYTES_PER_TOKEN: u64 = 64;
pub const INLINE_IMAGE_TOKEN_CEILING: u64 = 3_000;
pub const INLINE_DOCUMENT_TOKEN_CEILING: u64 = 200_000;
pub const INLINE_AUDIO_BYTES_PER_TOKEN: u64 = 4;
pub const INLINE_AUDIO_MIN_TOKENS: u64 = 3_000;
pub const LONG_CACHE_WRITE_FACTOR: f64 = 1.6;
/// Conservative default per-call fee ($0.01 = 10,000 micro-USD) for metered provider-executed tools
/// when `price.provider_tool_use` is not explicitly specified.
pub const DEFAULT_PROVIDER_TOOL_USE_MICRO_USD: f64 = 10_000.0;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct InlineMedia {
    pub bytes: u64,
    pub images: u64,
    pub documents: u64,
    pub audio: u64,
    pub audio_bytes: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Usage {
    pub input: u64,
    pub output: u64,
    pub cache_read: u64,
    pub cache_write: u64,
    pub cache_write_long: u64,
    pub estimated: bool,
}

impl Usage {
    #[must_use]
    pub const fn metered_tokens(&self) -> u64 {
        self.input.saturating_add(self.output).saturating_add(self.cache_read).saturating_add(self.cache_write)
    }
}

#[derive(Debug, Clone)]
#[allow(clippy::struct_excessive_bools)]
pub struct Reading {
    pub dialect: Dialect,
    pub usage: Usage,
    pub model: Option<String>,
    pub stop: Option<String>,
    pub complete: bool,
    pub error: Option<String>,
    pub refused: bool,
    pub tool_names: Vec<String>,
    pub output_chars: u64,
    pub saw_usage: bool,
    pub provider_tool_uses: u64,
    pub mixed_models: bool,
}

impl Reading {
    #[must_use]
    pub fn new(dialect: Dialect) -> Self {
        Self {
            dialect,
            usage: Usage::default(),
            model: None,
            stop: None,
            complete: false,
            error: None,
            refused: false,
            tool_names: Vec::new(),
            output_chars: 0,
            saw_usage: false,
            provider_tool_uses: 0,
            mixed_models: false,
        }
    }
}

fn non_neg_u64(value: Option<&Value>) -> u64 {
    match value {
        Some(Value::Number(n)) => {
            if let Some(u) = n.as_u64() {
                u
            } else if let Some(i) = n.as_i64() {
                u64::try_from(i).unwrap_or(0)
            } else if let Some(f) = n.as_f64() {
                if !f.is_finite() || f <= 0.0 {
                    0
                } else {
                    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
                    {
                        f.trunc() as u64
                    }
                }
            } else {
                0
            }
        }
        _ => 0,
    }
}

fn as_obj(value: Option<&Value>) -> Option<&Map<String, Value>> {
    value.and_then(Value::as_object)
}

fn parse_json_obj(text: &str) -> Map<String, Value> {
    match serde_json::from_str::<Value>(text) {
        Ok(Value::Object(map)) => map,
        _ => Map::new(),
    }
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    s.chars().take(max_chars).collect()
}

fn non_empty_scalar(value: Option<&Value>) -> Option<String> {
    match value {
        Some(Value::String(s)) if !s.is_empty() => Some(s.clone()),
        Some(Value::Number(n)) => Some(n.to_string()),
        Some(Value::Bool(true)) => Some("true".to_owned()),
        _ => None,
    }
}

fn add_tool(reading: &mut Reading, name: Option<&Value>) {
    if let Some(Value::String(s)) = name
        && !s.is_empty()
        && reading.tool_names.len() < 64
    {
        reading.tool_names.push(truncate_chars(s, 200));
    }
}

fn char_len_u64(s: &str) -> u64 {
    u64::try_from(s.chars().count()).unwrap_or(u64::MAX)
}

// ---- Anthropic Messages -----------------------------------------------------------

fn anthropic_counts(usage: &Map<String, Value>) -> [u64; 5] {
    let by_lifetime = as_obj(usage.get("cache_creation"));
    let long_lived = by_lifetime.map_or(0, |m| non_neg_u64(m.get("ephemeral_1h_input_tokens")));
    let short_lived = by_lifetime.map_or(0, |m| non_neg_u64(m.get("ephemeral_5m_input_tokens")));
    let written = non_neg_u64(usage.get("cache_creation_input_tokens")).max(long_lived.saturating_add(short_lived));
    [
        non_neg_u64(usage.get("input_tokens")),
        non_neg_u64(usage.get("output_tokens")),
        non_neg_u64(usage.get("cache_read_input_tokens")),
        written,
        long_lived.min(written),
    ]
}

fn anthropic_usage(reading: &mut Reading, usage: &Map<String, Value>) {
    if usage.is_empty() {
        return;
    }
    reading.saw_usage = true;
    let mut counts = anthropic_counts(usage);
    if let Some(Value::Array(attempts)) = usage.get("iterations") {
        let mut has_attempt = false;
        let mut summed = [0u64; 5];
        for entry in attempts {
            if let Some(attempt) = entry.as_object() {
                has_attempt = true;
                let part = anthropic_counts(attempt);
                for (t, p) in summed.iter_mut().zip(part.iter()) {
                    *t = t.saturating_add(*p);
                }
                if let Some(Value::String(named)) = attempt.get("model")
                    && !named.is_empty()
                    && let Some(ref model) = reading.model
                    && named != model
                {
                    reading.mixed_models = true;
                }
            }
        }
        if has_attempt {
            for (c, s) in counts.iter_mut().zip(summed.iter()) {
                *c = (*c).max(*s);
            }
        }
    }
    reading.usage.input = reading.usage.input.max(counts[0]);
    reading.usage.output = reading.usage.output.max(counts[1]);
    reading.usage.cache_read = reading.usage.cache_read.max(counts[2]);
    reading.usage.cache_write = reading.usage.cache_write.max(counts[3]);
    reading.usage.cache_write_long = reading.usage.cache_write_long.max(counts[4]).min(reading.usage.cache_write);

    if let Some(server_tool_use) = as_obj(usage.get("server_tool_use")) {
        let mut uses = 0u64;
        for value in server_tool_use.values() {
            uses = uses.saturating_add(non_neg_u64(Some(value)));
        }
        reading.provider_tool_uses = reading.provider_tool_uses.max(uses);
    }
}

fn anthropic_stop(reading: &mut Reading, stop: Option<&Value>) {
    if let Some(Value::String(s)) = stop
        && !s.is_empty()
    {
        reading.stop = Some(s.clone());
        if s == "refusal" {
            reading.refused = true;
        }
    }
}

fn anthropic_blocks(reading: &mut Reading, blocks: Option<&Value>) {
    let Some(Value::Array(items)) = blocks else {
        return;
    };
    for item in items {
        let Some(block) = item.as_object() else {
            continue;
        };
        let kind = block.get("type").and_then(Value::as_str).unwrap_or("");
        match kind {
            "tool_use" | "server_tool_use" | "mcp_tool_use" => {
                add_tool(reading, block.get("name"));
                if let Some(input @ Value::Object(_)) = block.get("input")
                    && let Ok(text) = serde_json::to_string(input)
                {
                    reading.output_chars = reading.output_chars.saturating_add(char_len_u64(&text));
                }
            }
            "text" => {
                if let Some(text) = block.get("text").and_then(Value::as_str) {
                    reading.output_chars = reading.output_chars.saturating_add(char_len_u64(text));
                }
            }
            "thinking" => {
                if let Some(text) = block.get("thinking").and_then(Value::as_str) {
                    reading.output_chars = reading.output_chars.saturating_add(char_len_u64(text));
                }
            }
            _ => {}
        }
    }
}

fn fold_anthropic_event(reading: &mut Reading, event: &SseEvent) {
    let payload = parse_json_obj(&event.data);
    let kind = payload.get("type").and_then(Value::as_str).or(event.event.as_deref()).unwrap_or("");
    match kind {
        "message_start" => {
            if let Some(message) = as_obj(payload.get("message")) {
                if let Some(Value::String(m)) = message.get("model") {
                    reading.model = Some(m.clone());
                }
                if let Some(u) = as_obj(message.get("usage")) {
                    anthropic_usage(reading, u);
                }
            }
        }
        "content_block_start" => {
            if let Some(block) = as_obj(payload.get("content_block")) {
                let btype = block.get("type").and_then(Value::as_str).unwrap_or("");
                if matches!(btype, "tool_use" | "server_tool_use" | "mcp_tool_use") {
                    add_tool(reading, block.get("name"));
                }
            }
        }
        "content_block_delta" => {
            if let Some(delta) = as_obj(payload.get("delta")) {
                for key in ["text", "thinking", "partial_json"] {
                    if let Some(Value::String(s)) = delta.get(key) {
                        reading.output_chars = reading.output_chars.saturating_add(char_len_u64(s));
                    }
                }
            }
        }
        "message_delta" => {
            if let Some(delta) = as_obj(payload.get("delta")) {
                anthropic_stop(reading, delta.get("stop_reason"));
            }
            if let Some(u) = as_obj(payload.get("usage")) {
                anthropic_usage(reading, u);
            }
        }
        "message_stop" => {
            reading.complete = true;
        }
        "error" => {
            let err_type =
                as_obj(payload.get("error")).and_then(|e| e.get("type")).and_then(Value::as_str).unwrap_or("error");
            reading.error = Some(truncate_chars(err_type, 100));
        }
        _ => {}
    }
}

fn fold_anthropic_body(reading: &mut Reading, body: &Map<String, Value>) {
    if body.get("type").and_then(Value::as_str) == Some("error") {
        let err_type = as_obj(body.get("error")).and_then(|e| e.get("type")).and_then(Value::as_str).unwrap_or("error");
        reading.error = Some(truncate_chars(err_type, 100));
        return;
    }
    if let Some(Value::String(m)) = body.get("model") {
        reading.model = Some(m.clone());
    }
    if let Some(u) = as_obj(body.get("usage")) {
        anthropic_usage(reading, u);
    }
    anthropic_stop(reading, body.get("stop_reason"));
    anthropic_blocks(reading, body.get("content"));
    reading.complete = true;
}

// ---- OpenAI Chat Completions ------------------------------------------------------

fn openai_usage(reading: &mut Reading, usage: &Map<String, Value>, prompt_key: &str, output_key: &str) {
    if usage.is_empty() {
        return;
    }
    reading.saw_usage = true;
    let prompt = non_neg_u64(usage.get(prompt_key));
    let details_key = format!("{prompt_key}_details");
    let details = as_obj(usage.get(&details_key)).or_else(|| as_obj(usage.get("input_tokens_details")));
    let cached_raw = details.map_or(0, |d| non_neg_u64(d.get("cached_tokens")));
    let cached =
        if cached_raw > 0 { cached_raw } else { non_neg_u64(usage.get("prompt_cache_hit_tokens")) }.min(prompt);
    reading.usage.input = reading.usage.input.max(prompt.saturating_sub(cached));
    reading.usage.cache_read = reading.usage.cache_read.max(cached);
    reading.usage.output = reading.usage.output.max(non_neg_u64(usage.get(output_key)));
}

fn chat_message(reading: &mut Reading, message: &Map<String, Value>) {
    for key in ["content", "reasoning_content", "reasoning"] {
        if let Some(Value::String(s)) = message.get(key) {
            reading.output_chars = reading.output_chars.saturating_add(char_len_u64(s));
        }
    }
    if let Some(Value::String(refusal)) = message.get("refusal")
        && !refusal.is_empty()
    {
        reading.refused = true;
        reading.output_chars = reading.output_chars.saturating_add(char_len_u64(refusal));
    }
    if let Some(Value::Array(annotations)) = message.get("annotations")
        && annotations
            .iter()
            .any(|a| a.as_object().and_then(|o| o.get("type")).and_then(Value::as_str) == Some("url_citation"))
    {
        reading.provider_tool_uses = reading.provider_tool_uses.max(1);
    }
    if let Some(Value::Array(calls)) = message.get("tool_calls") {
        for call in calls {
            if let Some(function) = as_obj(call.as_object().and_then(|c| c.get("function"))) {
                add_tool(reading, function.get("name"));
                if let Some(Value::String(args)) = function.get("arguments") {
                    reading.output_chars = reading.output_chars.saturating_add(char_len_u64(args));
                }
            }
        }
    }
}

fn chat_payload(reading: &mut Reading, payload: &Map<String, Value>, message_key: &str) {
    if let Some(err) = as_obj(payload.get("error")) {
        let word = non_empty_scalar(err.get("code"))
            .or_else(|| non_empty_scalar(err.get("type")))
            .unwrap_or_else(|| "error".to_owned());
        reading.error = Some(truncate_chars(&word, 100));
    }
    if let Some(Value::String(m)) = payload.get("model")
        && !m.is_empty()
    {
        reading.model = Some(m.clone());
    }
    if let Some(Value::Array(choices)) = payload.get("choices") {
        for choice in choices {
            if let Some(c) = choice.as_object() {
                if let Some(msg) = as_obj(c.get(message_key)) {
                    chat_message(reading, msg);
                }
                if let Some(Value::String(finish)) = c.get("finish_reason")
                    && !finish.is_empty()
                {
                    reading.stop = Some(finish.clone());
                }
            }
        }
    }
    if let Some(u) = as_obj(payload.get("usage")) {
        openai_usage(reading, u, "prompt_tokens", "completion_tokens");
    }
}

fn fold_chat_event(reading: &mut Reading, event: &SseEvent) {
    if event.data.trim() == "[DONE]" {
        reading.complete = true;
        return;
    }
    let payload = parse_json_obj(&event.data);
    chat_payload(reading, &payload, "delta");
}

fn fold_chat_body(reading: &mut Reading, body: &Map<String, Value>) {
    chat_payload(reading, body, "message");
    reading.complete = reading.error.is_none();
}

// ---- OpenAI Responses -------------------------------------------------------------

fn is_responses_provider_tool_item(kind: &str) -> bool {
    matches!(
        kind,
        "web_search_call" | "file_search_call" | "code_interpreter_call" | "mcp_call" | "image_generation_call"
    )
}

fn responses_object(reading: &mut Reading, response: &Map<String, Value>, count_output: bool) {
    if let Some(Value::String(m)) = response.get("model")
        && !m.is_empty()
    {
        reading.model = Some(m.clone());
    }
    if let Some(Value::String(status)) = response.get("status")
        && !status.is_empty()
    {
        let reason = as_obj(response.get("incomplete_details"))
            .and_then(|d| d.get("reason"))
            .and_then(Value::as_str)
            .filter(|r| !r.is_empty());
        reading.stop = Some(reason.unwrap_or(status.as_str()).to_owned());
    }
    if let Some(err) = as_obj(response.get("error")) {
        let word = non_empty_scalar(err.get("code"))
            .or_else(|| non_empty_scalar(err.get("type")))
            .unwrap_or_else(|| "error".to_owned());
        reading.error = Some(truncate_chars(&word, 100));
    }
    if let Some(u) = as_obj(response.get("usage")) {
        openai_usage(reading, u, "input_tokens", "output_tokens");
    }
    if let Some(Value::Array(items)) = response.get("output") {
        let mut provider_uses = 0u64;
        for raw in items {
            let Some(item) = raw.as_object() else {
                continue;
            };
            let item_type = item.get("type").and_then(Value::as_str).unwrap_or("");
            if is_responses_provider_tool_item(item_type) {
                provider_uses = provider_uses.saturating_add(1);
            }
            if !count_output {
                continue;
            }
            if matches!(item_type, "function_call" | "custom_tool_call") {
                add_tool(reading, item.get("name"));
                let text = non_empty_scalar(item.get("arguments"))
                    .or_else(|| non_empty_scalar(item.get("input")))
                    .unwrap_or_default();
                reading.output_chars = reading.output_chars.saturating_add(char_len_u64(&text));
            }
            if let Some(Value::Array(parts)) = item.get("content") {
                for raw_part in parts {
                    let Some(part) = raw_part.as_object() else {
                        continue;
                    };
                    if part.get("type").and_then(Value::as_str) == Some("refusal") {
                        reading.refused = true;
                    }
                    let text = non_empty_scalar(part.get("text"))
                        .or_else(|| non_empty_scalar(part.get("refusal")))
                        .unwrap_or_default();
                    reading.output_chars = reading.output_chars.saturating_add(char_len_u64(&text));
                }
            }
        }
        reading.provider_tool_uses = reading.provider_tool_uses.max(provider_uses);
    }
}

fn fold_responses_event(reading: &mut Reading, event: &SseEvent) {
    let payload = parse_json_obj(&event.data);
    let kind = payload.get("type").and_then(Value::as_str).or(event.event.as_deref()).unwrap_or("");
    match kind {
        "response.output_text.delta"
        | "response.reasoning_summary_text.delta"
        | "response.reasoning_text.delta"
        | "response.function_call_arguments.delta"
        | "response.custom_tool_call_input.delta" => {
            if let Some(Value::String(delta)) = payload.get("delta") {
                reading.output_chars = reading.output_chars.saturating_add(char_len_u64(delta));
            }
        }
        "response.refusal.delta" => {
            reading.refused = true;
            if let Some(Value::String(delta)) = payload.get("delta") {
                reading.output_chars = reading.output_chars.saturating_add(char_len_u64(delta));
            }
        }
        "response.output_item.added" => {
            if let Some(item) = as_obj(payload.get("item")) {
                let item_type = item.get("type").and_then(Value::as_str).unwrap_or("");
                if matches!(item_type, "function_call" | "custom_tool_call") {
                    add_tool(reading, item.get("name"));
                } else if is_responses_provider_tool_item(item_type) {
                    reading.provider_tool_uses = reading.provider_tool_uses.saturating_add(1);
                }
            }
        }
        "response.created" | "response.in_progress" => {
            if let Some(resp) = as_obj(payload.get("response")) {
                responses_object(reading, resp, false);
            }
        }
        "response.completed" | "response.incomplete" | "response.failed" => {
            if let Some(resp) = as_obj(payload.get("response")) {
                responses_object(reading, resp, false);
            }
            reading.complete = true;
        }
        "error" => {
            let word = non_empty_scalar(payload.get("code"))
                .or_else(|| as_obj(payload.get("error")).and_then(|e| non_empty_scalar(e.get("code"))))
                .unwrap_or_else(|| "error".to_owned());
            reading.error = Some(truncate_chars(&word, 100));
        }
        _ => {}
    }
}

fn fold_responses_body(reading: &mut Reading, body: &Map<String, Value>) {
    if as_obj(body.get("error")).is_some() && body.get("object").and_then(Value::as_str) != Some("response") {
        let err = as_obj(body.get("error"));
        let word = err
            .and_then(|e| non_empty_scalar(e.get("code")).or_else(|| non_empty_scalar(e.get("type"))))
            .unwrap_or_else(|| "error".to_owned());
        reading.error = Some(truncate_chars(&word, 100));
        return;
    }
    responses_object(reading, body, true);
    reading.complete = true;
}

pub fn fold_event(reading: &mut Reading, event: &SseEvent) {
    if event.comment {
        return;
    }
    match reading.dialect {
        Dialect::AnthropicMessages => fold_anthropic_event(reading, event),
        Dialect::OpenAiChat => fold_chat_event(reading, event),
        Dialect::OpenAiResponses => fold_responses_event(reading, event),
    }
}

pub fn fold_body(reading: &mut Reading, body: &Value) {
    let empty = Map::new();
    let obj = body.as_object().unwrap_or(&empty);
    match reading.dialect {
        Dialect::AnthropicMessages => fold_anthropic_body(reading, obj),
        Dialect::OpenAiChat => fold_chat_body(reading, obj),
        Dialect::OpenAiResponses => fold_responses_body(reading, obj),
    }
}

#[must_use]
pub const fn estimate_tokens(characters: u64) -> u64 {
    characters.div_ceil(CHARS_PER_TOKEN_ESTIMATE)
}

#[must_use]
pub const fn estimate_input(request_bytes: u64, inline_bytes: u64) -> u64 {
    let inline = if inline_bytes < request_bytes { inline_bytes } else { request_bytes };
    let text = request_bytes.saturating_sub(inline);
    estimate_tokens(text).saturating_add(inline.div_ceil(INLINE_BYTES_PER_TOKEN))
}

#[must_use]
pub const fn estimate_input_with_media(request_bytes: u64, media: InlineMedia) -> u64 {
    let inline = if media.bytes < request_bytes { media.bytes } else { request_bytes };
    let text = request_bytes.saturating_sub(inline);
    let base64_floor = inline.div_ceil(INLINE_BYTES_PER_TOKEN);
    let image_tokens = media.images.saturating_mul(INLINE_IMAGE_TOKEN_CEILING);
    let doc_tokens = media.documents.saturating_mul(INLINE_DOCUMENT_TOKEN_CEILING);
    let audio_floor = media.audio.saturating_mul(INLINE_AUDIO_MIN_TOKENS);
    let audio_by_size = media.audio_bytes.div_ceil(INLINE_AUDIO_BYTES_PER_TOKEN);
    let audio_tokens = if audio_floor > audio_by_size { audio_floor } else { audio_by_size };
    let media_ceiling = image_tokens.saturating_add(doc_tokens).saturating_add(audio_tokens);
    let inline_tokens = if media_ceiling > base64_floor { media_ceiling } else { base64_floor };
    estimate_tokens(text).saturating_add(inline_tokens)
}

#[must_use]
pub fn settle(reading: &Reading, input_estimate: u64) -> Usage {
    let mut u = reading.usage.clone();
    if reading.mixed_models {
        u.estimated = true;
    }
    let estimated_output = estimate_tokens(reading.output_chars);
    if !reading.saw_usage {
        u.input = u.input.max(input_estimate);
        u.output = u.output.max(estimated_output);
        u.estimated = true;
    } else if !reading.complete && estimated_output > u.output {
        u.output = estimated_output;
        u.estimated = true;
    }
    u
}

fn rate_from(price: &Map<String, Value>, key: &str) -> f64 {
    match price.get(key) {
        Some(Value::Number(n)) => {
            let v = n.as_f64().unwrap_or(0.0);
            if v.is_finite() && v > 0.0 { v } else { 0.0 }
        }
        _ => 0.0,
    }
}

#[must_use]
pub fn cost_micro_usd(usage: &Usage, price: Option<&Map<String, Value>>) -> u64 {
    let Some(price) = price else {
        return 0;
    };
    let long_lived = usage.cache_write_long.min(usage.cache_write);
    let short_lived = usage.cache_write.saturating_sub(long_lived);
    let cw_rate = rate_from(price, "cache_write");
    let explicit_long = rate_from(price, "cache_write_long");
    let long_rate = if explicit_long > 0.0 { explicit_long } else { cw_rate * LONG_CACHE_WRITE_FACTOR };

    #[allow(clippy::cast_precision_loss)]
    let total = (usage.input as f64) * rate_from(price, "input")
        + (usage.output as f64) * rate_from(price, "output")
        + (usage.cache_read as f64) * rate_from(price, "cache_read")
        + (short_lived as f64) * cw_rate
        + (long_lived as f64) * long_rate;

    if !total.is_finite() || total <= 0.0 {
        return 0;
    }
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    {
        total.ceil() as u64
    }
}

#[must_use]
pub fn provider_tool_cost_micro_usd(uses: u64, price: Option<&Map<String, Value>>) -> u64 {
    if uses == 0 {
        return 0;
    }
    let Some(price) = price else {
        return 0;
    };
    let explicit = rate_from(price, "provider_tool_use");
    let rate = if explicit > 0.0 { explicit } else { DEFAULT_PROVIDER_TOOL_USE_MICRO_USD };
    #[allow(clippy::cast_precision_loss)]
    let total = (uses as f64) * rate;
    if !total.is_finite() || total <= 0.0 {
        return 0;
    }
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    {
        total.ceil() as u64
    }
}

#[must_use]
pub fn output_rate_micro_usd(price: Option<&Map<String, Value>>) -> f64 {
    price.map_or(0.0, |p| rate_from(p, "output"))
}

#[must_use]
pub fn worst_case_micro_usd(input_estimate: u64, max_output_tokens: u64, price: Option<&Map<String, Value>>) -> u64 {
    cost_micro_usd(&Usage { input: input_estimate, output: max_output_tokens, ..Usage::default() }, price)
}
