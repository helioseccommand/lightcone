//! Buffered-to-SSE reframing for answers returned whole by an inspecting third-party gateway.
//!
//! Exact Rust port of `backend/aegiscommand/services/agent_runtime/model_stream/reframe.py`.

use serde_json::{Map, Value, json};

use super::Dialect;
use super::sse::encode;

const CHUNK_KEYS: [&str; 5] = ["id", "created", "model", "system_fingerprint", "service_tier"];

fn dump(value: &Value) -> String {
    serde_json::to_string(value).unwrap_or_else(|_| "{}".to_owned())
}

fn event(kind: &str, mut payload: Map<String, Value>) -> Vec<u8> {
    payload.insert("type".to_owned(), Value::String(kind.to_owned()));
    encode(Some(kind), &dump(&Value::Object(payload)))
}

#[allow(clippy::too_many_lines)]
fn reframe_anthropic(body: &Value) -> Option<Vec<u8>> {
    let obj = body.as_object()?;
    if obj.get("type").and_then(Value::as_str) != Some("message") {
        return None;
    }
    let content = obj.get("content").and_then(Value::as_array)?;
    let spent = obj.get("usage").and_then(Value::as_object).cloned();

    let mut message = Map::new();
    for (k, v) in obj {
        if !matches!(k.as_str(), "content" | "stop_reason" | "stop_sequence" | "usage") {
            message.insert(k.clone(), v.clone());
        }
    }
    message.insert("content".to_owned(), Value::Array(Vec::new()));
    message.insert("stop_reason".to_owned(), Value::Null);
    message.insert("stop_sequence".to_owned(), Value::Null);
    if let Some(ref u) = spent {
        let mut start_usage = u.clone();
        start_usage.insert("output_tokens".to_owned(), json!(0));
        message.insert("usage".to_owned(), Value::Object(start_usage));
    }

    let mut out = Vec::new();
    let mut start_payload = Map::new();
    start_payload.insert("message".to_owned(), Value::Object(message));
    out.extend_from_slice(&event("message_start", start_payload));

    for (index, item) in content.iter().enumerate() {
        let Some(block) = item.as_object() else {
            continue;
        };
        let kind = block.get("type").and_then(Value::as_str).unwrap_or("");
        let mut deltas: Vec<Value> = Vec::new();
        let start_block: Map<String, Value> = match kind {
            "text" => {
                let mut start = Map::new();
                for (k, v) in block {
                    if k != "citations" {
                        start.insert(k.clone(), v.clone());
                    }
                }
                start.insert("text".to_owned(), Value::String(String::new()));
                if let Some(Value::Array(citations)) = block.get("citations") {
                    for citation in citations {
                        deltas.push(json!({ "type": "citations_delta", "citation": citation }));
                    }
                }
                if let Some(Value::String(text)) = block.get("text")
                    && !text.is_empty()
                {
                    deltas.push(json!({ "type": "text_delta", "text": text }));
                }
                start
            }
            "thinking" => {
                let mut start = block.clone();
                start.insert("thinking".to_owned(), Value::String(String::new()));
                start.insert("signature".to_owned(), Value::String(String::new()));
                if let Some(Value::String(thinking)) = block.get("thinking")
                    && !thinking.is_empty()
                {
                    deltas.push(json!({ "type": "thinking_delta", "thinking": thinking }));
                }
                if let Some(Value::String(sig)) = block.get("signature")
                    && !sig.is_empty()
                {
                    deltas.push(json!({ "type": "signature_delta", "signature": sig }));
                }
                start
            }
            "tool_use" | "server_tool_use" | "mcp_tool_use" => {
                let mut start = block.clone();
                start.insert("input".to_owned(), Value::Object(Map::new()));
                let given = match block.get("input") {
                    Some(v @ Value::Object(_)) => v.clone(),
                    _ => Value::Object(Map::new()),
                };
                deltas.push(json!({ "type": "input_json_delta", "partial_json": dump(&given) }));
                start
            }
            _ => block.clone(),
        };

        let mut cbs = Map::new();
        cbs.insert("index".to_owned(), json!(index));
        cbs.insert("content_block".to_owned(), Value::Object(start_block));
        out.extend_from_slice(&event("content_block_start", cbs));

        for delta in deltas {
            let mut cbd = Map::new();
            cbd.insert("index".to_owned(), json!(index));
            cbd.insert("delta".to_owned(), delta);
            out.extend_from_slice(&event("content_block_delta", cbd));
        }

        let mut stop = Map::new();
        stop.insert("index".to_owned(), json!(index));
        out.extend_from_slice(&event("content_block_stop", stop));
    }

    let mut closing = Map::new();
    closing.insert(
        "delta".to_owned(),
        json!({
            "stop_reason": obj.get("stop_reason").cloned().unwrap_or(Value::Null),
            "stop_sequence": obj.get("stop_sequence").cloned().unwrap_or(Value::Null),
        }),
    );
    if let Some(u) = spent {
        closing.insert("usage".to_owned(), Value::Object(u));
    }
    out.extend_from_slice(&event("message_delta", closing));
    out.extend_from_slice(&event("message_stop", Map::new()));
    Some(out)
}

fn reframe_chat(body: &Value) -> Option<Vec<u8>> {
    let obj = body.as_object()?;
    if obj.get("error").and_then(Value::as_object).is_some() {
        return None;
    }
    let choices: Vec<&Map<String, Value>> =
        obj.get("choices").and_then(Value::as_array)?.iter().filter_map(Value::as_object).collect();
    if choices.is_empty() {
        return None;
    }

    let mut base = Map::new();
    for key in CHUNK_KEYS {
        if let Some(v) = obj.get(key) {
            base.insert(key.to_owned(), v.clone());
        }
    }
    base.insert("object".to_owned(), Value::String("chat.completion.chunk".to_owned()));

    let mut chunks: Vec<Value> = Vec::new();
    for choice in choices {
        let index = choice.get("index").cloned().unwrap_or_else(|| json!(0));
        let mut delta = Map::new();
        if let Some(message) = choice.get("message").and_then(Value::as_object) {
            for (k, v) in message {
                if k != "tool_calls" {
                    delta.insert(k.clone(), v.clone());
                }
            }
            if let Some(Value::Array(calls)) = message.get("tool_calls")
                && !calls.is_empty()
            {
                let mut indexed_calls = Vec::new();
                for (pos, call) in calls.iter().enumerate() {
                    if let Some(call_obj) = call.as_object() {
                        let mut m = call_obj.clone();
                        m.insert("index".to_owned(), json!(pos));
                        indexed_calls.push(Value::Object(m));
                    }
                }
                delta.insert("tool_calls".to_owned(), Value::Array(indexed_calls));
            }
        }
        delta.entry("role".to_owned()).or_insert_with(|| Value::String("assistant".to_owned()));

        let mut opening = Map::new();
        opening.insert("index".to_owned(), index.clone());
        opening.insert("delta".to_owned(), Value::Object(delta));
        opening.insert("finish_reason".to_owned(), Value::Null);
        if let Some(lp) = choice.get("logprobs") {
            opening.insert("logprobs".to_owned(), lp.clone());
        }

        let mut first_chunk = base.clone();
        first_chunk.insert("choices".to_owned(), Value::Array(vec![Value::Object(opening)]));
        chunks.push(Value::Object(first_chunk));

        let mut finish_choice = Map::new();
        finish_choice.insert("index".to_owned(), index);
        finish_choice.insert("delta".to_owned(), Value::Object(Map::new()));
        finish_choice.insert("finish_reason".to_owned(), choice.get("finish_reason").cloned().unwrap_or(Value::Null));

        let mut second_chunk = base.clone();
        second_chunk.insert("choices".to_owned(), Value::Array(vec![Value::Object(finish_choice)]));
        chunks.push(Value::Object(second_chunk));
    }

    if let Some(u @ Value::Object(_)) = obj.get("usage") {
        let mut usage_chunk = base;
        usage_chunk.insert("choices".to_owned(), Value::Array(Vec::new()));
        usage_chunk.insert("usage".to_owned(), u.clone());
        chunks.push(Value::Object(usage_chunk));
    }

    let mut out = Vec::new();
    for chunk in chunks {
        out.extend_from_slice(&encode(None, &dump(&chunk)));
    }
    out.extend_from_slice(&encode(None, "[DONE]"));
    Some(out)
}

#[must_use]
pub fn as_stream(dialect: Dialect, body: &Value) -> Option<Vec<u8>> {
    match dialect {
        Dialect::AnthropicMessages => reframe_anthropic(body),
        Dialect::OpenAiChat => reframe_chat(body),
        Dialect::OpenAiResponses => None,
    }
}
