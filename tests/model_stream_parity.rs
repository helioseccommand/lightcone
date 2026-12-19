//! Wire-parity tests for `model_stream::{sse, errors, policy, usage, reframe, routes}`.

use std::collections::BTreeMap;

use lightcone::model_stream::errors::{CODE_BLOCKED, CODE_BUDGET, ErrorKind, render, stream_event};
use lightcone::model_stream::policy::{self, DEFAULT_ANTHROPIC_VERSION, DEFAULT_OUTPUT_CEILING};
use lightcone::model_stream::reframe;
use lightcone::model_stream::routes::{self, BLOCKED, CLOUDFLARE, DIRECT, FLAGGED, GENERIC};
use lightcone::model_stream::sse::{self, SseFramer};
use lightcone::model_stream::usage::{self, LONG_CACHE_WRITE_FACTOR, Reading, Usage};
use lightcone::model_stream::{Dialect, Operation};
use serde_json::{Map, Value, json};

fn sse_bytes(events: &[(Option<&str>, Value)], newline: &str) -> Vec<u8> {
    let mut out = String::new();
    for (name, data) in events {
        if let Some(ev) = name {
            out.push_str("event: ");
            out.push_str(ev);
            out.push_str(newline);
        }
        out.push_str("data: ");
        match data {
            Value::String(s) => out.push_str(s),
            other => out.push_str(&serde_json::to_string(other).unwrap_or_default()),
        }
        out.push_str(newline);
        out.push_str(newline);
    }
    out.into_bytes()
}

fn anthropic_stream_bytes() -> Vec<u8> {
    sse_bytes(
        &[
            (
                Some("message_start"),
                json!({
                    "type": "message_start",
                    "message": {
                        "id": "msg_01", "type": "message", "role": "assistant", "model": "claude-opus-5-5",
                        "content": [], "stop_reason": null, "stop_sequence": null,
                        "usage": {
                            "input_tokens": 25, "cache_creation_input_tokens": 100, "cache_read_input_tokens": 2000,
                            "cache_creation": {"ephemeral_5m_input_tokens": 60, "ephemeral_1h_input_tokens": 40},
                            "output_tokens": 1
                        }
                    }
                }),
            ),
            (
                Some("content_block_start"),
                json!({"type": "content_block_start", "index": 0, "content_block": {"type": "thinking", "thinking": "", "signature": ""}}),
            ),
            (Some("ping"), json!({"type": "ping"})),
            (
                Some("content_block_delta"),
                json!({"type": "content_block_delta", "index": 0, "delta": {"type": "thinking_delta", "thinking": "Check the alert first."}}),
            ),
            (
                Some("content_block_delta"),
                json!({"type": "content_block_delta", "index": 0, "delta": {"type": "signature_delta", "signature": "EqQBCgIYAh"}}),
            ),
            (Some("content_block_stop"), json!({"type": "content_block_stop", "index": 0})),
            (
                Some("content_block_start"),
                json!({"type": "content_block_start", "index": 1, "content_block": {"type": "text", "text": ""}}),
            ),
            (
                Some("content_block_delta"),
                json!({"type": "content_block_delta", "index": 1, "delta": {"type": "text_delta", "text": "Looking at alert a-1."}}),
            ),
            (Some("content_block_stop"), json!({"type": "content_block_stop", "index": 1})),
            (
                Some("content_block_start"),
                json!({"type": "content_block_start", "index": 2, "content_block": {"type": "tool_use", "id": "toolu_01", "name": "mcp__records__get_alert", "input": {}}}),
            ),
            (
                Some("content_block_delta"),
                json!({"type": "content_block_delta", "index": 2, "delta": {"type": "input_json_delta", "partial_json": "{\"alert_id\": \"a-1\"}"}}),
            ),
            (Some("content_block_stop"), json!({"type": "content_block_stop", "index": 2})),
            (
                Some("message_delta"),
                json!({"type": "message_delta", "delta": {"stop_reason": "tool_use", "stop_sequence": null}, "usage": {"output_tokens": 57}}),
            ),
            (Some("message_stop"), json!({"type": "message_stop"})),
        ],
        "\n",
    )
}

fn chat_stream_bytes() -> Vec<u8> {
    sse_bytes(
        &[
            (
                None,
                json!({"id": "chatcmpl-1", "object": "chat.completion.chunk", "created": 1, "model": "gpt-x", "choices": [{"index": 0, "delta": {"role": "assistant", "content": "Hello "}, "finish_reason": null}]}),
            ),
            (
                None,
                json!({"id": "chatcmpl-1", "object": "chat.completion.chunk", "created": 1, "model": "gpt-x", "choices": [{"index": 0, "delta": {"tool_calls": [{"index": 0, "id": "call_1", "type": "function", "function": {"name": "lookup", "arguments": "{\"id\":\"1\"}"}}]}, "finish_reason": null}]}),
            ),
            (
                None,
                json!({"id": "chatcmpl-1", "object": "chat.completion.chunk", "created": 1, "model": "gpt-x", "choices": [{"index": 0, "delta": {}, "finish_reason": "tool_calls"}]}),
            ),
            (
                None,
                json!({"id": "chatcmpl-1", "object": "chat.completion.chunk", "created": 1, "model": "gpt-x", "choices": [], "usage": {"prompt_tokens": 1200, "completion_tokens": 34, "prompt_tokens_details": {"cached_tokens": 1000}}}),
            ),
            (None, Value::String("[DONE]".to_owned())),
        ],
        "\n",
    )
}

fn responses_stream_bytes() -> Vec<u8> {
    sse_bytes(
        &[
            (
                Some("response.created"),
                json!({"type": "response.created", "response": {"id": "resp_1", "object": "response", "model": "gpt-x", "status": "in_progress"}}),
            ),
            (
                Some("response.output_text.delta"),
                json!({"type": "response.output_text.delta", "delta": "Looking at alert a-1."}),
            ),
            (
                Some("response.output_item.added"),
                json!({"type": "response.output_item.added", "item": {"type": "function_call", "name": "lookup"}}),
            ),
            (
                Some("response.completed"),
                json!({"type": "response.completed", "response": {"id": "resp_1", "object": "response", "model": "gpt-x", "status": "completed", "usage": {"input_tokens": 300, "input_tokens_details": {"cached_tokens": 100}, "output_tokens": 50}}}),
            ),
        ],
        "\n",
    )
}

#[test]
fn sse_framer_handles_crlf_split_and_overflow() {
    let raw = b"event: ping\r\ndata: {\"a\":1}\r\n\r\n: comment\r\r\ndata: line1\ndata: line2\n\n";
    for step in [1usize, 2, 3, 7, 37] {
        let mut framer = SseFramer::default();
        let mut reconstructed = Vec::new();
        let mut events = Vec::new();
        for chunk in raw.chunks(step) {
            let evs = framer.feed(chunk);
            assert!(evs.is_ok());
            if let Ok(list) = evs {
                for ev in list {
                    reconstructed.extend_from_slice(&ev.raw);
                    events.push(ev);
                }
            }
        }
        reconstructed.extend_from_slice(framer.pending());
        assert_eq!(reconstructed, raw);
        let non_comments: Vec<_> = events.iter().filter(|e| !e.comment).collect();
        assert_eq!(non_comments.len(), 2);
        assert_eq!(non_comments.first().map(|e| e.event.as_deref()), Some(Some("ping")));
        assert_eq!(non_comments.get(1).map(|e| e.data.as_str()), Some("line1\nline2"));
    }

    let mut small = SseFramer::new(16);
    assert!(small.feed(b"data: 0123456789abcdef0123456789").is_err());
    assert_eq!(sse::comment("keep-alive"), b": keep-alive\n\n");
}

#[test]
fn usage_folding_and_cost_match_python_fixtures() {
    // Anthropic stream
    let mut r_ant = Reading::new(Dialect::AnthropicMessages);
    let mut framer = SseFramer::default();
    for chunk in anthropic_stream_bytes().chunks(19) {
        for ev in framer.feed(chunk).unwrap_or_default() {
            usage::fold_event(&mut r_ant, &ev);
        }
    }
    assert!(r_ant.complete);
    assert_eq!(r_ant.model.as_deref(), Some("claude-opus-5-5"));
    assert_eq!(r_ant.stop.as_deref(), Some("tool_use"));
    assert_eq!(r_ant.tool_names, vec!["mcp__records__get_alert".to_owned()]);
    assert_eq!(
        r_ant.usage,
        Usage { input: 25, output: 57, cache_read: 2000, cache_write: 100, cache_write_long: 40, estimated: false }
    );

    let price: Map<String, Value> =
        serde_json::from_value(json!({"input": 1.0, "output": 2.0, "cache_read": 0.1, "cache_write": 1.25}))
            .unwrap_or_default();
    // 25*1.0 + 57*2.0 + 2000*0.1 + 60*1.25 + 40*1.25*1.6 = 25 + 114 + 200 + 75 + 80 = 494
    assert!((LONG_CACHE_WRITE_FACTOR - 1.6).abs() < f64::EPSILON);
    assert_eq!(usage::cost_micro_usd(&r_ant.usage, Some(&price)), 494);

    // OpenAI Chat stream
    let mut r_chat = Reading::new(Dialect::OpenAiChat);
    let mut framer_c = SseFramer::default();
    for ev in framer_c.feed(&chat_stream_bytes()).unwrap_or_default() {
        usage::fold_event(&mut r_chat, &ev);
    }
    assert!(r_chat.complete);
    assert_eq!(r_chat.usage.input, 200);
    assert_eq!(r_chat.usage.output, 34);
    assert_eq!(r_chat.usage.cache_read, 1000);
    assert_eq!(r_chat.tool_names, vec!["lookup".to_owned()]);
    assert_eq!(r_chat.stop.as_deref(), Some("tool_calls"));

    // OpenAI Responses stream
    let mut r_resp = Reading::new(Dialect::OpenAiResponses);
    let mut framer_r = SseFramer::default();
    for ev in framer_r.feed(&responses_stream_bytes()).unwrap_or_default() {
        usage::fold_event(&mut r_resp, &ev);
    }
    assert!(r_resp.complete);
    assert_eq!(r_resp.usage.input, 200);
    assert_eq!(r_resp.usage.output, 50);
    assert_eq!(r_resp.usage.cache_read, 100);
    assert_eq!(r_resp.tool_names, vec!["lookup".to_owned()]);
    assert_eq!(r_resp.stop.as_deref(), Some("completed"));
}

#[test]
fn reframe_roundtrips_anthropic_and_chat_and_skips_responses() {
    let ant_body = json!({
        "id": "msg_01", "type": "message", "role": "assistant", "model": "claude-opus-5-5",
        "content": [
            {"type": "thinking", "thinking": "Check first.", "signature": "sig1"},
            {"type": "text", "text": "Hello"},
            {"type": "tool_use", "id": "toolu_01", "name": "lookup", "input": {"k": "v"}}
        ],
        "stop_reason": "tool_use", "stop_sequence": null,
        "usage": {
            "input_tokens": 25, "output_tokens": 57, "cache_read_input_tokens": 2000,
            "cache_creation_input_tokens": 100,
            "cache_creation": {"ephemeral_5m_input_tokens": 60, "ephemeral_1h_input_tokens": 40}
        }
    });
    let framed_ant = reframe::as_stream(Dialect::AnthropicMessages, &ant_body);
    assert!(framed_ant.is_some());
    let mut reading = Reading::new(Dialect::AnthropicMessages);
    let mut framer = SseFramer::default();
    for ev in framer.feed(framed_ant.as_deref().unwrap_or(&[])).unwrap_or_default() {
        usage::fold_event(&mut reading, &ev);
    }
    assert!(reading.complete);
    assert_eq!(reading.usage.input, 25);
    assert_eq!(reading.usage.output, 57);
    assert_eq!(reading.stop.as_deref(), Some("tool_use"));
    assert_eq!(reading.tool_names, vec!["lookup".to_owned()]);

    let chat_body = json!({
        "id": "chatcmpl-1", "object": "chat.completion", "created": 1, "model": "gpt-x",
        "choices": [{
            "index": 0, "finish_reason": "tool_calls",
            "message": {
                "role": "assistant", "content": "Hello",
                "tool_calls": [{"id": "call_1", "type": "function", "function": {"name": "lookup", "arguments": "{}"}}]
            }
        }],
        "usage": {"prompt_tokens": 1200, "completion_tokens": 34, "prompt_tokens_details": {"cached_tokens": 1000}}
    });
    let framed_chat = reframe::as_stream(Dialect::OpenAiChat, &chat_body);
    assert!(framed_chat.is_some());
    let mut r_chat = Reading::new(Dialect::OpenAiChat);
    let mut framer_c = SseFramer::default();
    for ev in framer_c.feed(framed_chat.as_deref().unwrap_or(&[])).unwrap_or_default() {
        usage::fold_event(&mut r_chat, &ev);
    }
    assert!(r_chat.complete);
    assert_eq!(r_chat.usage.input, 200);
    assert_eq!(r_chat.usage.output, 34);
    assert_eq!(r_chat.tool_names, vec!["lookup".to_owned()]);

    assert!(reframe::as_stream(Dialect::OpenAiResponses, &json!({"id": "resp_1"})).is_none());
}

#[test]
#[allow(clippy::too_many_lines)]
fn policy_rebuilds_and_refuses_unsafe_parameters() {
    let models: Map<String, Value> = serde_json::from_value(json!({
        "claude": {"upstream_id": "claude-up", "dialect": "anthropic_messages", "max_output_tokens": 4096, "compat": {}},
        "gpt": {"upstream_id": "gpt-up", "dialect": "openai_chat", "max_output_tokens": 2048, "compat": {}},
        "resp": {"upstream_id": "resp-up", "dialect": "openai_responses", "max_output_tokens": null, "compat": {}}
    }))
    .unwrap_or_default();

    // Anthropic: drops unknown params and unauthorized beta, preserves allowed beta & version.
    let mut hdrs = BTreeMap::new();
    hdrs.insert("anthropic-version".to_owned(), "2026-10-21".to_owned());
    hdrs.insert("anthropic-beta".to_owned(), "interleaved-thinking-2025-05-14,mcp-client-2025-11-20".to_owned());
    let dec = policy::evaluate(
        Dialect::AnthropicMessages,
        &json!({"model": "claude", "max_tokens": 512, "messages": [{"role": "user", "content": "hi"}], "service_tier": "priority"}),
        &models,
        &[],
        &hdrs,
        false,
    );
    assert!(dec.is_ok());
    let Ok(dec) = dec else { return };
    assert_eq!(dec.upstream_model, "claude-up");
    assert_eq!(dec.headers.get("anthropic-version").map(String::as_str), Some("2026-10-21"));
    assert_eq!(dec.headers.get("anthropic-beta").map(String::as_str), Some("interleaved-thinking-2025-05-14"));
    assert!(dec.dropped.contains(&"service_tier".to_owned()));
    assert!(dec.dropped.contains(&"anthropic-beta:mcp-client-2025-11-20".to_owned()));

    // Default anthropic-version when invalid
    let mut bad_v = BTreeMap::new();
    bad_v.insert("anthropic-version".to_owned(), "invalid".to_owned());
    let dec2 = policy::evaluate(
        Dialect::AnthropicMessages,
        &json!({"model": "claude", "max_tokens": 16, "messages": []}),
        &models,
        &[],
        &bad_v,
        false,
    );
    assert!(dec2.is_ok());
    if let Ok(d) = dec2 {
        assert_eq!(d.headers.get("anthropic-version").map(String::as_str), Some(DEFAULT_ANTHROPIC_VERSION));
    }

    // Refuses provider tool, remote MCP, fallbacks, speed, store, background, url_source
    assert!(
        policy::evaluate(
            Dialect::AnthropicMessages,
            &json!({"model": "claude", "max_tokens": 16, "messages": [], "tools": [{"type": "web_search_20260209", "name": "web_search"}]}),
            &models,
            &[],
            &BTreeMap::new(),
            false,
        )
        .is_err()
    );
    assert!(
        policy::evaluate(
            Dialect::AnthropicMessages,
            &json!({"model": "claude", "max_tokens": 16, "messages": [], "tools": [{"type": "web_search_20260209", "name": "web_search"}]}),
            &models,
            &["web_search".to_owned()],
            &BTreeMap::new(),
            false,
        )
        .is_ok()
    );
    assert!(
        policy::evaluate(
            Dialect::OpenAiChat,
            &json!({"model": "gpt", "messages": [], "store": true}),
            &models,
            &[],
            &BTreeMap::new(),
            false,
        )
        .is_err()
    );
    assert!(
        policy::evaluate(
            Dialect::OpenAiChat,
            &json!({"model": "gpt", "messages": [{"role": "user", "content": [{"type": "image_url", "image_url": {"url": "https://example.invalid/x.png"}}]}]}),
            &models,
            &[],
            &BTreeMap::new(),
            false,
        )
        .is_err()
    );
    // Inline data: URL is allowed and counted in inline_bytes.
    let inline = policy::evaluate(
        Dialect::OpenAiChat,
        &json!({"model": "gpt", "messages": [{"role": "user", "content": [{"type": "image_url", "image_url": {"url": "data:image/png;base64,AAAA"}}]}]}),
        &models,
        &[],
        &BTreeMap::new(),
        false,
    );
    assert!(inline.is_ok());
    if let Ok(d) = inline {
        assert!(d.inline_bytes > 0);
    }

    // OpenAI Responses always injects store: false and defaults ceiling to DEFAULT_OUTPUT_CEILING when unset.
    let resp_dec = policy::evaluate(
        Dialect::OpenAiResponses,
        &json!({"model": "resp", "input": "hello"}),
        &models,
        &[],
        &BTreeMap::new(),
        false,
    );
    assert!(resp_dec.is_ok());
    if let Ok(d) = resp_dec {
        assert_eq!(d.body.get("store"), Some(&Value::Bool(false)));
        let empty = Map::new();
        assert_eq!(policy::output_ceiling(&d, &empty), DEFAULT_OUTPUT_CEILING);
    }
    assert_eq!(policy::tool_family("web_search_20260209"), "web_search");
    assert_eq!(policy::tool_family("web_search_preview_2025_03_11"), "web_search");
}

#[test]
fn routes_and_verdict_classification_parity() {
    let provider: Map<String, Value> =
        serde_json::from_value(json!({"base_url": "https://api.example.test/v1", "auth_scheme": "bearer"}))
            .unwrap_or_default();
    let direct = routes::build(&provider, None, Dialect::OpenAiChat, Operation::Generate, None, None, None);
    assert!(direct.is_ok());
    if let Ok(r) = direct {
        assert_eq!(r.kind, DIRECT);
        assert!(!r.guarded());
        assert_eq!(r.url, "https://api.example.test/v1/chat/completions");
    }

    let cf_gw: Map<String, Value> = serde_json::from_value(json!({
        "name": "edge-guard",
        "kind": CLOUDFLARE,
        "config": {"account_id": "0123456789abcdef0123456789abcdef", "gateway_id": "soc-prod", "byok_alias": "prod"},
        "provider_slug": "openai",
        "key_mode": "stored",
        "cache_enabled": false,
        "log_payloads": false
    }))
    .unwrap_or_default();
    let cf = routes::build(
        &provider,
        Some(&cf_gw),
        Dialect::OpenAiChat,
        Operation::Generate,
        Some("gw-secret"),
        Some("run-1"),
        Some("agent-1"),
    );
    assert!(cf.is_ok());
    if let Ok(r) = cf {
        assert!(r.guarded());
        assert!(!r.provider_auth);
        assert_eq!(r.headers.get("cf-aig-authorization").map(String::as_str), Some("Bearer gw-secret"));
        assert_eq!(r.headers.get("cf-aig-byok-alias").map(String::as_str), Some("prod"));
        assert_eq!(r.headers.get("cf-aig-no-wholesale").map(String::as_str), Some("true"));
        assert_eq!(r.headers.get("cf-aig-skip-cache").map(String::as_str), Some("true"));
        assert_eq!(r.headers.get("cf-aig-collect-log-payload").map(String::as_str), Some("false"));
    }

    // Stored key mode without gateway token fails closed.
    assert!(
        routes::build(&provider, Some(&cf_gw), Dialect::OpenAiChat, Operation::Generate, None, None, None).is_err()
    );

    // Cloudflare block codes 2016/2017/2029/2030
    for (code, stage, source) in [
        (2016, "prompt", "guardrails"),
        (2017, "response", "guardrails"),
        (2029, "prompt", "dlp"),
        (2030, "response", "dlp"),
    ] {
        let body = serde_json::to_vec(&json!({"success": false, "errors": [{"code": code, "message": "blocked"}]}))
            .unwrap_or_default();
        let v = routes::classify(Some(&cf_gw), 400, &BTreeMap::new(), Some(&body));
        assert!(v.is_some());
        if let Some(verdict) = v {
            assert_eq!(verdict.outcome, BLOCKED);
            assert_eq!(verdict.stage, stage);
            assert_eq!(verdict.source, source);
        }
    }

    // cf-aig-dlp FLAG verdict
    let mut dlp_hdrs = BTreeMap::new();
    dlp_hdrs.insert(
        "cf-aig-dlp".to_owned(),
        json!({"action": "FLAG", "findings": [{"policy_ids": ["pii_watch"], "check": "RESPONSE"}]}).to_string(),
    );
    let flag_v = routes::classify(Some(&cf_gw), 200, &dlp_hdrs, None);
    assert!(flag_v.is_some());
    if let Some(v) = flag_v {
        assert_eq!(v.outcome, FLAGGED);
        assert_eq!(v.stage, "response");
        assert_eq!(v.detail.as_deref(), Some("pii_watch"));
    }

    // Generic block_signatures
    let gen_gw: Map<String, Value> = serde_json::from_value(json!({
        "name": "house",
        "kind": GENERIC,
        "key_mode": "stored",
        "config": {
            "url_templates": {"openai_chat": "https://proxy.example.test/v1"},
            "block_signatures": [{"status": 400, "json_path": "error.type", "equals": "guardrail_violation", "stage": "prompt"}]
        }
    }))
    .unwrap_or_default();
    let sig_body = serde_json::to_vec(&json!({"error": {"type": "guardrail_violation"}})).unwrap_or_default();
    let sig_v = routes::classify(Some(&gen_gw), 400, &BTreeMap::new(), Some(&sig_body));
    assert!(sig_v.is_some());
    if let Some(v) = sig_v {
        assert_eq!(v.outcome, BLOCKED);
        assert_eq!(v.source, "signature");
    }
}

#[test]
fn error_rendering_matches_dialects() {
    let (st, body, hdrs) =
        render(Dialect::AnthropicMessages, ErrorKind::Permission, "budget done", Some(CODE_BUDGET), Some("req_123"));
    assert_eq!(st, 403);
    assert_eq!(hdrs.get("x-should-retry").map(String::as_str), Some("false"));
    let parsed: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    assert_eq!(parsed.get("type").and_then(Value::as_str), Some("error"));
    assert_eq!(parsed.get("request_id").and_then(Value::as_str), Some("req_123"));

    let ev = stream_event(Dialect::OpenAiResponses, ErrorKind::Permission, "stopped", Some(CODE_BLOCKED));
    let ev_str = String::from_utf8_lossy(&ev);
    assert!(ev_str.starts_with("event: error\n"));
    assert!(ev_str.contains(CODE_BLOCKED));
}

#[test]
fn usage_extracts_error_type_when_code_is_null() {
    let mut chat_reading = Reading::new(Dialect::OpenAiChat);
    usage::fold_body(
        &mut chat_reading,
        &json!({"error": {"code": null, "type": "rate_limit_error", "message": "slow down"}}),
    );
    assert_eq!(chat_reading.error.as_deref(), Some("rate_limit_error"));
    assert!(!chat_reading.complete);

    let mut resp_reading = Reading::new(Dialect::OpenAiResponses);
    usage::fold_body(&mut resp_reading, &json!({"error": {"code": null, "type": "server_error", "message": "boom"}}));
    assert_eq!(resp_reading.error.as_deref(), Some("server_error"));
}
