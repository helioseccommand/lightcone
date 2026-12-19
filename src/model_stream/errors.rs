//! Gateway refusal rendering in each dialect's native error shape.
//!
//! Exact Rust port of `backend/aegiscommand/services/agent_runtime/model_stream/errors.py`.

use std::collections::BTreeMap;

use serde_json::{Map, Value, json};

use super::Dialect;
use super::sse::encode;

pub const CODE_BUDGET: &str = "aegis_budget_exhausted";
pub const CODE_BLOCKED: &str = "aegis_run_blocked";
pub const CODE_DENIED: &str = "aegis_param_denied";
pub const CODE_UNAVAILABLE: &str = "aegis_gateway_unavailable";
pub const CODE_PROVIDER_AUTH: &str = "aegis_provider_auth";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorKind {
    InvalidRequest,
    Authentication,
    Permission,
    NotFound,
    TooLarge,
    RateLimited,
    Upstream,
    Unavailable,
    Timeout,
}

impl ErrorKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidRequest => "invalid_request",
            Self::Authentication => "authentication",
            Self::Permission => "permission",
            Self::NotFound => "not_found",
            Self::TooLarge => "too_large",
            Self::RateLimited => "rate_limited",
            Self::Upstream => "upstream",
            Self::Unavailable => "unavailable",
            Self::Timeout => "timeout",
        }
    }

    #[must_use]
    pub const fn status(self) -> u16 {
        match self {
            Self::InvalidRequest => 400,
            Self::Authentication => 401,
            Self::Permission => 403,
            Self::NotFound => 404,
            Self::TooLarge => 413,
            Self::RateLimited => 429,
            Self::Upstream => 502,
            Self::Unavailable => 503,
            Self::Timeout => 504,
        }
    }

    #[must_use]
    pub const fn anthropic_type(self) -> &'static str {
        match self {
            Self::InvalidRequest => "invalid_request_error",
            Self::Authentication => "authentication_error",
            Self::Permission => "permission_error",
            Self::NotFound => "not_found_error",
            Self::TooLarge => "request_too_large",
            Self::RateLimited => "rate_limit_error",
            Self::Upstream | Self::Unavailable | Self::Timeout => "api_error",
        }
    }

    #[must_use]
    pub const fn openai_type(self) -> &'static str {
        match self {
            Self::InvalidRequest | Self::NotFound | Self::TooLarge => "invalid_request_error",
            Self::Authentication => "authentication_error",
            Self::Permission => "permission_error",
            Self::RateLimited => "rate_limit_error",
            Self::Upstream | Self::Unavailable | Self::Timeout => "server_error",
        }
    }

    #[must_use]
    pub const fn retryable(self) -> bool {
        matches!(self, Self::RateLimited | Self::Upstream | Self::Unavailable | Self::Timeout)
    }
}

#[must_use]
pub fn payload(
    dialect: Dialect,
    kind: ErrorKind,
    message: &str,
    code: Option<&str>,
    request_id: Option<&str>,
) -> Value {
    if dialect == Dialect::AnthropicMessages {
        let mut map = Map::new();
        map.insert("type".to_owned(), Value::String("error".to_owned()));
        map.insert(
            "error".to_owned(),
            json!({
                "type": kind.anthropic_type(),
                "message": message,
            }),
        );
        if let Some(req_id) = request_id
            && !req_id.is_empty()
        {
            map.insert("request_id".to_owned(), Value::String(req_id.to_owned()));
        }
        return Value::Object(map);
    }
    json!({
        "error": {
            "message": message,
            "type": kind.openai_type(),
            "param": Value::Null,
            "code": code.map_or(Value::Null, |c| Value::String(c.to_owned())),
        }
    })
}

#[must_use]
pub fn render(
    dialect: Dialect,
    kind: ErrorKind,
    message: &str,
    code: Option<&str>,
    request_id: Option<&str>,
) -> (u16, Vec<u8>, BTreeMap<String, String>) {
    let mut headers = BTreeMap::new();
    headers.insert("content-type".to_owned(), "application/json".to_owned());
    headers.insert("x-should-retry".to_owned(), if kind.retryable() { "true" } else { "false" }.to_owned());
    let body =
        serde_json::to_vec(&payload(dialect, kind, message, code, request_id)).unwrap_or_else(|_| b"{}".to_vec());
    (kind.status(), body, headers)
}

#[must_use]
pub fn stream_event(dialect: Dialect, kind: ErrorKind, message: &str, code: Option<&str>) -> Vec<u8> {
    let body = payload(dialect, kind, message, code, None);
    if dialect == Dialect::AnthropicMessages {
        let serialized = serde_json::to_string(&body).unwrap_or_else(|_| "{}".to_owned());
        return encode(Some("error"), &serialized);
    }
    if dialect == Dialect::OpenAiResponses {
        let ev = json!({
            "type": "error",
            "code": code.unwrap_or_else(|| kind.openai_type()),
            "message": message,
            "param": Value::Null,
        });
        let serialized = serde_json::to_string(&ev).unwrap_or_else(|_| "{}".to_owned());
        return encode(Some("error"), &serialized);
    }
    let serialized = serde_json::to_string(&body).unwrap_or_else(|_| "{}".to_owned());
    encode(None, &serialized)
}
