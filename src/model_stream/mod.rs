//! Provider wire formats: SSE framing, error rendering, usage metering, request policy,
//! third-party gateway routing/verdicts, and buffered-to-SSE reframing.

pub mod errors;
pub mod policy;
pub mod reframe;
pub mod routes;
pub mod sse;
pub mod usage;

use std::fmt;

pub const ANTHROPIC_MESSAGES: &str = "anthropic_messages";
pub const OPENAI_CHAT: &str = "openai_chat";
pub const OPENAI_RESPONSES: &str = "openai_responses";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Dialect {
    AnthropicMessages,
    OpenAiChat,
    OpenAiResponses,
}

impl Dialect {
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            ANTHROPIC_MESSAGES => Some(Self::AnthropicMessages),
            OPENAI_CHAT => Some(Self::OpenAiChat),
            OPENAI_RESPONSES => Some(Self::OpenAiResponses),
            _ => None,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AnthropicMessages => ANTHROPIC_MESSAGES,
            Self::OpenAiChat => OPENAI_CHAT,
            Self::OpenAiResponses => OPENAI_RESPONSES,
        }
    }
}

impl fmt::Display for Dialect {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Operation {
    Generate,
    CountTokens,
    Models,
}

impl Operation {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Generate => "generate",
            Self::CountTokens => "count_tokens",
            Self::Models => "models",
        }
    }
}
