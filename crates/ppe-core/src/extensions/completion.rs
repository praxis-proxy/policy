// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

// CompletionExtension — LLM completion information.

use serde::{Deserialize, Serialize};

/// Why the model stopped generating.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StopReason {
    /// Natural end of message.
    End,
    /// Complete response (Harmony format).
    Return,
    /// Tool/function invocation.
    Call,
    /// Hit token limit.
    MaxTokens,
    /// Hit custom stop sequence.
    StopSequence,
}

/// Token usage statistics.
///
/// `input_tokens` includes `cached_input_tokens` when the host populates both.
/// For a provider that reports cache reads apart from input (Anthropic), the
/// host adds them into `input_tokens`. `reasoning_tokens` may be nested inside
/// `output_tokens` (OpenAI, Anthropic) or additive (Google), depending on the
/// provider; the host states which in `reasoning_in_output`.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct TokenUsage {
    /// Input tokens consumed (inclusive of `cached_input_tokens`).
    #[serde(default)]
    pub input_tokens: u32,

    /// Output tokens generated.
    #[serde(default)]
    pub output_tokens: u32,

    /// Total tokens (input + output, plus additive reasoning when applicable).
    #[serde(default)]
    pub total_tokens: u32,

    /// Input tokens served from a prompt cache, when reported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cached_input_tokens: Option<u32>,

    /// Reasoning or thinking tokens, when reported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reasoning_tokens: Option<u32>,

    /// Whether `reasoning_tokens` is already counted in `output_tokens`.
    ///
    /// The counts alone cannot tell the two provider conventions apart, so
    /// the host sets this alongside `reasoning_tokens`. A consumer that charges
    /// per token type should read `None` as `Some(false)`, which never
    /// undercounts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reasoning_in_output: Option<bool>,
}

/// LLM completion information.
///
/// Immutable — set after the LLM responds.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CompletionExtension {
    /// Why the model stopped generating.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stop_reason: Option<StopReason>,

    /// Token usage statistics.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tokens: Option<TokenUsage>,

    /// Model identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,

    /// Raw response format (chatml, harmony, gemini, anthropic).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_format: Option<String>,

    /// Creation timestamp (ISO 8601).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at: Option<String>,

    /// Response latency in milliseconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latency_ms: Option<u64>,
}

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::TokenUsage;

    #[test]
    fn token_usage_omits_unset_breakdowns_and_defaults_on_legacy_json()
    -> Result<(), serde_json::Error> {
        let legacy: TokenUsage =
            serde_json::from_str(r#"{"input_tokens":100,"output_tokens":50,"total_tokens":150}"#)?;
        assert_eq!(
            legacy,
            TokenUsage {
                input_tokens: 100,
                output_tokens: 50,
                total_tokens: 150,
                cached_input_tokens: None,
                reasoning_tokens: None,
                reasoning_in_output: None,
            },
            "legacy JSON without breakdown fields must deserialize cleanly"
        );

        let json = serde_json::to_value(&legacy)?;
        assert!(
            [
                "cached_input_tokens",
                "reasoning_tokens",
                "reasoning_in_output"
            ]
            .iter()
            .all(|field| json.get(field).is_none()),
            "unset breakdown fields must stay omitted from serialized JSON: {json}"
        );
        Ok(())
    }

    #[test]
    fn token_usage_preserves_explicit_zero_breakdowns_across_serde() -> Result<(), serde_json::Error>
    {
        let usage = TokenUsage {
            input_tokens: 100,
            output_tokens: 50,
            total_tokens: 150,
            cached_input_tokens: Some(0),
            reasoning_tokens: Some(25),
            reasoning_in_output: Some(true),
        };
        let encoded = serde_json::to_string(&usage)?;
        let decoded: TokenUsage = serde_json::from_str(&encoded)?;
        assert_eq!(
            decoded, usage,
            "explicit Some(0) and Some(n) breakdowns must round-trip intact"
        );
        Ok(())
    }
}
