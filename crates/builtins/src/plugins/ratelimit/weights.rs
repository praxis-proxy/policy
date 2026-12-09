// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Token-type weighted cost accounting for rate limiting.

use praxis_policy_core::extensions::TokenUsage;
use serde::{Deserialize, Serialize};

const MAX_EXACT_F64: f64 = 9_007_199_254_740_992.0;
const MAX_EXACT_F64_U64: u64 = 9_007_199_254_740_992;

// -----------------------------------------------------------------------------
// Configuration & Cost Calculation
// -----------------------------------------------------------------------------

/// Per-token-type multipliers for weighted token rate limiting.
///
/// Each field scales the corresponding non-overlapping token category before
/// summing into a single integer budget cost rounded up via `ceil()`. Unset
/// fields default to `1.0` so omitted weights remain neutral.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct TokenWeights {
    /// Multiplier for prompt tokens served from a provider cache.
    pub cached_input: f64,
    /// Multiplier for uncached prompt/input tokens and unclassified remainder.
    pub input: f64,
    /// Multiplier for non-reasoning completion/output tokens.
    pub output: f64,
    /// Multiplier for thinking/reasoning completion tokens.
    pub reasoning: f64,
}

impl Default for TokenWeights {
    fn default() -> Self {
        Self::UNITY
    }
}

impl TokenWeights {
    /// Neutral weights (`1.0` for all token categories).
    pub const UNITY: Self = Self {
        cached_input: 1.0,
        input: 1.0,
        output: 1.0,
        reasoning: 1.0,
    };

    /// Validates that every configured weight is finite and non-negative.
    ///
    /// # Errors
    ///
    /// Returns a descriptive error string when any weight is negative, `NaN`,
    /// or infinite.
    pub fn validate(&self) -> Result<(), String> {
        for (name, value) in [
            ("cached_input", self.cached_input),
            ("input", self.input),
            ("output", self.output),
            ("reasoning", self.reasoning),
        ] {
            if !value.is_finite() || value < 0.0 {
                return Err(format!(
                    "weights.{name} must be finite and non-negative, got {value}"
                ));
            }
        }
        Ok(())
    }

    /// Computes the rounded-up integer budget cost for `usage`.
    ///
    /// Partitions provider-reported counts into disjoint categories so nested
    /// subcounts (OpenAI `cached_input_tokens` within `input_tokens` and
    /// `reasoning_tokens` within `output_tokens`) are never double-counted,
    /// while additive `reasoning_tokens` (such as Google Gemini) are preserved.
    /// When all component counts are zero, falls back to unweighted
    /// `usage.total_tokens`.
    #[must_use]
    pub fn weighted_cost(&self, usage: &TokenUsage) -> u64 {
        let Some(partition) = partition_usage(usage) else {
            return u64::from(usage.total_tokens);
        };

        let raw_cost = f64::from(partition.uncached_input) * self.input
            + f64::from(partition.cached_input) * self.cached_input
            + f64::from(partition.direct_output) * self.output
            + f64::from(partition.reasoning) * self.reasoning
            + f64::from(partition.unclassified) * self.input;

        round_up_cost(raw_cost)
    }
}

/// Reconciles an optional `TokenUsage` report into an optional budget charge.
///
/// Returns `None` when `usage` is absent or all reported token counts are zero,
/// signaling the caller to apply its missing-usage fallback. When `weights` is
/// `None`, returns `Some(total_tokens)` if nonzero (flat token accounting). When
/// `weights` is `Some`, computes the disjoint weighted cost (returning
/// `Some(0)` if valid nonzero usage carries `0.0` weights).
#[must_use]
pub fn reconcile_token_usage(
    usage: Option<&TokenUsage>,
    weights: Option<TokenWeights>,
) -> Option<u64> {
    let usage = usage?;
    let cached = usage.cached_input_tokens.unwrap_or(0);
    let reasoning = usage.reasoning_tokens.unwrap_or(0);
    if usage.input_tokens == 0
        && usage.output_tokens == 0
        && usage.total_tokens == 0
        && cached == 0
        && reasoning == 0
    {
        return None;
    }

    match weights {
        None => Some(u64::from(usage.total_tokens)).filter(|&total| total > 0),
        Some(weights) => Some(weights.weighted_cost(usage)),
    }
}

// -----------------------------------------------------------------------------
// Disjoint Partitioning Helpers
// -----------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct UsagePartition {
    cached_input: u32,
    direct_output: u32,
    reasoning: u32,
    unclassified: u32,
    uncached_input: u32,
}

fn partition_usage(usage: &TokenUsage) -> Option<UsagePartition> {
    let input = usage.input_tokens;
    let output = usage.output_tokens;
    let total = usage.total_tokens;
    let cached_raw = usage.cached_input_tokens.unwrap_or(0);
    let reasoning_raw = usage.reasoning_tokens.unwrap_or(0);

    if input == 0 && output == 0 && cached_raw == 0 && reasoning_raw == 0 {
        return None;
    }

    let (uncached_input, cached_input, cached_is_nested) = if cached_raw <= input {
        (input - cached_raw, cached_raw, true)
    } else {
        (input, cached_raw, false)
    };

    let base_sum = u64::from(input)
        .saturating_add(u64::from(output))
        .saturating_add(if cached_is_nested {
            0
        } else {
            u64::from(cached_input)
        });

    let reasoning_is_nested = if reasoning_raw == 0 {
        true
    } else if reasoning_raw > output {
        false
    } else if total == 0 {
        true
    } else {
        let total_u64 = u64::from(total);
        total_u64.abs_diff(base_sum)
            <= total_u64.abs_diff(base_sum.saturating_add(u64::from(reasoning_raw)))
    };

    let (direct_output, reasoning, accounted) = if reasoning_is_nested {
        (output - reasoning_raw, reasoning_raw, base_sum)
    } else {
        (
            output,
            reasoning_raw,
            base_sum.saturating_add(u64::from(reasoning_raw)),
        )
    };

    let unclassified_u64 = u64::from(total).saturating_sub(accounted);
    let unclassified = u32::try_from(unclassified_u64).unwrap_or(u32::MAX);

    Some(UsagePartition {
        cached_input,
        direct_output,
        reasoning,
        unclassified,
        uncached_input,
    })
}

fn round_up_cost(raw_cost: f64) -> u64 {
    if !raw_cost.is_finite() {
        if raw_cost.is_nan() || raw_cost.is_sign_negative() {
            return 0;
        }
        return MAX_EXACT_F64_U64;
    }
    if raw_cost <= 0.0 {
        return 0;
    }
    let clamped = raw_cost.min(MAX_EXACT_F64).ceil();
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "clamped is finite, non-negative, integer-valued (ceil), and <= 2^53"
    )]
    let rounded = clamped as u64;
    rounded
}

// -----------------------------------------------------------------------------
// Unit Tests
// -----------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use praxis_policy_core::extensions::TokenUsage;

    use super::{MAX_EXACT_F64_U64, TokenWeights, reconcile_token_usage};

    fn usage(
        input: u32,
        output: u32,
        total: u32,
        cached_input: Option<u32>,
        reasoning: Option<u32>,
    ) -> TokenUsage {
        TokenUsage {
            cached_input_tokens: cached_input,
            input_tokens: input,
            output_tokens: output,
            reasoning_tokens: reasoning,
            total_tokens: total,
        }
    }

    #[test]
    fn reconcile_returns_none_when_usage_is_absent_or_all_zero() {
        assert_eq!(
            reconcile_token_usage(None, None),
            None,
            "missing TokenUsage must signal missing-usage fallback"
        );
        assert_eq!(
            reconcile_token_usage(None, Some(TokenWeights::UNITY)),
            None,
            "missing TokenUsage with weights must still signal fallback"
        );
        let zero = usage(0, 0, 0, None, None);
        assert_eq!(
            reconcile_token_usage(Some(&zero), Some(TokenWeights::UNITY)),
            None,
            "all-zero TokenUsage must signal fallback"
        );
        let zero_optional = usage(0, 0, 0, Some(0), Some(0));
        assert_eq!(
            reconcile_token_usage(Some(&zero_optional), Some(TokenWeights::UNITY)),
            None,
            "zero optional counts must signal fallback"
        );
    }

    #[test]
    fn reconcile_without_weights_uses_flat_total_tokens() {
        let openai = usage(100, 60, 160, Some(40), Some(20));
        assert_eq!(
            reconcile_token_usage(Some(&openai), None),
            Some(160),
            "omitting weights must preserve flat total_tokens accounting"
        );

        let zero_total = usage(100, 60, 0, None, None);
        assert_eq!(
            reconcile_token_usage(Some(&zero_total), None),
            None,
            "flat mode must treat zero total_tokens as missing"
        );
    }

    #[test]
    fn uniform_unity_weights_match_total_tokens_for_nested_and_additive_providers() {
        let openai_nested = usage(100, 60, 160, Some(40), Some(20));
        assert_eq!(
            reconcile_token_usage(Some(&openai_nested), Some(TokenWeights::UNITY)),
            Some(160),
            "unity weights must equal total_tokens for nested OpenAI/Anthropic reports"
        );

        let gemini_additive = usage(100, 60, 180, Some(40), Some(20));
        assert_eq!(
            reconcile_token_usage(Some(&gemini_additive), Some(TokenWeights::UNITY)),
            Some(180),
            "unity weights must equal total_tokens for additive Gemini reports"
        );

        let with_unclassified = usage(100, 60, 195, Some(40), Some(20));
        assert_eq!(
            reconcile_token_usage(Some(&with_unclassified), Some(TokenWeights::UNITY)),
            Some(195),
            "unity weights must charge unclassified remainder at unity"
        );
    }

    #[test]
    fn asymmetric_weights_apply_exact_multipliers_without_double_counting() {
        let weights = TokenWeights {
            cached_input: 0.25,
            input: 1.0,
            output: 5.0,
            reasoning: 10.0,
        };

        let openai_nested = usage(100, 60, 160, Some(40), Some(20));
        assert_eq!(
            weights.weighted_cost(&openai_nested),
            470,
            "expected 60*1 + 40*0.25 + 40*5 + 20*10 = 470 for nested reasoning"
        );

        let gemini_additive = usage(100, 60, 180, Some(40), Some(20));
        assert_eq!(
            weights.weighted_cost(&gemini_additive),
            570,
            "expected 60*1 + 40*0.25 + 60*5 + 20*10 = 570 for additive reasoning"
        );

        let with_unclassified = usage(100, 60, 175, Some(40), None);
        assert_eq!(
            weights.weighted_cost(&with_unclassified),
            385,
            "expected unclassified remainder (15) to be charged at input weight"
        );
    }

    #[test]
    fn missing_optional_subcounts_default_to_zero() {
        let weights = TokenWeights {
            cached_input: 0.25,
            input: 1.0,
            output: 4.0,
            reasoning: 8.0,
        };
        let minimal = usage(100, 50, 150, None, None);
        assert_eq!(
            weights.weighted_cost(&minimal),
            300,
            "None cached_input and reasoning must contribute 0"
        );
    }

    #[test]
    fn exclusive_cached_input_greater_than_input_is_not_clamped_or_dropped() {
        let weights = TokenWeights {
            cached_input: 0.5,
            input: 1.0,
            output: 2.0,
            reasoning: 4.0,
        };
        let exclusive = usage(20, 30, 150, Some(100), None);
        assert_eq!(
            weights.weighted_cost(&exclusive),
            130,
            "expected uncached=20, cached=100, output=30 -> 20 + 50 + 60 = 130"
        );
    }

    #[test]
    fn reasoning_greater_than_output_is_treated_as_additive() {
        let weights = TokenWeights {
            cached_input: 1.0,
            input: 1.0,
            output: 2.0,
            reasoning: 3.0,
        };
        let split = usage(100, 10, 0, None, Some(40));
        assert_eq!(
            weights.weighted_cost(&split),
            240,
            "reasoning > output even with total == 0 must preserve both counts: 100 + 20 + 120"
        );
    }

    #[test]
    fn total_only_fallback_preserves_unweighted_total() {
        let weights = TokenWeights {
            cached_input: 0.1,
            input: 2.0,
            output: 5.0,
            reasoning: 10.0,
        };
        let total_only = usage(0, 0, 75, None, None);
        assert_eq!(
            reconcile_token_usage(Some(&total_only), Some(weights)),
            Some(75),
            "total-only report must return unweighted total_tokens"
        );
    }

    #[test]
    fn zero_weight_yields_some_zero_not_missing_fallback() {
        let free_cached = TokenWeights {
            cached_input: 0.0,
            input: 1.0,
            output: 2.0,
            reasoning: 2.0,
        };
        let all_cached = usage(50, 0, 50, Some(50), None);
        assert_eq!(
            reconcile_token_usage(Some(&all_cached), Some(free_cached)),
            Some(0),
            "nonzero usage costing 0.0 must return Some(0), not None"
        );
    }

    #[test]
    fn fractional_weighted_cost_rounds_up_via_ceil() {
        let weights = TokenWeights {
            cached_input: 0.25,
            input: 1.0,
            output: 1.0,
            reasoning: 1.0,
        };
        let one_cached = usage(1, 0, 1, Some(1), None);
        assert_eq!(
            weights.weighted_cost(&one_cached),
            1,
            "fractional 0.25 cost must ceil to 1"
        );

        let five_cached = usage(5, 0, 5, Some(5), None);
        assert_eq!(
            weights.weighted_cost(&five_cached),
            2,
            "fractional 1.25 cost must ceil to 2"
        );
    }

    #[test]
    fn huge_weights_clamp_safely_at_max_exact_f64_integer() {
        let huge = TokenWeights {
            cached_input: 1.0,
            input: f64::MAX,
            output: 1.0,
            reasoning: 1.0,
        };
        let sample = usage(10, 0, 10, None, None);
        assert_eq!(
            huge.weighted_cost(&sample),
            MAX_EXACT_F64_U64,
            "overflowing multiplication must clamp safely instead of wrapping"
        );
    }

    #[test]
    fn serde_defaults_omitted_weights_and_rejects_unknown_fields() -> Result<(), serde_json::Error>
    {
        let partial: TokenWeights = serde_json::from_value(serde_json::json!({
            "output": 4.0,
        }))?;
        assert_eq!(
            partial,
            TokenWeights {
                cached_input: 1.0,
                input: 1.0,
                output: 4.0,
                reasoning: 1.0,
            },
            "omitted weight fields must default to 1.0"
        );

        let unknown = serde_json::from_value::<TokenWeights>(serde_json::json!({
            "cache_input": 0.5,
        }));
        assert!(
            matches!(unknown, Err(ref error) if error.to_string().contains("unknown field `cache_input`")),
            "unknown weight keys must fail deserialization: {unknown:?}"
        );
        Ok(())
    }

    #[test]
    fn validate_accepts_zero_and_positive_and_rejects_invalid_weights() {
        assert_eq!(
            TokenWeights::UNITY.validate(),
            Ok(()),
            "unity weights must validate"
        );

        let all_zero = TokenWeights {
            cached_input: 0.0,
            input: 0.0,
            output: 0.0,
            reasoning: 0.0,
        };
        assert_eq!(
            all_zero.validate(),
            Ok(()),
            "explicit 0.0 weights must validate"
        );

        for invalid in [
            TokenWeights {
                input: -0.01,
                ..TokenWeights::UNITY
            },
            TokenWeights {
                output: f64::NAN,
                ..TokenWeights::UNITY
            },
            TokenWeights {
                cached_input: f64::INFINITY,
                ..TokenWeights::UNITY
            },
            TokenWeights {
                reasoning: f64::NEG_INFINITY,
                ..TokenWeights::UNITY
            },
        ] {
            assert!(
                matches!(
                    invalid.validate(),
                    Err(ref message) if message.contains("must be finite and non-negative")
                ),
                "negative, NaN, or infinite weight must fail validation: {invalid:?}"
            );
        }
    }
}
