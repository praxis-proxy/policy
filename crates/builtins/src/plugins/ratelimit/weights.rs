// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Token-type weighted cost accounting for rate limiting.

use praxis_policy_core::extensions::TokenUsage;
use serde::{Deserialize, Serialize};

/// Fixed-point units per whole budget unit. Decimal weights such as `0.1`
/// have no exact `f64` form, so summing `f64` products can land just above
/// an integer and round a whole unit up; integer units keep the sum exact.
const WEIGHT_SCALE: u128 = 1_000_000_000;
const WEIGHT_SCALE_F64: f64 = 1_000_000_000.0;

// -----------------------------------------------------------------------------
// Configuration & Cost Calculation
// -----------------------------------------------------------------------------

/// Per-token-type multipliers for weighted token rate limiting.
///
/// Each field scales the corresponding non-overlapping token category before
/// summing into a single integer budget cost, rounded up. Weights apply at a
/// resolution of `1e-9`; a smaller positive weight counts as `1e-9`. Unset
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
    /// `usage.reasoning_in_output` selects between the two; when the host
    /// leaves it unset, reasoning is charged on top of `output_tokens` so a
    /// report is never undercharged.
    /// When all component counts are zero, falls back to unweighted
    /// `usage.total_tokens`.
    ///
    /// The result is the exact ceiling of the weighted sum, saturating at
    /// `u64::MAX`. A category with tokens and a weight that fails
    /// [`validate`](Self::validate) saturates the cost instead of charging
    /// nothing.
    #[must_use]
    pub fn weighted_cost(&self, usage: &TokenUsage) -> u64 {
        let Some(partition) = partition_usage(usage) else {
            return u64::from(usage.total_tokens);
        };

        let units = [
            (partition.uncached_input, self.input),
            (partition.cached_input, self.cached_input),
            (partition.direct_output, self.output),
            (partition.reasoning, self.reasoning),
            (partition.unclassified, self.input),
        ]
        .into_iter()
        .fold(0_u128, |sum, (count, weight)| {
            sum.saturating_add(u128::from(count).saturating_mul(weight_units(weight)))
        });

        u64::try_from(units.div_ceil(WEIGHT_SCALE)).unwrap_or(u64::MAX)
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

    let (direct_output, accounted) = if usage.reasoning_in_output == Some(true) {
        (output.saturating_sub(reasoning_raw), base_sum)
    } else {
        (output, base_sum.saturating_add(u64::from(reasoning_raw)))
    };

    let unclassified_u64 = u64::from(usage.total_tokens).saturating_sub(accounted);
    let unclassified = u32::try_from(unclassified_u64).unwrap_or(u32::MAX);

    Some(UsagePartition {
        cached_input,
        direct_output,
        reasoning: reasoning_raw,
        unclassified,
        uncached_input,
    })
}

/// Converts a weight to fixed-point units of `1 / WEIGHT_SCALE`.
///
/// A negative or `NaN` weight maps to `u128::MAX` so it can never make
/// reported usage free.
fn weight_units(weight: f64) -> u128 {
    if weight.is_nan() || weight < 0.0 {
        return u128::MAX;
    }
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "the operand is non-negative and integer-valued; the cast saturates at u128::MAX"
    )]
    let units = (weight * WEIGHT_SCALE_F64).round() as u128;
    if weight > 0.0 { units.max(1) } else { units }
}

// -----------------------------------------------------------------------------
// Unit Tests
// -----------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use praxis_policy_core::extensions::TokenUsage;

    use super::{TokenWeights, reconcile_token_usage};

    /// A report whose reasoning count, if any, is part of `output_tokens`.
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
            reasoning_in_output: reasoning.map(|_| true),
            reasoning_tokens: reasoning,
            total_tokens: total,
        }
    }

    /// A report whose reasoning count is separate from `output_tokens`.
    fn additive(input: u32, output: u32, total: u32, reasoning: u32) -> TokenUsage {
        TokenUsage {
            reasoning_in_output: Some(false),
            ..usage(input, output, total, Some(40), Some(reasoning))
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

        let gemini_additive = additive(100, 60, 180, 20);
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

        let gemini_additive = additive(100, 60, 180, 20);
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
    fn the_host_flag_decides_the_reasoning_convention_without_a_total() {
        let weights = TokenWeights {
            cached_input: 0.25,
            input: 1.0,
            output: 5.0,
            reasoning: 10.0,
        };

        assert_eq!(
            weights.weighted_cost(&additive(100, 60, 0, 20)),
            570,
            "additive reasoning with no total keeps all 60 output tokens: 60 + 10 + 300 + 200"
        );
        assert_eq!(
            weights.weighted_cost(&usage(100, 60, 0, Some(40), Some(20))),
            470,
            "nested reasoning with no total splits output: 60 + 10 + 200 + 200"
        );

        let unflagged = TokenUsage {
            reasoning_in_output: None,
            ..usage(100, 60, 160, Some(40), Some(20))
        };
        assert_eq!(
            weights.weighted_cost(&unflagged),
            570,
            "an unflagged report is charged as additive even when the total suggests nesting"
        );
    }

    #[test]
    fn nested_reasoning_above_output_is_still_charged_in_full() {
        let weights = TokenWeights {
            cached_input: 1.0,
            input: 1.0,
            output: 2.0,
            reasoning: 3.0,
        };
        assert_eq!(
            weights.weighted_cost(&usage(100, 10, 0, None, Some(40))),
            220,
            "an inconsistent nested report charges no direct output and all reasoning: 100 + 120"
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
    fn decimal_weights_charge_the_same_however_the_tokens_are_split() {
        let tenth = TokenWeights {
            input: 0.1,
            output: 0.1,
            ..TokenWeights::UNITY
        };
        assert_eq!(
            tenth.weighted_cost(&usage(1, 29, 30, None, None)),
            3,
            "1*0.1 + 29*0.1 is exactly 3, not the f64 sum 3.0000000000000004"
        );
        assert_eq!(
            tenth.weighted_cost(&usage(30, 0, 30, None, None)),
            3,
            "the same 30 tokens in one category must cost the same"
        );
    }

    #[test]
    fn large_costs_stay_exact_and_saturate_only_at_the_counter_limit() {
        let two_pow_54 = TokenWeights {
            input: 18_014_398_509_481_984.0,
            ..TokenWeights::UNITY
        };
        assert_eq!(
            two_pow_54.weighted_cost(&usage(1, 0, 1, None, None)),
            1 << 54,
            "a cost that fits in u64 must not be cut at 2^53"
        );

        let two_pow_52 = TokenWeights {
            cached_input: 0.25,
            input: 4_503_599_627_370_496.0,
            ..TokenWeights::UNITY
        };
        assert_eq!(
            two_pow_52.weighted_cost(&usage(2, 0, 2, Some(1), None)),
            (1 << 52) + 1,
            "a fraction below f64 spacing at 2^52 must still round the cost up"
        );

        let huge = TokenWeights {
            input: f64::MAX,
            ..TokenWeights::UNITY
        };
        assert_eq!(
            huge.weighted_cost(&usage(10, 0, 10, None, None)),
            u64::MAX,
            "a cost beyond u64 must saturate instead of wrapping"
        );
    }

    #[test]
    fn invalid_or_tiny_weights_never_make_reported_usage_free() {
        let sample = usage(10, 0, 10, None, None);
        for invalid in [f64::NAN, -1.0, f64::NEG_INFINITY, f64::INFINITY] {
            let weights = TokenWeights {
                input: invalid,
                ..TokenWeights::UNITY
            };
            assert_eq!(
                weights.weighted_cost(&sample),
                u64::MAX,
                "weight {invalid} must saturate the cost"
            );
            assert_eq!(
                weights.weighted_cost(&usage(0, 10, 10, None, None)),
                10,
                "weight {invalid} on a category with no tokens must not change the cost"
            );
        }

        let tiny = TokenWeights {
            input: 1e-12,
            ..TokenWeights::UNITY
        };
        assert_eq!(
            tiny.weighted_cost(&sample),
            1,
            "a positive weight below the 1e-9 resolution must still charge"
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
