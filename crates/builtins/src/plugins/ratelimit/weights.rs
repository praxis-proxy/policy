// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Token-type weighted cost accounting for rate limiting.

use std::fmt;

use praxis_policy_core::extensions::TokenUsage;
use serde::de::Visitor;
use serde::{Deserialize, Deserializer};

/// Fixed-point units per budget unit. Nine decimal places are enough for a
/// rate-limit weight while keeping decimal configuration exact.
const WEIGHT_SCALE: u128 = 1_000_000_000;

/// The largest delta both Limitador backends can represent. Redis `INCRBY`
/// stores signed 64-bit integers, so accepting a larger weighted result would
/// let one backend reject a report that memory accepts.
const MAX_COUNTER_DELTA: u128 = i64::MAX as u128;
const MAX_COUNTER_UNITS: u128 = MAX_COUNTER_DELTA * WEIGHT_SCALE;

/// Per-token-type multipliers for weighted token rate limiting.
///
/// The stored values are fixed-point budget units. `cached_input` inherits
/// from `input`, and `reasoning` inherits from `output`, when omitted.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct TokenWeights {
    cached_input: u128,
    input: u128,
    output: u128,
    reasoning: u128,
}

impl TokenWeights {
    const ONE: u128 = WEIGHT_SCALE;

    /// Computes the exact rounded-up cost for a usage report.
    #[must_use]
    pub(super) fn weighted_cost(self, usage: &TokenUsage) -> u64 {
        let partition = UsagePartition::from_usage(usage);
        if partition.is_total_only() {
            return rounded_cost(
                u128::from(usage.total_tokens).saturating_mul(self.max_effective_weight()),
            );
        }

        let units = [
            (partition.uncached_input, self.input),
            (partition.cached_input, self.cached_input),
            (partition.direct_output, self.output),
            (partition.reasoning, self.reasoning),
            (partition.unclassified, self.input),
        ]
        .into_iter()
        .fold(0_u128, |sum, (count, weight)| {
            sum.saturating_add(count.saturating_mul(weight))
        });

        rounded_cost(units)
    }

    fn max_effective_weight(self) -> u128 {
        self.input
            .max(self.cached_input)
            .max(self.output)
            .max(self.reasoning)
    }

    /// Reject weights that could produce a delta unsupported by Limitador.
    pub(super) fn validate(self) -> Result<(), String> {
        let weight_sum = [
            self.input,
            self.cached_input,
            self.output,
            self.reasoning,
            self.input,
        ]
        .into_iter()
        .try_fold(0_u128, u128::checked_add)
        .ok_or_else(|| "`token_weights` is too large to represent exactly".to_owned())?;
        // Every charged partition is at most a `u32`; the sum includes every
        // partition the reconciler can charge, including malformed nested
        // reports treated as additive.
        let maximum_units = u128::from(u32::MAX)
            .checked_mul(weight_sum)
            .ok_or_else(|| "`token_weights` is too large to represent exactly".to_owned())?;
        if maximum_units > MAX_COUNTER_UNITS {
            return Err(
                "`token_weights` can produce a charge larger than Limitador's signed 64-bit \
                 counter"
                    .to_owned(),
            );
        }
        Ok(())
    }
}

impl<'de> Deserialize<'de> for TokenWeights {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let partial = PartialTokenWeights::deserialize(deserializer)?;
        let input = partial.input.map_or(Self::ONE, DecimalWeight::units);
        let output = partial.output.map_or(Self::ONE, DecimalWeight::units);
        Ok(Self {
            cached_input: partial.cached_input.map_or(input, DecimalWeight::units),
            input,
            output,
            reasoning: partial.reasoning.map_or(output, DecimalWeight::units),
        })
    }
}

/// Reconciles a report into a charge. `None` means no usage was reported and
/// the caller must use its configured missing-usage charge.
#[must_use]
pub(super) fn reconcile_token_usage(
    usage: Option<&TokenUsage>,
    weights: Option<TokenWeights>,
) -> Option<u64> {
    let usage = usage?;
    match weights {
        // Preserve M2 exactly when the optional weighted mode is absent.
        None => {
            let total = u64::from(usage.total_tokens);
            (total > 0).then_some(total)
        },
        Some(weights) => Some(weights.weighted_cost(usage)),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PartialTokenWeights {
    #[serde(default)]
    cached_input: Option<DecimalWeight>,
    #[serde(default)]
    input: Option<DecimalWeight>,
    #[serde(default)]
    output: Option<DecimalWeight>,
    #[serde(default)]
    reasoning: Option<DecimalWeight>,
}

/// One exact decimal read from a YAML string or an integer YAML value.
#[derive(Clone, Copy)]
struct DecimalWeight(u128);

impl DecimalWeight {
    const fn units(self) -> u128 {
        self.0
    }

    fn parse(value: &str) -> Result<Self, String> {
        let Some((whole, fraction)) = value.split_once('.') else {
            return Self::parse_parts(value, "");
        };
        if fraction.contains('.') {
            return Err("must be a base-10 decimal with at most nine fractional digits".to_owned());
        }
        Self::parse_parts(whole, fraction)
    }

    fn parse_parts(whole: &str, fraction: &str) -> Result<Self, String> {
        if whole.is_empty()
            || fraction.len() > 9
            || !whole.bytes().all(|byte| byte.is_ascii_digit())
            || !fraction.bytes().all(|byte| byte.is_ascii_digit())
        {
            return Err(
                "must be a non-negative base-10 decimal with at most nine fractional digits"
                    .to_owned(),
            );
        }
        let whole = whole
            .parse::<u128>()
            .map_err(|_error| "is too large to represent exactly".to_owned())?;
        let fraction = if fraction.is_empty() {
            0
        } else {
            let digits = fraction
                .parse::<u128>()
                .map_err(|_error| "is too large to represent exactly".to_owned())?;
            digits
                .checked_mul(10_u128.pow(u32::try_from(9 - fraction.len()).unwrap_or(0)))
                .ok_or_else(|| "is too large to represent exactly".to_owned())?
        };
        whole
            .checked_mul(WEIGHT_SCALE)
            .and_then(|units| units.checked_add(fraction))
            .map(Self)
            .ok_or_else(|| "is too large to represent exactly".to_owned())
    }
}

impl<'de> Deserialize<'de> for DecimalWeight {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct DecimalWeightVisitor;

        impl Visitor<'_> for DecimalWeightVisitor {
            type Value = DecimalWeight;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a non-negative integer or quoted decimal string")
            }

            fn visit_u64<E>(self, value: u64) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                DecimalWeight::parse(&value.to_string()).map_err(E::custom)
            }

            fn visit_i64<E>(self, _value: i64) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                Err(E::custom("must be non-negative"))
            }

            fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                DecimalWeight::parse(value).map_err(E::custom)
            }

            fn visit_string<E>(self, value: String) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                self.visit_str(&value)
            }

            fn visit_f64<E>(self, _value: f64) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                Err(E::custom(
                    "decimal weights must be quoted strings to preserve their exact value",
                ))
            }
        }

        deserializer.deserialize_any(DecimalWeightVisitor)
    }
}

#[derive(Clone, Copy)]
struct UsagePartition {
    cached_input: u128,
    direct_output: u128,
    reasoning: u128,
    unclassified: u128,
    uncached_input: u128,
}

impl UsagePartition {
    fn from_usage(usage: &TokenUsage) -> Self {
        let input = u128::from(usage.input_tokens);
        let output = u128::from(usage.output_tokens);
        let cached = u128::from(usage.cached_input_tokens.unwrap_or(0));
        let reasoning = u128::from(usage.reasoning_tokens.unwrap_or(0));

        // The documented host contract makes cached input a subset of input
        // and nested reasoning a subset of output. A malformed report that
        // exceeds either parent is treated as additive so reported usage is
        // never silently dropped.
        let (uncached_input, cached_is_nested) = if cached <= input {
            (input - cached, true)
        } else {
            (input, false)
        };
        let (direct_output, reasoning_is_nested) =
            if usage.reasoning_in_output == Some(true) && reasoning <= output {
                (output - reasoning, true)
            } else {
                (output, false)
            };
        let classified = input
            .saturating_add(output)
            .saturating_add(if cached_is_nested { 0 } else { cached })
            .saturating_add(if reasoning_is_nested { 0 } else { reasoning });

        Self {
            cached_input: cached,
            direct_output,
            reasoning,
            unclassified: u128::from(usage.total_tokens).saturating_sub(classified),
            uncached_input,
        }
    }

    const fn is_total_only(self) -> bool {
        self.uncached_input == 0
            && self.cached_input == 0
            && self.direct_output == 0
            && self.reasoning == 0
    }
}

fn rounded_cost(units: u128) -> u64 {
    u64::try_from(units.div_ceil(WEIGHT_SCALE)).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use super::{TokenWeights, reconcile_token_usage};
    use praxis_policy_core::extensions::TokenUsage;

    fn usage(input: u32, output: u32, total: u32) -> TokenUsage {
        TokenUsage {
            input_tokens: input,
            output_tokens: output,
            total_tokens: total,
            ..Default::default()
        }
    }

    #[test]
    fn omitted_children_inherit_their_parent_weights() -> Result<(), serde_json::Error> {
        let weights: TokenWeights = serde_json::from_value(serde_json::json!({
            "output": "2",
        }))?;
        let report = TokenUsage {
            output_tokens: 500,
            reasoning_in_output: Some(true),
            reasoning_tokens: Some(400),
            total_tokens: 600,
            ..usage(100, 0, 0)
        };
        assert_eq!(
            weights.weighted_cost(&report),
            1_100,
            "reasoning must inherit the configured output weight"
        );
        Ok(())
    }

    #[test]
    fn integers_and_quoted_decimals_are_exact_but_floats_are_rejected()
    -> Result<(), serde_json::Error> {
        let weights: TokenWeights = serde_json::from_value(serde_json::json!({
            "input": 1,
            "output": "0.1",
        }))?;
        assert_eq!(
            weights.weighted_cost(&usage(1, 29, 30)),
            4,
            "one input token plus 29 output tokens costs 1 + 2.9 budget units"
        );
        let float = serde_json::from_value::<TokenWeights>(serde_json::json!({"output": 1.5}));
        assert!(
            matches!(float, Err(ref error) if error.to_string().contains("must be quoted")),
            "unquoted decimal floats must explain how to preserve precision: {float:?}"
        );
        Ok(())
    }

    #[test]
    fn total_only_usage_uses_the_highest_effective_weight() -> Result<(), serde_json::Error> {
        let weights: TokenWeights = serde_json::from_value(serde_json::json!({
            "output": "2",
        }))?;
        assert_eq!(
            reconcile_token_usage(Some(&usage(0, 0, 100)), Some(weights)),
            Some(200),
            "a weighted total-only report must not receive the all-ones price"
        );
        Ok(())
    }

    #[test]
    fn all_one_weights_match_the_provider_total() -> Result<(), serde_json::Error> {
        let weights: TokenWeights = serde_json::from_value(serde_json::json!({}))?;
        let report = TokenUsage {
            cached_input_tokens: Some(40),
            input_tokens: 100,
            output_tokens: 60,
            reasoning_in_output: Some(true),
            reasoning_tokens: Some(20),
            total_tokens: 160,
        };
        assert_eq!(
            reconcile_token_usage(Some(&report), Some(weights)),
            Some(160),
            "all-one weights preserve the total for a valid nested report"
        );
        Ok(())
    }

    #[test]
    fn incomplete_usage_charges_its_remainder_at_the_input_weight() -> Result<(), serde_json::Error>
    {
        let weights: TokenWeights = serde_json::from_value(serde_json::json!({
            "input": 1,
            "output": 2,
        }))?;
        let partial = usage(1, 0, 1_000);
        let detailed = usage(1, 999, 1_000);
        assert_eq!(
            reconcile_token_usage(Some(&partial), Some(weights)),
            Some(1_000),
            "the unclassified remainder uses the input weight"
        );
        assert_eq!(
            reconcile_token_usage(Some(&detailed), Some(weights)),
            Some(1_999),
            "explicit output uses the configured output weight"
        );
        Ok(())
    }

    #[test]
    fn zero_cost_is_not_missing_usage() -> Result<(), serde_json::Error> {
        let weights: TokenWeights = serde_json::from_value(serde_json::json!({
            "input": "2",
            "cached_input": "0",
        }))?;
        let cached_only = TokenUsage {
            cached_input_tokens: Some(10),
            input_tokens: 10,
            total_tokens: 10,
            ..Default::default()
        };
        assert_eq!(
            reconcile_token_usage(Some(&cached_only), Some(weights)),
            Some(0),
            "real usage with a free cached-input weight is not missing usage"
        );
        assert_eq!(
            reconcile_token_usage(Some(&TokenUsage::default()), Some(weights)),
            Some(0),
            "a present all-zero weighted report is valid zero-cost usage"
        );
        Ok(())
    }

    #[test]
    fn malformed_nested_subcounts_do_not_drop_reported_usage() -> Result<(), serde_json::Error> {
        let weights: TokenWeights = serde_json::from_value(serde_json::json!({
            "input": 1,
            "cached_input": "0.5",
            "output": 2,
            "reasoning": 3,
        }))?;
        let report = TokenUsage {
            cached_input_tokens: Some(100),
            input_tokens: 20,
            output_tokens: 10,
            reasoning_in_output: Some(true),
            reasoning_tokens: Some(40),
            total_tokens: 0,
        };
        assert_eq!(
            weights.weighted_cost(&report),
            210,
            "subcounts larger than their claimed parent are treated as additive, not discarded"
        );
        Ok(())
    }
}
