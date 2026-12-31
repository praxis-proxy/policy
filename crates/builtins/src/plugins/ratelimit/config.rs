// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

use std::collections::BTreeMap;
use std::num::NonZeroU32;

use praxis_policy_apl_cmf::constants::{
    BAG_AGENT_PREFIX, BAG_ARGS_PREFIX, BAG_AUTHENTICATED, BAG_CALLER_WORKLOAD_PREFIX,
    BAG_CLAIM_PREFIX, BAG_CLIENT_PREFIX, BAG_CUSTOM_PREFIX, BAG_DELEGATED, BAG_DELEGATION_PREFIX,
    BAG_HTTP_AUTHORIZATION_PREFIX, BAG_HTTP_HOST, BAG_HTTP_PATH, BAG_HTTP_QUERY,
    BAG_HTTP_REQUEST_HEADERS_PREFIX, BAG_LLM_MODEL_ID, BAG_PERM_PREFIX, BAG_ROLE_PREFIX,
    BAG_TEAM_PREFIX,
};
use praxis_policy_core::ratelimit_hook::{
    HOOK_RATELIMIT_LLM_INPUT, HOOK_RATELIMIT_LLM_OUTPUT, HOOK_RATELIMIT_POST_IDENTITY,
    HOOK_RATELIMIT_PRE_IDENTITY,
};
use serde::Deserialize;

use super::weights::TokenWeights;

// -----------------------------------------------------------------------------
// Constants
// -----------------------------------------------------------------------------

/// Bag attributes that identity resolution writes, so none is present before
/// it runs. An entry ending in `.` matches every key under it.
const IDENTITY_DERIVED_ATTRIBUTES: &[&str] = &[
    "subject.",
    BAG_CLAIM_PREFIX,
    BAG_ROLE_PREFIX,
    BAG_PERM_PREFIX,
    BAG_TEAM_PREFIX,
    BAG_AUTHENTICATED,
    BAG_CLIENT_PREFIX,
    BAG_CALLER_WORKLOAD_PREFIX,
    BAG_DELEGATION_PREFIX,
    BAG_DELEGATED,
];

/// Bag attributes that llm input resolution writes, so none is present before
/// it runs. An entry ending in `.` matches every key under it.
const LLM_INPUT_DERIVED_ATTRIBUTES: &[&str] = &["llm.input.", BAG_LLM_MODEL_ID];

/// Bag attributes that exist only once the model has responded, under the
/// canonical name and its legacy alias. A binding resolves before the response,
/// so none is ever present. An entry ending in `.` matches every key under it.
const RESPONSE_DERIVED_ATTRIBUTES: &[&str] = &["llm.output.", "completion."];

/// The default `counter_capacity`, and the floor below which a counter keyed
/// on an unbounded attribute warns at load.
pub(super) const DEFAULT_COUNTER_CAPACITY: u64 = 10_000; // qualified counters

// Limitador adds the window to a u64 Unix timestamp in microseconds. Reserving
// half the range for the timestamp keeps that addition representable.
const MAX_WINDOW_SECONDS: u64 = 9_223_372_036_854; // half the u64 microsecond range

/// Ends the Limitador namespace of a `unit: tokens` instance. Limitador keys a
/// counter without the unit, so this keeps a token budget off the Redis counter
/// of a request budget with equal rules in the same namespace.
const TOKEN_NAMESPACE_SUFFIX: &str = "#tokens";

/// Bag attributes the caller picks freely, or a host commonly fills from
/// caller input, so a counter keyed on one can be reset by changing it. An
/// entry ending in `.` matches every key under it.
const CALLER_CONTROLLED_ATTRIBUTES: &[&str] = &[
    BAG_HTTP_REQUEST_HEADERS_PREFIX,
    BAG_HTTP_AUTHORIZATION_PREFIX,
    BAG_HTTP_QUERY,
    BAG_HTTP_PATH,
    BAG_HTTP_HOST,
    BAG_AGENT_PREFIX,
    BAG_ARGS_PREFIX,
    BAG_CUSTOM_PREFIX,
    "llm.input.",
    "meta.properties.",
    "provenance.",
    "request.",
];

// -----------------------------------------------------------------------------
// Stage
// -----------------------------------------------------------------------------

/// Where an instance runs, from its `hooks:`.
///
/// Both LLM rate-limit hooks share `Llm`: `unit:` decides whether the instance
/// counts requests or tokens, and the factory registers one or two handlers
/// for it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Stage {
    PreIdentity,
    PostIdentity,
    Llm,
}

impl Stage {
    /// The one dispatch stage `hooks` declares. Both LLM hooks map to the same
    /// stage; `unit:` decides whether they account for requests or tokens.
    pub(super) fn from_hooks(hooks: &[String]) -> Result<Self, String> {
        let mut stages = Vec::new();
        for hook in hooks {
            let stage = match hook.as_str() {
                HOOK_RATELIMIT_PRE_IDENTITY => Self::PreIdentity,
                HOOK_RATELIMIT_POST_IDENTITY => Self::PostIdentity,
                HOOK_RATELIMIT_LLM_INPUT | HOOK_RATELIMIT_LLM_OUTPUT => Self::Llm,
                other if other.starts_with("cmf.") => {
                    return Err(format!(
                        "hook `{other}` is not served by this kind; to key on model, \
                         declare `hooks: [{HOOK_RATELIMIT_LLM_INPUT}]`"
                    ));
                },
                other => {
                    return Err(format!(
                        "hook `{other}` is not served by this kind; declare only \
                         `hooks: [{HOOK_RATELIMIT_PRE_IDENTITY}]`, \
                         `hooks: [{HOOK_RATELIMIT_POST_IDENTITY}]`, \
                         `hooks: [{HOOK_RATELIMIT_LLM_INPUT}]` for request counting, or \
                         `hooks: [{HOOK_RATELIMIT_LLM_INPUT}, {HOOK_RATELIMIT_LLM_OUTPUT}]` for \
                         token counting, and list the plugin under `rate_limits:`"
                    ));
                },
            };
            if !stages.contains(&stage) {
                stages.push(stage);
            }
        }
        match stages.as_slice() {
            [stage] => Ok(*stage),
            [] => Err(format!(
                "no rate-limit hook is declared; set `hooks: [{HOOK_RATELIMIT_PRE_IDENTITY}]`, \
                 `hooks: [{HOOK_RATELIMIT_POST_IDENTITY}]`, \
                 `hooks: [{HOOK_RATELIMIT_LLM_INPUT}]` for request counting, or \
                 `hooks: [{HOOK_RATELIMIT_LLM_INPUT}, {HOOK_RATELIMIT_LLM_OUTPUT}]` for token \
                 counting"
            )),
            _ => Err(
                "multiple ratelimit hooks are declared, but an instance runs at one stage; \
                declare a second plugin for another stage"
                    .to_owned(),
            ),
        }
    }

    /// The primary hook this stage's handler registers on. `Llm` in request
    /// mode registers on the input hook; token mode registers on both.
    pub(super) const fn hook(self) -> &'static str {
        match self {
            Self::PreIdentity => HOOK_RATELIMIT_PRE_IDENTITY,
            Self::PostIdentity => HOOK_RATELIMIT_POST_IDENTITY,
            Self::Llm => HOOK_RATELIMIT_LLM_INPUT,
        }
    }
}

/// What a plugin charges a limit, from its `unit:`.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "lowercase")]
pub(super) enum AccountingUnit {
    /// One request per dispatch, the default.
    #[default]
    Requests,
    /// The completion's `total_tokens`, reported at `ratelimit.llm_output`.
    Tokens,
}

/// What an instance charges per dispatch, with `unit:` and its fallback
/// resolved together.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Accounting {
    /// One request.
    Requests,
    /// The completion's reconciled token cost, or this many when usage is absent.
    Tokens(TokenAccounting),
}

/// Token accounting settings resolved when the policy loads.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct TokenAccounting {
    pub(super) missing_usage_charge: NonZeroU32,
    pub(super) weights: Option<TokenWeights>,
}

/// Where the plugin dispatches, validated against `unit:`.
///
/// `hooks:` declares dispatch points only. `unit:` decides what the counter
/// charges, so adding or dropping an LLM hook cannot change the accounting
/// silently; the mismatch is rejected at load.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Mode {
    stage: Stage,
}

impl Mode {
    /// The only mode `hooks` and `unit:` can mean together.
    pub(super) fn select(hooks: &[String], unit: AccountingUnit) -> Result<Self, String> {
        let stage = Stage::from_hooks(hooks)?;
        let llm_input = hooks.iter().any(|hook| hook == HOOK_RATELIMIT_LLM_INPUT);
        let llm_output = hooks.iter().any(|hook| hook == HOOK_RATELIMIT_LLM_OUTPUT);

        if llm_output && !llm_input {
            return Err(format!(
                "`{HOOK_RATELIMIT_LLM_OUTPUT}` requires `{HOOK_RATELIMIT_LLM_INPUT}` and \
                 `unit: tokens`; declare both hooks with `unit: tokens`"
            ));
        }
        if unit == AccountingUnit::Requests && llm_output {
            return Err("both LLM hooks require `unit: tokens`".to_owned());
        }
        if unit == AccountingUnit::Tokens && !(llm_input && llm_output) {
            return Err(format!(
                "`unit: tokens` requires both `{HOOK_RATELIMIT_LLM_INPUT}` and \
                 `{HOOK_RATELIMIT_LLM_OUTPUT}`"
            ));
        }
        Ok(Self { stage })
    }

    /// The stage the plugin dispatches at.
    pub(super) const fn stage(self) -> Stage {
        self.stage
    }
}

/// Whether identity resolution writes `attribute`.
pub(super) fn is_identity_derived(attribute: &str) -> bool {
    matches_any(attribute, IDENTITY_DERIVED_ATTRIBUTES)
}

/// Whether llm input resolution writes `attribute`.
pub(super) fn is_llm_input_derived(attribute: &str) -> bool {
    matches_any(attribute, LLM_INPUT_DERIVED_ATTRIBUTES)
}

/// Whether the model's response writes `attribute`.
pub(super) fn is_response_derived(attribute: &str) -> bool {
    matches_any(attribute, RESPONSE_DERIVED_ATTRIBUTES)
}

/// Whether the caller chooses `attribute` freely.
pub(super) fn is_caller_controlled(attribute: &str) -> bool {
    matches_any(attribute, CALLER_CONTROLLED_ATTRIBUTES)
}

// -----------------------------------------------------------------------------
// Configuration
// -----------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RateLimitConfig {
    #[serde(default = "default_bindings")]
    pub bindings: BTreeMap<String, String>,
    #[serde(default = "default_counter_capacity")]
    pub counter_capacity: u64,
    pub limits: Vec<LimitConfig>,
    // Matching TokenUsage bounds prevents a few fallback reports from wrapping
    // Limitador's in-memory u64 counter.
    #[serde(default)]
    pub missing_usage_charge: Option<NonZeroU32>,
    pub namespace: String,
    #[serde(default)]
    pub on_store_error: OnStoreError,
    #[serde(default)]
    pub token_weights: Option<TokenWeights>,
    #[serde(default)]
    pub unit: AccountingUnit,
    #[serde(default)]
    pub storage: Storage,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
pub(super) enum OnStoreError {
    #[default]
    Deny,
    Allow,
}

#[derive(Clone, Copy, Debug, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Storage {
    #[default]
    Memory,
    Redis,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct LimitConfig {
    #[serde(default)]
    pub conditions: Vec<String>,
    pub max: u64,
    pub seconds: u64,
    #[serde(default)]
    pub variables: Vec<String>,
}

const fn default_counter_capacity() -> u64 {
    DEFAULT_COUNTER_CAPACITY
}

fn default_bindings() -> BTreeMap<String, String> {
    BTreeMap::from([
        ("subject_id".to_owned(), "subject.id".to_owned()),
        ("http_method".to_owned(), "http.method".to_owned()),
    ])
}

impl RateLimitConfig {
    pub(super) fn validate(&self) -> Result<(), String> {
        if self.on_store_error == OnStoreError::Allow && matches!(self.storage, Storage::Memory) {
            return Err("on_store_error: allow requires storage: redis".to_owned());
        }
        if self.namespace.trim().is_empty() {
            return Err("namespace must be non-empty".to_owned());
        }
        if matches!(self.storage, Storage::Redis) && self.namespace.contains('#') {
            return Err("a Redis namespace must not contain '#'".to_owned());
        }
        if self.counter_capacity == 0 {
            return Err("counter_capacity must be greater than zero".to_owned());
        }
        if self.bindings.is_empty() {
            return Err("at least one attribute binding is required".to_owned());
        }
        for (variable, attribute) in &self.bindings {
            let mut chars = variable.chars();
            let valid_start = chars
                .next()
                .is_some_and(|character| character == '_' || character.is_ascii_alphabetic());
            if variable == "limit"
                || !valid_start
                || !chars.all(|character| character == '_' || character.is_ascii_alphanumeric())
            {
                return Err(format!(
                    "binding '{variable}' must be a simple CEL variable other than 'limit'"
                ));
            }
            if attribute.trim().is_empty() {
                return Err(format!("binding '{variable}' must name a PPE attribute"));
            }
        }
        if self.limits.is_empty() {
            return Err("at least one limit is required".to_owned());
        }
        for (index, limit) in self.limits.iter().enumerate() {
            if limit.max == 0 || limit.seconds == 0 {
                return Err(format!(
                    "limits[{index}] max and seconds must be greater than zero"
                ));
            }
            if limit.seconds > MAX_WINDOW_SECONDS {
                return Err(format!(
                    "limits[{index}] seconds must be at most {MAX_WINDOW_SECONDS}"
                ));
            }
        }
        Ok(())
    }

    /// What the instance charges, with the token fallback resolved. A
    /// `unit: tokens` config needs the fallback, and a `unit: requests` config
    /// has no use for it.
    pub(super) fn accounting(&self) -> Result<Accounting, String> {
        match (self.unit, self.missing_usage_charge, self.token_weights) {
            (AccountingUnit::Tokens, Some(charge), weights) => {
                if let Some(weights) = weights {
                    weights.validate()?;
                }
                Ok(Accounting::Tokens(TokenAccounting {
                    missing_usage_charge: charge,
                    weights,
                }))
            },
            (AccountingUnit::Tokens, None, _) => {
                Err("`missing_usage_charge` is required when `unit: tokens`".to_owned())
            },
            (AccountingUnit::Requests, None, None) => Ok(Accounting::Requests),
            (AccountingUnit::Requests, Some(_), _) => {
                Err("`missing_usage_charge` requires `unit: tokens`".to_owned())
            },
            (AccountingUnit::Requests, None, Some(_)) => {
                Err("`token_weights` requires `unit: tokens`".to_owned())
            },
        }
    }

    /// The Limitador namespace: `namespace` for requests, and `namespace`
    /// with a `#tokens` suffix for tokens.
    pub(super) fn limiter_namespace(&self) -> String {
        match self.unit {
            AccountingUnit::Requests => self.namespace.clone(),
            AccountingUnit::Tokens => format!("{}{TOKEN_NAMESPACE_SUFFIX}", self.namespace),
        }
    }
}

// -----------------------------------------------------------------------------
// Private Utilities
// -----------------------------------------------------------------------------

fn matches_any(attribute: &str, entries: &[&str]) -> bool {
    entries.iter().any(|entry| {
        if entry.ends_with('.') {
            attribute.starts_with(entry)
        } else {
            attribute == *entry
        }
    })
}

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use std::num::NonZeroU32;

    use super::{
        Accounting, AccountingUnit, MAX_WINDOW_SECONDS, Mode, RateLimitConfig, Stage,
        is_caller_controlled, is_identity_derived, is_llm_input_derived,
    };

    #[test]
    fn validate_rejects_each_invalid_field() -> Result<(), serde_json::Error> {
        for (label, config, expected) in [
            (
                "blank namespace",
                serde_json::json!({"namespace": " ", "limits": [{"max": 1, "seconds": 1}]}),
                "namespace must be non-empty",
            ),
            (
                "zero capacity",
                serde_json::json!({
                    "namespace": "n",
                    "counter_capacity": 0,
                    "limits": [{"max": 1, "seconds": 1}],
                }),
                "counter_capacity must be greater than zero",
            ),
            (
                "empty bindings",
                serde_json::json!({
                    "namespace": "n",
                    "bindings": {},
                    "limits": [{"max": 1, "seconds": 1}],
                }),
                "at least one attribute binding is required",
            ),
            (
                "binding named limit",
                serde_json::json!({
                    "namespace": "n",
                    "bindings": {"limit": "subject.id"},
                    "limits": [{"max": 1, "seconds": 1}],
                }),
                "binding 'limit' must be a simple CEL variable",
            ),
            (
                "binding with a leading digit",
                serde_json::json!({
                    "namespace": "n",
                    "bindings": {"1user": "subject.id"},
                    "limits": [{"max": 1, "seconds": 1}],
                }),
                "binding '1user' must be a simple CEL variable",
            ),
            (
                "binding with a dot",
                serde_json::json!({
                    "namespace": "n",
                    "bindings": {"user.id": "subject.id"},
                    "limits": [{"max": 1, "seconds": 1}],
                }),
                "binding 'user.id' must be a simple CEL variable",
            ),
            (
                "binding with a blank attribute",
                serde_json::json!({
                    "namespace": "n",
                    "bindings": {"user": " "},
                    "limits": [{"max": 1, "seconds": 1}],
                }),
                "binding 'user' must name a PPE attribute",
            ),
            (
                "no limits",
                serde_json::json!({"namespace": "n", "limits": []}),
                "at least one limit is required",
            ),
            (
                "zero max",
                serde_json::json!({"namespace": "n", "limits": [{"max": 0, "seconds": 1}]}),
                "limits[0] max and seconds must be greater than zero",
            ),
            (
                "zero seconds",
                serde_json::json!({
                    "namespace": "n",
                    "limits": [{"max": 1, "seconds": 1}, {"max": 1, "seconds": 0}],
                }),
                "limits[1] max and seconds must be greater than zero",
            ),
            (
                "Redis namespace with '#'",
                serde_json::json!({
                    "namespace": "n#tokens",
                    "storage": "redis",
                    "limits": [{"max": 1, "seconds": 1}],
                }),
                "a Redis namespace must not contain '#'",
            ),
        ] {
            let config: RateLimitConfig = serde_json::from_value(config)?;
            let result = config.validate();
            assert!(
                matches!(&result, Err(error) if error.contains(expected)),
                "{label}: {result:?}"
            );
        }
        Ok(())
    }

    #[test]
    fn validate_accepts_the_default_bindings() -> Result<(), serde_json::Error> {
        let config: RateLimitConfig = serde_json::from_value(serde_json::json!({
            "namespace": "n",
            "limits": [{"max": 1, "seconds": 1}],
        }))?;
        assert_eq!(config.validate(), Ok(()), "a minimal config must validate");
        Ok(())
    }

    #[test]
    fn a_memory_namespace_may_contain_a_hash() -> Result<(), serde_json::Error> {
        let config: RateLimitConfig = serde_json::from_value(serde_json::json!({
            "namespace": "n#tokens",
            "limits": [{"max": 1, "seconds": 1}],
        }))?;
        assert_eq!(
            config.validate(),
            Ok(()),
            "memory counters are never shared, so '#' stays allowed"
        );
        Ok(())
    }

    #[test]
    fn token_counters_get_their_own_limiter_namespace() -> Result<(), serde_json::Error> {
        for (unit, expected) in [("requests", "tenant-a"), ("tokens", "tenant-a#tokens")] {
            let config: RateLimitConfig = serde_json::from_value(serde_json::json!({
                "namespace": "tenant-a",
                "unit": unit,
                "limits": [{"max": 1, "seconds": 1}],
            }))?;
            assert_eq!(
                config.limiter_namespace(),
                expected,
                "unit {unit} must select its own Limitador namespace"
            );
        }
        Ok(())
    }

    #[test]
    fn validate_bounds_windows_to_safe_expiry_range() -> Result<(), serde_json::Error> {
        for (seconds, accepted) in [
            (MAX_WINDOW_SECONDS, true),
            (MAX_WINDOW_SECONDS + 1, false),
            (u64::MAX, false),
        ] {
            let config: RateLimitConfig = serde_json::from_value(serde_json::json!({
                "namespace": "n",
                "limits": [{"max": 1, "seconds": seconds}],
            }))?;
            let result = config.validate();
            if accepted {
                assert_eq!(result, Ok(()), "{seconds} seconds must be accepted");
            } else {
                assert_eq!(
                    result,
                    Err(format!(
                        "limits[0] seconds must be at most {MAX_WINDOW_SECONDS}"
                    )),
                    "{seconds} seconds must be rejected"
                );
            }
        }
        Ok(())
    }

    #[test]
    fn a_single_rate_limit_hook_selects_the_stage() {
        for (hooks, expected) in [
            (vec!["ratelimit.pre_identity"], Stage::PreIdentity),
            (vec!["ratelimit.post_identity"], Stage::PostIdentity),
            (
                vec!["ratelimit.post_identity", "ratelimit.post_identity"],
                Stage::PostIdentity,
            ),
            (vec!["ratelimit.llm_input"], Stage::Llm),
            (vec!["ratelimit.llm_output"], Stage::Llm),
            (
                vec!["ratelimit.llm_input", "ratelimit.llm_output"],
                Stage::Llm,
            ),
            // test dedup
            (
                vec!["ratelimit.llm_input", "ratelimit.llm_input"],
                Stage::Llm,
            ),
        ] {
            let hooks: Vec<String> = hooks.into_iter().map(str::to_owned).collect();
            assert_eq!(
                Stage::from_hooks(&hooks),
                Ok(expected),
                "{hooks:?} must select {expected:?}"
            );
        }
    }

    #[test]
    fn accounting_fields_parse_from_the_config() -> Result<(), serde_json::Error> {
        let config: RateLimitConfig = serde_json::from_value(serde_json::json!({
            "namespace": "n",
            "limits": [{"max": 1, "seconds": 1}],
        }))?;
        assert_eq!(
            config.unit,
            AccountingUnit::Requests,
            "unit defaults to requests"
        );
        assert_eq!(
            config.missing_usage_charge, None,
            "a request-counting config needs no fallback"
        );

        let config: RateLimitConfig = serde_json::from_value(serde_json::json!({
            "namespace": "n",
            "unit": "tokens",
            "missing_usage_charge": 7,
            "limits": [{"max": 1, "seconds": 1}],
        }))?;
        assert_eq!(
            config.unit,
            AccountingUnit::Tokens,
            "explicit `unit: tokens` must select token accounting"
        );
        assert_eq!(
            config.missing_usage_charge,
            NonZeroU32::new(7),
            "deserialization must preserve the configured fallback of 7"
        );
        Ok(())
    }

    #[test]
    fn missing_usage_charge_accepts_the_token_usage_range() -> Result<(), serde_json::Error> {
        for charge in [1, u64::from(u32::MAX)] {
            let config: RateLimitConfig = serde_json::from_value(serde_json::json!({
                "namespace": "n",
                "unit": "tokens",
                "missing_usage_charge": charge,
                "limits": [{"max": 100, "seconds": 60}],
            }))?;
            assert_eq!(
                config
                    .missing_usage_charge
                    .map(|value| u64::from(value.get())),
                Some(charge),
                "the valid fallback of {charge} must be preserved"
            );
        }
        Ok(())
    }

    #[test]
    fn missing_usage_charge_rejects_values_outside_the_token_usage_range() {
        for charge in [
            0,
            u64::from(u32::MAX) + 1,
            9_223_372_036_854_775_809,
            u64::MAX,
        ] {
            let result = serde_json::from_value::<RateLimitConfig>(serde_json::json!({
                "namespace": "n",
                "unit": "tokens",
                "missing_usage_charge": charge,
                "limits": [{"max": 100, "seconds": 60}],
            }));
            assert!(
                matches!(&result, Err(error) if error.is_data()),
                "fallback {charge} outside 1..=u32::MAX must fail deserialization: {result:?}"
            );
        }
    }

    #[test]
    fn mode_selects_every_valid_combination() {
        for (hooks, unit, expected_stage) in [
            (
                &["ratelimit.pre_identity"][..],
                AccountingUnit::Requests,
                Stage::PreIdentity,
            ),
            (
                &["ratelimit.post_identity"][..],
                AccountingUnit::Requests,
                Stage::PostIdentity,
            ),
            (
                &["ratelimit.llm_input"][..],
                AccountingUnit::Requests,
                Stage::Llm,
            ),
            (
                &["ratelimit.llm_input", "ratelimit.llm_output"][..],
                AccountingUnit::Tokens,
                Stage::Llm,
            ),
        ] {
            let hooks: Vec<String> = hooks.iter().map(|hook| (*hook).to_owned()).collect();
            let mode = Mode::select(&hooks, unit);
            assert!(
                mode.is_ok(),
                "{hooks:?} with {unit:?} must select: {mode:?}"
            );
            let Ok(mode) = mode else { continue };
            assert_eq!(mode.stage(), expected_stage, "{hooks:?} stage");
        }
    }

    #[test]
    fn llm_input_alone_counts_requests() {
        let hooks = vec!["ratelimit.llm_input".to_owned()];
        let mode = Mode::select(&hooks, AccountingUnit::Requests);
        assert!(
            mode.is_ok(),
            "a single llm_input hook is the request-counting form: {mode:?}"
        );
        let Ok(mode) = mode else { return };
        assert_eq!(mode.stage(), Stage::Llm, "it runs at the LLM stage");
    }

    #[test]
    fn mode_rejects_each_inconsistent_combination() {
        for (label, hooks, unit, expected) in [
            (
                "both hooks with the default unit",
                &["ratelimit.llm_input", "ratelimit.llm_output"][..],
                AccountingUnit::Requests,
                "both LLM hooks require `unit: tokens`",
            ),
            (
                "tokens with one hook",
                &["ratelimit.llm_input"][..],
                AccountingUnit::Tokens,
                "`unit: tokens` requires both",
            ),
            (
                "tokens at pre-identity",
                &["ratelimit.pre_identity"][..],
                AccountingUnit::Tokens,
                "`unit: tokens` requires both",
            ),
            (
                "tokens at post-identity",
                &["ratelimit.post_identity"][..],
                AccountingUnit::Tokens,
                "`unit: tokens` requires both",
            ),
            (
                "output alone with tokens",
                &["ratelimit.llm_output"][..],
                AccountingUnit::Tokens,
                "`ratelimit.llm_output` requires `ratelimit.llm_input` and `unit: tokens`",
            ),
            (
                "output alone with requests",
                &["ratelimit.llm_output"][..],
                AccountingUnit::Requests,
                "`ratelimit.llm_output` requires `ratelimit.llm_input` and `unit: tokens`",
            ),
        ] {
            let hooks: Vec<String> = hooks.iter().map(|hook| (*hook).to_owned()).collect();
            let result = Mode::select(&hooks, unit);
            assert!(
                matches!(&result, Err(error) if error.contains(expected)),
                "{label}: {result:?}"
            );
        }
    }

    #[test]
    fn accounting_resolves_each_valid_pair() -> Result<(), serde_json::Error> {
        for raw in [
            serde_json::json!({"namespace": "n", "limits": [{"max": 1, "seconds": 1}]}),
            serde_json::json!({
                "namespace": "n",
                "unit": "tokens",
                "missing_usage_charge": 1,
                "limits": [{"max": 1, "seconds": 1}],
            }),
        ] {
            let config: RateLimitConfig = serde_json::from_value(raw)?;
            let accounting = config.accounting();
            assert!(
                matches!(
                    (config.unit, &accounting),
                    (AccountingUnit::Requests, Ok(Accounting::Requests))
                        | (AccountingUnit::Tokens, Ok(Accounting::Tokens(_)))
                ),
                "valid configuration must select matching accounting: {accounting:?}"
            );
            if let Ok(Accounting::Tokens(accounting)) = accounting {
                assert_eq!(
                    accounting.missing_usage_charge,
                    NonZeroU32::MIN,
                    "token accounting retains the configured missing-usage charge"
                );
                assert_eq!(
                    accounting.weights, None,
                    "token accounting has no weights until token_weights is configured"
                );
            }
        }
        Ok(())
    }

    #[test]
    fn accounting_rejects_each_mismatch() -> Result<(), serde_json::Error> {
        for (label, raw, expected) in [
            (
                "tokens without the fallback",
                serde_json::json!({
                    "namespace": "n",
                    "unit": "tokens",
                    "limits": [{"max": 1, "seconds": 1}],
                }),
                "`missing_usage_charge` is required when `unit: tokens`",
            ),
            (
                "requests with a fallback",
                serde_json::json!({
                    "namespace": "n",
                    "missing_usage_charge": 1,
                    "limits": [{"max": 1, "seconds": 1}],
                }),
                "`missing_usage_charge` requires `unit: tokens`",
            ),
            (
                "requests with token weights",
                serde_json::json!({
                    "namespace": "n",
                    "token_weights": {"output": "2"},
                    "limits": [{"max": 1, "seconds": 1}],
                }),
                "`token_weights` requires `unit: tokens`",
            ),
        ] {
            let config: RateLimitConfig = serde_json::from_value(raw)?;
            let result = config.accounting();
            assert!(
                matches!(&result, Err(error) if error.contains(expected)),
                "{label}: {result:?}"
            );
        }
        Ok(())
    }

    #[test]
    fn hooks_other_than_one_rate_limit_hook_are_rejected() {
        for (hooks, expected) in [
            (vec![], "no rate-limit hook is declared"),
            (
                vec!["ratelimit.pre_identity", "ratelimit.post_identity"],
                "an instance runs at one stage",
            ),
            (
                vec![
                    "ratelimit.llm_input",
                    "ratelimit.llm_output",
                    "ratelimit.pre_identity",
                ],
                "an instance runs at one stage",
            ),
            (
                vec!["http.request"],
                "hook `http.request` is not served by this kind",
            ),
            (
                vec!["ratelimit.post_identity", "identity.resolve"],
                "hook `identity.resolve` is not served by this kind",
            ),
            (
                vec!["cmf.llm_input"],
                "to key on model, declare `hooks: [ratelimit.llm_input]`",
            ),
            (
                vec!["cmf.llm_output"],
                "to key on model, declare `hooks: [ratelimit.llm_input]`",
            ),
        ] {
            let hooks: Vec<String> = hooks.into_iter().map(str::to_owned).collect();
            let result = Stage::from_hooks(&hooks);
            assert!(
                matches!(&result, Err(error) if error.contains(expected)),
                "{hooks:?}: {result:?}"
            );
        }
    }

    #[test]
    fn identity_derived_attributes_cover_every_identity_family() {
        for attribute in [
            "subject.id",
            "subject.roles",
            "claim.plan",
            "role.admin",
            "perm.read",
            "team.core",
            "authenticated",
            "client.client_id",
            "caller_workload.spiffe_id",
            "delegation.depth",
            "delegated",
        ] {
            assert!(
                is_identity_derived(attribute),
                "{attribute} is written by identity resolution"
            );
        }
        for attribute in [
            "http.method",
            "http.path",
            "http.client_address",
            "agent.session_id",
            "authenticated_at",
            "subjects.id",
        ] {
            assert!(
                !is_identity_derived(attribute),
                "{attribute} is present before identity resolution"
            );
        }
    }

    #[test]
    fn llm_input_derived_attributes_cover_every_llm_family() {
        for attribute in [
            "llm.model.id",
            "llm.input.max_tokens",
            "llm.input.temperature",
            "llm.input.tool_choice",
            "llm.input.stream",
        ] {
            assert!(
                is_llm_input_derived(attribute),
                "{attribute} is only present after LLM body parsing"
            );
        }
        for attribute in [
            "http.method",
            "http.path",
            "subject.id",
            "agent.session_id",
            "llm_model.id",
            "llm.output.tokens",
        ] {
            assert!(
                !is_llm_input_derived(attribute),
                "{attribute} is not an LLM-input-derived attribute"
            );
        }
    }

    #[test]
    fn caller_controlled_attributes_cover_every_caller_influenced_family() {
        for attribute in [
            "http.request_headers.x-user",
            "http.query",
            "http.path",
            "http.host",
            "agent.session_id",
            "agent.conversation_id",
            "args.repo",
            "custom.tenant.id",
            "llm.input.max_tokens",
            "meta.properties.owner",
            "provenance.message_id",
            "request.request_id",
            "request.trace_id",
        ] {
            assert!(
                is_caller_controlled(attribute),
                "{attribute} is chosen by the caller"
            );
        }
        for attribute in [
            "http.client_address",
            "http.method",
            "http.scheme",
            "subject.id",
            "http.paths",
            "http.hosts",
            "meta.entity_name",
            "requests.id",
        ] {
            assert!(
                !is_caller_controlled(attribute),
                "{attribute} is not a caller-chosen key"
            );
        }
    }
}
