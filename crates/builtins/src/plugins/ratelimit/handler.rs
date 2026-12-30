// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt::Display;
use std::num::NonZeroU32;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;
use std::time::Duration;

use limitador::errors::LimitadorError;
use limitador::limit::{Context, Expression, Limit, Namespace, Predicate};
use limitador::{CheckResult, RateLimiter};
use praxis_policy_apl_cmf::constants::{
    BAG_HTTP_CLIENT_ADDRESS, BAG_HTTP_METHOD, BAG_SUBJECT_ID, DETAIL_HTTP_HEADERS,
    DETAIL_HTTP_STATUS,
};
use praxis_policy_apl_cmf::{BagBuilder, capability_namespaces, known_read_capabilities};
use praxis_policy_core::CryptoError;
use praxis_policy_core::cmf::{CmfHook, MessagePayload};
use praxis_policy_core::context::PluginContext;
use praxis_policy_core::crypto::IntervalLog;
use praxis_policy_core::error::{PluginError, PluginViolation};
use praxis_policy_core::hooks::{Extensions, HookHandler, PluginResult};
use praxis_policy_core::http_hook::{HttpHook, HttpPayload};
use praxis_policy_core::plugin::{Plugin, PluginConfig};
use thiserror::Error;
use tokio::sync::Mutex;

#[cfg(feature = "experimental-ratelimit-redis")]
use super::config::OnStoreError;
use super::config::{
    Accounting, DEFAULT_COUNTER_CAPACITY, Mode, RateLimitConfig, Stage, Storage,
    is_caller_controlled, is_identity_derived, is_llm_input_derived, is_response_derived,
};

// -----------------------------------------------------------------------------
// Constants
// -----------------------------------------------------------------------------

/// The request exceeded a limit. HTTP 429, with `retry_after_seconds`,
/// `limit`, `remaining` and `window_seconds` in `details`, and
/// `X-RateLimit-Limit`, `X-RateLimit-Remaining` and `X-RateLimit-Reset`
/// under `http.headers`.
pub const CODE_EXCEEDED: &str = "ratelimit.exceeded";

/// The limiter could not check the request. HTTP 503.
pub const CODE_CHECK_FAILED: &str = "ratelimit.check_failed";

/// A limit binds `subject.id` and the request has no resolved subject. HTTP 401.
pub const CODE_NO_IDENTITY: &str = "ratelimit.no_identity";

/// A limit binds `http.method` and the request has none. HTTP 400.
pub const CODE_NO_HTTP_METHOD: &str = "ratelimit.no_http_method";

/// A limit binds an attribute the request lacks, or the plugin cannot read.
/// HTTP 400.
pub const CODE_MISSING_ATTRIBUTE: &str = "ratelimit.missing_attribute";

/// A limit binds an attribute whose value is not a string. HTTP 400.
pub const CODE_UNSUPPORTED_ATTRIBUTE: &str = "ratelimit.unsupported_attribute";

/// Details key: whole seconds until the limiting counter resets.
pub const DETAIL_RETRY_AFTER_SECONDS: &str = "retry_after_seconds";

/// Details key: the limiting counter's maximum per window.
pub const DETAIL_LIMIT: &str = "limit";

/// Details key: what the limiting counter has left in this window.
pub const DETAIL_REMAINING: &str = "remaining";

/// Details key: the limiting counter's window length in seconds.
pub const DETAIL_WINDOW_SECONDS: &str = "window_seconds";

const STATUS_TOO_MANY_REQUESTS: i64 = 429;

const STATUS_SERVICE_UNAVAILABLE: i64 = 503;

const STATUS_UNAUTHORIZED: i64 = 401;

const STATUS_BAD_REQUEST: i64 = 400;

/// Local-state key carrying the resolved counter context from the input check
/// to the output report.
const CONTEXT_KEY: &str = "ratelimit.context";

/// A failing Limitador, or a host that never sets a bound attribute, fails
/// every request, so each is logged at most once per interval with a count of
/// the ones held back.
const FAILURE_LOG_INTERVAL_SECS: u64 = 60; // 1 minute

#[cfg(feature = "experimental-ratelimit-redis")]
const REDIS_FALLBACK_TIMEOUT: Duration = Duration::from_secs(1);

pub(super) struct RateLimit {
    accounting_log: IntervalLog,
    bindings: BTreeMap<String, String>,
    check_failure_log: IntervalLog,
    config: PluginConfig,
    computed_rules: Vec<ComputedCounterRule>,
    crypto_failure_log: IntervalLog,
    limiter: Limiter,
    accounting: Accounting,
    missing_usage_log: IntervalLog,
    mode: Mode,
    limits: Vec<Limit>,
    namespace: Namespace,
    #[cfg(feature = "experimental-ratelimit-redis")]
    on_store_error: OnStoreError,
    #[cfg(feature = "experimental-ratelimit-redis")]
    store_bypass_log: IntervalLog,
    unbound_log: IntervalLog,
}

/// A rule with counter expressions that can fail to produce a key at runtime.
struct ComputedCounterRule {
    index: usize,
    variables: Vec<Expression>,
}

pub(super) enum Limiter {
    Memory {
        limiter: RateLimiter,
        lock: Mutex<()>,
    },
    #[cfg(feature = "experimental-ratelimit-redis")]
    Redis(limitador::AsyncRateLimiter),
}

#[derive(Debug, Error)]
enum CounterOperationError {
    #[cfg(feature = "experimental-ratelimit-redis")]
    #[error("rate-limit deadline expired before the Redis operation started")]
    DeadlineExpired,
    #[error(transparent)]
    Limitador(#[from] LimitadorError),
    #[error("Limitador condition evaluation panicked")]
    Panic,
    #[cfg(feature = "experimental-ratelimit-redis")]
    #[error("Redis counter store operation timed out")]
    StoreTimeout,
    #[cfg(feature = "experimental-ratelimit-redis")]
    #[error("check_persistent_ratelimit withheld")]
    Withheld,
}

impl Limiter {
    fn add_limit(&self, limit: Limit) -> bool {
        match self {
            Self::Memory { limiter, .. } => limiter.add_limit(limit),
            #[cfg(feature = "experimental-ratelimit-redis")]
            Self::Redis(limiter) => limiter.add_limit(limit),
        }
    }

    async fn check_and_update(
        &self,
        namespace: &Namespace,
        context: &Context<'_>,
        extensions: &Extensions,
    ) -> Result<CheckResult, CounterOperationError> {
        match (self, extensions) {
            (Self::Memory { limiter, lock }, _) => {
                // Limitador's in-memory check and update are separate operations. Serialize them
                // across this plugin instance so concurrent requests cannot exceed the limit.
                // The result owns its counters, so the lock is released before a denial is
                // built.
                let _guard = lock.lock().await;
                limiter
                    .check_rate_limited_and_update(namespace, context, 1)
                    .map_err(Into::into)
            },
            #[cfg(feature = "experimental-ratelimit-redis")]
            (Self::Redis(limiter), extensions) => {
                redis_operation(
                    extensions,
                    limiter.check_rate_limited_and_update(namespace, context, 1),
                )
                .await
            },
        }
    }

    async fn check(
        &self,
        namespace: &Namespace,
        context: &Context<'_>,
        extensions: &Extensions,
    ) -> Result<CheckResult, CounterOperationError> {
        match (self, extensions) {
            (Self::Memory { limiter, .. }, _) => catch_unwind(AssertUnwindSafe(|| {
                limiter.is_rate_limited(namespace, context, 1)
            }))
            .map_err(|_panic| CounterOperationError::Panic)?
            .map_err(Into::into),
            #[cfg(feature = "experimental-ratelimit-redis")]
            (Self::Redis(limiter), extensions) => {
                redis_operation(extensions, limiter.is_rate_limited(namespace, context, 1)).await
            },
        }
    }

    async fn update(
        &self,
        namespace: &Namespace,
        context: &Context<'_>,
        delta: u64,
        extensions: &Extensions,
    ) -> Result<(), CounterOperationError> {
        match (self, extensions) {
            (Self::Memory { limiter, .. }, _) => catch_unwind(AssertUnwindSafe(|| {
                limiter.update_counters(namespace, context, delta)
            }))
            .map_err(|_panic| CounterOperationError::Panic)?
            .map_err(Into::into),
            #[cfg(feature = "experimental-ratelimit-redis")]
            (Self::Redis(limiter), extensions) => {
                redis_operation(
                    extensions,
                    limiter.update_counters(namespace, context, delta),
                )
                .await
            },
        }
    }
}

impl RateLimit {
    pub(super) fn new(
        config: PluginConfig,
        mut typed: RateLimitConfig,
        limiter: Limiter,
    ) -> Result<Self, Box<PluginError>> {
        let name = config.name.as_str();
        let mode = Mode::select(&config.hooks, typed.unit)
            .map_err(|message| config_error(name, message))?;
        let accounting = typed
            .accounting()
            .map_err(|message| config_error(name, message))?;
        let namespace: Namespace = typed.limiter_namespace().into();
        let mut limits = Vec::with_capacity(typed.limits.len());
        let mut computed_rules = Vec::new();
        let mut referenced = BTreeSet::new();
        let mut counter_keys = BTreeSet::new();
        for (index, entry) in typed.limits.iter().enumerate() {
            let mut conditions = Vec::with_capacity(entry.conditions.len());
            let mut variables = Vec::with_capacity(entry.variables.len());
            for (source, is_condition) in entry
                .conditions
                .iter()
                .map(|source| (source, true))
                .chain(entry.variables.iter().map(|source| (source, false)))
            {
                // Limitador's parser, so validation sees the free names it will.
                let expression = Expression::parse(source).map_err(|error| {
                    config_error(name, format!("limits[{index}] invalid CEL: {error}"))
                })?;
                let mut names = expression.variables();
                names.sort_unstable();
                for variable in names {
                    if variable == "limit" {
                        if !is_condition {
                            return Err(config_error(
                                name,
                                format!(
                                    "limits[{index}] 'limit' is supported only in conditions, \
                                     not counter expressions"
                                ),
                            ));
                        }
                        continue;
                    }
                    if !typed.bindings.contains_key(&variable) {
                        return Err(config_error(
                            name,
                            format!("limits[{index}] references unbound CEL variable '{variable}'"),
                        ));
                    }
                    if !is_condition {
                        counter_keys.insert(variable.clone());
                    }
                    referenced.insert(variable);
                }
                if is_condition {
                    conditions.push(Predicate::try_from(source.as_str()).map_err(|error| {
                        config_error(name, format!("limits[{index}] invalid condition: {error}"))
                    })?);
                } else {
                    variables.push(expression);
                }
            }
            // A direct bound name is present in every checked context. CEL
            // expressions can still fail to resolve even when all bindings exist.
            let computed_variables: Vec<Expression> = variables
                .iter()
                .filter(|variable| !typed.bindings.contains_key(variable.source().trim()))
                .cloned()
                .collect();
            let limit = Limit::new(
                namespace.clone(),
                entry.max,
                entry.seconds,
                conditions,
                variables,
            );
            if !limiter.add_limit(limit.clone()) {
                return Err(config_error(
                    name,
                    format!("limits[{index}] duplicates an earlier limit"),
                ));
            }
            limits.push(limit);
            if !computed_variables.is_empty() {
                computed_rules.push(ComputedCounterRule {
                    index,
                    variables: computed_variables,
                });
            }
        }
        // An unreferenced binding is allowed but never resolved, so a request
        // lacking its attribute is not denied for it.
        typed
            .bindings
            .retain(|variable, _| referenced.contains(variable));
        check_stage_bindings(name, mode, &typed.bindings, &counter_keys)?;
        warn_on_unbounded_keys(
            name,
            typed.storage,
            typed.counter_capacity,
            &typed.bindings,
            &counter_keys,
        );

        Ok(Self {
            accounting_log: IntervalLog::new(FAILURE_LOG_INTERVAL_SECS),
            bindings: typed.bindings,
            check_failure_log: IntervalLog::new(FAILURE_LOG_INTERVAL_SECS),
            config,
            computed_rules,
            crypto_failure_log: IntervalLog::new(FAILURE_LOG_INTERVAL_SECS),
            limiter,
            accounting,
            missing_usage_log: IntervalLog::new(FAILURE_LOG_INTERVAL_SECS),
            mode,
            limits,
            namespace,
            #[cfg(feature = "experimental-ratelimit-redis")]
            on_store_error: typed.on_store_error,
            #[cfg(feature = "experimental-ratelimit-redis")]
            store_bypass_log: IntervalLog::new(FAILURE_LOG_INTERVAL_SECS),
            unbound_log: IntervalLog::new(FAILURE_LOG_INTERVAL_SECS),
        })
    }

    /// Whether each rule applies, as Limitador decides it, naming the rule
    /// whose condition fails to evaluate.
    fn matching_conditions(&self, context: &Context<'_>) -> Result<Vec<bool>, String> {
        self.limits
            .iter()
            .enumerate()
            .map(|(index, limit)| {
                limit
                    .applies(context)
                    .map_err(|error| format!("limits[{index}] condition failed: {error}"))
            })
            .collect()
    }

    /// Refuse a matching rule that cannot form every configured counter key.
    fn check_computed_counter_keys(
        &self,
        context: &Context<'_>,
        matching_conditions: &[bool],
    ) -> Result<(), String> {
        for rule in &self.computed_rules {
            let matches = matching_conditions
                .get(rule.index)
                .ok_or_else(|| format!("limits[{}] condition result is missing", rule.index))?;
            if !matches {
                continue;
            }
            for variable in &rule.variables {
                match variable.eval(context) {
                    Ok(Some(_)) => {},
                    Ok(None) => {
                        return Err(format!(
                            "limits[{}] counter expression '{}' resolved to no key",
                            rule.index,
                            variable.source()
                        ));
                    },
                    Err(error) => {
                        return Err(format!(
                            "limits[{}] counter expression '{}' failed: {error}",
                            rule.index,
                            variable.source()
                        ));
                    },
                }
            }
        }
        Ok(())
    }

    /// Deny a request lacking a bound attribute, telling the operator which
    /// binding failed and what would supply it at most once per interval.
    fn deny_unbound(&self, bag_has_it: bool, variable: &str, attribute: &str) -> PluginViolation {
        let (code, status, reason) = if bag_has_it {
            (
                CODE_UNSUPPORTED_ATTRIBUTE,
                STATUS_BAD_REQUEST,
                "a request attribute a rate limit requires is not a string",
            )
        } else {
            match attribute {
                BAG_SUBJECT_ID => (
                    CODE_NO_IDENTITY,
                    STATUS_UNAUTHORIZED,
                    "the request has no identity, which a rate limit requires",
                ),
                BAG_HTTP_METHOD => (
                    CODE_NO_HTTP_METHOD,
                    STATUS_BAD_REQUEST,
                    "the request has no HTTP method, which a rate limit requires",
                ),
                _ => (
                    CODE_MISSING_ATTRIBUTE,
                    STATUS_BAD_REQUEST,
                    "the request lacks an attribute a rate limit requires",
                ),
            }
        };
        if let Some(suppressed) = self.unbound_log.admit() {
            let granting = granting_capabilities(attribute);
            let declared = granting
                .iter()
                .any(|capability| self.config.capabilities.contains(*capability));
            let hint = if bag_has_it {
                "bind an attribute with a string value"
            } else if granting.is_empty() || declared {
                "the request did not carry it; check the host or the identity step that sets it"
            } else {
                "the plugin cannot read it; add a capability listed in `grant` to its \
                 `capabilities:`"
            };
            tracing::warn!(
                plugin = %self.config.name,
                code,
                binding = variable,
                attribute,
                grant = ?granting,
                hint,
                suppressed,
                interval_seconds = FAILURE_LOG_INTERVAL_SECS,
                "ratelimit: a bound attribute is unavailable, so the request is denied; repeats \
                 are counted in `suppressed` and logged once per interval",
            );
        }
        with_status(PluginViolation::new(code, reason), status)
    }

    /// Deny a request whose rate limit could not be checked, logging the
    /// cause at most once per interval.
    fn deny_check_failed(&self, cause: &dyn Display) -> PluginViolation {
        if let Some(suppressed) = self.check_failure_log.admit() {
            tracing::error!(
                plugin = %self.config.name,
                error = %cause,
                suppressed,
                interval_seconds = FAILURE_LOG_INTERVAL_SECS,
                "ratelimit: rate limit check failed, so the request is denied; repeats are \
                 counted in `suppressed` and logged once per interval",
            );
        }
        check_failed_denial()
    }

    fn deny_crypto_failed(&self, error: &CryptoError) -> PluginViolation {
        if let Some(suppressed) = self.crypto_failure_log.admit() {
            tracing::error!(
                alarm = "policy_crypto_failure",
                op = "attribute_bag",
                plugin = %self.config.name,
                %error,
                suppressed,
                interval_seconds = FAILURE_LOG_INTERVAL_SECS,
                "ratelimit: attribute bag hashing failed, so the request is denied; repeats are \
                 counted in `suppressed` and logged once per interval",
            );
        }
        check_failed_denial()
    }

    /// Deny an over-limit request with the client-safe view of its most
    /// restrictive counter, keeping the limit's identity in the log.
    fn deny_exceeded(&self, result: &mut CheckResult) -> PluginViolation {
        let details = exceeded_details(result);
        tracing::debug!(
            plugin = %self.config.name,
            namespace = self.namespace.as_ref(),
            limit_name = result.limit_name.as_deref(),
            "ratelimit: request exceeded a limit",
        );
        PluginViolation::new(CODE_EXCEEDED, "request rate limit exceeded")
            .with_details(details)
            .with_proto_error_code(STATUS_TOO_MANY_REQUESTS)
    }

    /// Resolve every bound attribute into
    /// the flat variable map Limitador's context is built from.
    fn resolve_values(
        &self,
        extensions: &Extensions,
    ) -> Result<HashMap<String, String>, Box<PluginViolation>> {
        // Limitador's Context takes only flat string variables, so each CEL
        // name is bound to one bag attribute.
        let bag = match BagBuilder::new().with_extensions(extensions) {
            Ok(builder) => builder.build(),
            Err(error) => {
                return Err(Box::new(self.deny_crypto_failed(&error)));
            },
        };
        let mut values = HashMap::with_capacity(self.bindings.len());
        for (variable, attribute) in &self.bindings {
            let Some(value) = bag.get_string(attribute) else {
                return Err(Box::new(self.deny_unbound(
                    bag.contains(attribute),
                    variable,
                    attribute,
                )));
            };
            // HTTP methods are case-sensitive, but limits are written in the
            // canonical uppercase form, and a lowercase method must not skip them.
            let value = if attribute == BAG_HTTP_METHOD {
                value.to_ascii_uppercase()
            } else {
                value.to_owned()
            };
            values.insert(variable.clone(), value);
        }
        Ok(values)
    }

    /// Evaluate every condition and computed counter key against `values`,
    /// and build the Limitador context from them.
    fn check_context(
        &self,
        values: HashMap<String, String>,
    ) -> Result<Context<'_>, Box<PluginViolation>> {
        let context: Context<'_> = values.into();
        let matching_conditions = match self.matching_conditions(&context) {
            Ok(matched) => matched,
            Err(error) => return Err(Box::new(self.deny_check_failed(&error))),
        };
        // Limitador treats a missing key inside a counter expression as no
        // counter, even when the rule's conditions match. Deny before any
        // counter changes, including when another matching rule has a key.
        if let Err(error) = self.check_computed_counter_keys(&context, &matching_conditions) {
            return Err(Box::new(self.deny_check_failed(&error)));
        }
        Ok(context)
    }

    /// Where the instance dispatches and what it counts.
    pub(super) const fn mode(&self) -> Mode {
        self.mode
    }

    /// What the instance charges, with the token fallback resolved.
    pub(super) const fn accounting(&self) -> Accounting {
        self.accounting
    }

    /// Log a charge that could not be applied, with the tokens it left
    /// uncharged when known, at most once per interval.
    fn accounting_error(&self, cause: &dyn Display, uncharged_tokens: Option<u64>) {
        if let Some(suppressed) = self.accounting_log.admit() {
            tracing::error!(
                plugin = %self.config.name,
                namespace = self.namespace.as_ref(),
                cause = %cause,
                uncharged_tokens,
                suppressed,
                interval_seconds = FAILURE_LOG_INTERVAL_SECS,
                "ratelimit accounting error; repeats are counted in `suppressed` and logged once \
                 per interval",
            );
        }
    }

    fn check_violation(
        &self,
        checked: Result<CheckResult, CounterOperationError>,
    ) -> Option<PluginViolation> {
        match checked {
            Ok(mut result) if result.limited => Some(self.deny_exceeded(&mut result)),
            Ok(_) => None,
            Err(error) => {
                #[cfg(feature = "experimental-ratelimit-redis")]
                if self.on_store_error == OnStoreError::Allow
                    && let Some(reason) = redis_outage_reason(&error)
                {
                    if let Some(suppressed) = self.store_bypass_log.admit() {
                        let operation = match self.accounting {
                            Accounting::Requests => "request_check",
                            Accounting::Tokens(_) => "token_check",
                        };
                        tracing::warn!(
                            plugin = %self.config.name,
                            operation,
                            reason,
                            decision = "fail_open",
                            suppressed,
                            interval_seconds = FAILURE_LOG_INTERVAL_SECS,
                            "ratelimit: counter store check unavailable; request admitted",
                        );
                    }
                    return None;
                }
                Some(self.deny_check_failed(&error))
            },
        }
    }

    async fn internal_handle(&self, extensions: &Extensions) -> Result<(), PluginViolation> {
        let context = self
            .resolve_values(extensions)
            .and_then(|values| self.check_context(values))
            .map_err(|violation| *violation)?;
        let checked = self
            .limiter
            .check_and_update(&self.namespace, &context, extensions)
            .await;
        self.check_violation(checked).map_or(Ok(()), Err)
    }
}

impl Plugin for RateLimit {
    fn config(&self) -> &PluginConfig {
        &self.config
    }
}

impl HookHandler<HttpHook> for RateLimit {
    async fn handle(
        &self,
        _payload: &HttpPayload,
        extensions: &Extensions,
        _ctx: &mut PluginContext,
    ) -> PluginResult<HttpPayload> {
        self.internal_handle(extensions)
            .await
            .map_or_else(PluginResult::deny, |()| PluginResult::allow())
    }
}

impl HookHandler<CmfHook> for RateLimit {
    async fn handle(
        &self,
        _payload: &MessagePayload,
        extensions: &Extensions,
        _ctx: &mut PluginContext,
    ) -> PluginResult<MessagePayload> {
        self.internal_handle(extensions)
            .await
            .map_or_else(PluginResult::deny, |()| PluginResult::allow())
    }
}

/// Token mode, at `ratelimit.llm_input`: refuses a request whose budget is
/// exhausted and hands the resolved counter context to the report handler.
pub(super) struct CheckHandler {
    core: Arc<RateLimit>,
}

impl CheckHandler {
    pub(super) const fn new(core: Arc<RateLimit>) -> Self {
        Self { core }
    }
}

impl Plugin for CheckHandler {
    fn config(&self) -> &PluginConfig {
        self.core.config()
    }
}

impl HookHandler<CmfHook> for CheckHandler {
    async fn handle(
        &self,
        _payload: &MessagePayload,
        extensions: &Extensions,
        ctx: &mut PluginContext,
    ) -> PluginResult<MessagePayload> {
        let core = &self.core;
        let values = match core.resolve_values(extensions) {
            Ok(values) => values,
            Err(violation) => return PluginResult::deny(*violation),
        };
        let stored = serde_json::Value::Object(
            values
                .iter()
                .map(|(name, value)| (name.clone(), serde_json::Value::String(value.clone())))
                .collect(),
        );
        let context = match core.check_context(values) {
            Ok(context) => context,
            Err(violation) => return PluginResult::deny(*violation),
        };
        // A read-only test: the charge happens at `ratelimit.llm_output`.
        let checked = core
            .limiter
            .check(&core.namespace, &context, extensions)
            .await;
        if let Some(violation) = core.check_violation(checked) {
            return PluginResult::deny(violation);
        }

        ctx.set_local(CONTEXT_KEY, stored);
        PluginResult::allow()
    }
}

/// Token mode, at `ratelimit.llm_output`: charges the completion's tokens to
/// the counters the check resolved. It always allows, because the model has
/// already run and a denial would not undo its cost.
pub(super) struct ReportHandler {
    core: Arc<RateLimit>,
    missing_usage_charge: NonZeroU32,
}

impl ReportHandler {
    pub(super) const fn new(core: Arc<RateLimit>, missing_usage_charge: NonZeroU32) -> Self {
        Self {
            core,
            missing_usage_charge,
        }
    }

    /// The tokens to charge: the completion's total, or the configured
    /// fallback when usage is absent or zero.
    fn delta(&self, extensions: &Extensions) -> u64 {
        let reported = extensions
            .completion
            .as_ref()
            .and_then(|completion| completion.tokens.as_ref())
            .map(|tokens| u64::from(tokens.total_tokens))
            .filter(|total| *total > 0);
        reported.unwrap_or_else(|| {
            let charge = u64::from(self.missing_usage_charge.get());
            if let Some(suppressed) = self.core.missing_usage_log.admit() {
                tracing::warn!(
                    plugin = %self.core.config.name,
                    missing_usage_charge = charge,
                    suppressed,
                    interval_seconds = FAILURE_LOG_INTERVAL_SECS,
                    "ratelimit: the completion reported no token usage, so `missing_usage_charge` \
                     is charged instead; repeats are counted in `suppressed` and logged once per \
                     interval",
                );
            }
            charge
        })
    }
}

impl Plugin for ReportHandler {
    fn config(&self) -> &PluginConfig {
        self.core.config()
    }
}

impl HookHandler<CmfHook> for ReportHandler {
    async fn handle(
        &self,
        _payload: &MessagePayload,
        extensions: &Extensions,
        ctx: &mut PluginContext,
    ) -> PluginResult<MessagePayload> {
        let core = &self.core;
        // Taking the context first means a repeated dispatch finds none and
        // cannot charge twice.
        let Some(stored) = ctx.local_state.remove(CONTEXT_KEY) else {
            core.accounting_error(&"no counter context from the input check", None);
            return PluginResult::allow();
        };
        let values = match serde_json::from_value::<HashMap<String, String>>(stored) {
            Ok(values) => values,
            Err(error) => {
                core.accounting_error(
                    &format!("stored counter context is malformed: {error}"),
                    None,
                );
                return PluginResult::allow();
            },
        };
        let context: Context<'_> = values.into();
        let delta = self.delta(extensions);
        if let Err(error) = core
            .limiter
            .update(&core.namespace, &context, delta, extensions)
            .await
        {
            core.accounting_error(&error, Some(delta));
        }
        PluginResult::allow()
    }
}

// -----------------------------------------------------------------------------
// Private Utilities
// -----------------------------------------------------------------------------

#[cfg(feature = "experimental-ratelimit-redis")]
async fn redis_operation<T>(
    extensions: &Extensions,
    operation: impl Future<Output = Result<T, LimitadorError>>,
) -> Result<T, CounterOperationError> {
    use praxis_policy_core::host::HostServices as _;

    if !extensions.check_persistent_ratelimit {
        return Err(CounterOperationError::Withheld);
    }
    let remaining = extensions
        .remaining_invocation_time()
        .unwrap_or(REDIS_FALLBACK_TIMEOUT);
    if remaining.is_zero() {
        return Err(CounterOperationError::DeadlineExpired);
    }
    Ok(tokio::time::timeout(remaining, operation)
        .await
        .map_err(|_elapsed| CounterOperationError::StoreTimeout)??)
}

#[cfg(feature = "experimental-ratelimit-redis")]
fn redis_outage_reason(error: &CounterOperationError) -> Option<&'static str> {
    match error {
        CounterOperationError::StoreTimeout => Some("timeout"),
        CounterOperationError::Limitador(LimitadorError::StorageError(error)) => {
            let source = std::error::Error::source(error)?;
            if let Some(redis_error) = source.downcast_ref::<redis::RedisError>() {
                return redis_client_outage_reason(redis_error);
            }

            if !error.is_transient() {
                return None;
            }

            match source.downcast_ref::<std::io::Error>() {
                Some(io_error) => redis_io_outage_reason(io_error.kind()),
                None => Some("transient_store"),
            }
        },
        _ => None,
    }
}

#[cfg(feature = "experimental-ratelimit-redis")]
fn redis_client_outage_reason(error: &redis::RedisError) -> Option<&'static str> {
    use redis::{ErrorKind, ServerErrorKind};

    // Limitador includes redirections and missing Unix sockets in its transient flag.
    match error.kind() {
        ErrorKind::Server(ServerErrorKind::BusyLoading) => Some("store_loading"),
        ErrorKind::Server(
            ServerErrorKind::ClusterDown | ServerErrorKind::MasterDown | ServerErrorKind::TryAgain,
        )
        | ErrorKind::ClusterConnectionNotFound => Some("transient_store"),
        ErrorKind::Io => {
            let source = std::error::Error::source(error)?;
            // redis-rs exposes its shared error wrapper as the source.
            let source = source
                .downcast_ref::<Arc<dyn std::error::Error + Send + Sync>>()
                .map_or(source, |shared| shared.as_ref());
            redis_io_outage_reason(source.downcast_ref::<std::io::Error>()?.kind())
        },
        _ => None,
    }
}

#[cfg(feature = "experimental-ratelimit-redis")]
fn redis_io_outage_reason(kind: std::io::ErrorKind) -> Option<&'static str> {
    use std::io::ErrorKind;

    match kind {
        ErrorKind::HostUnreachable | ErrorKind::NetworkDown | ErrorKind::NetworkUnreachable => {
            Some("store_unreachable")
        },
        ErrorKind::BrokenPipe
        | ErrorKind::ConnectionAborted
        | ErrorKind::ConnectionRefused
        | ErrorKind::ConnectionReset
        | ErrorKind::NotConnected
        | ErrorKind::TimedOut
        | ErrorKind::UnexpectedEof
        | ErrorKind::WouldBlock => Some("transient_store"),
        _ => None,
    }
}

fn check_failed_denial() -> PluginViolation {
    with_status(
        PluginViolation::new(CODE_CHECK_FAILED, "request rate limit check failed"),
        STATUS_SERVICE_UNAVAILABLE,
    )
}

fn with_status(violation: PluginViolation, status: i64) -> PluginViolation {
    violation
        .with_details(HashMap::from([(
            DETAIL_HTTP_STATUS.to_owned(),
            serde_json::json!(status),
        )]))
        .with_proto_error_code(status)
}

/// The client-safe `details` of a 429, all describing the counter a client
/// waits longest on: least remaining, then latest reset, so
/// `retry_after_seconds` is when every exhausted counter allows again.
///
/// The `http.headers` are Limitador's draft-03 `X-RateLimit-*` set, forwarded
/// as built. Limitador picks the counter with a stable sort on remaining
/// alone, so ordering by latest reset first makes its pick the same counter
/// as the other fields. It omits `X-RateLimit-Reset` for a counter without a
/// TTL rather than inventing one.
fn exceeded_details(result: &mut CheckResult) -> HashMap<String, serde_json::Value> {
    result
        .counters
        .sort_by_key(|counter| Reverse(counter.expires_in().unwrap_or_else(|| counter.window())));
    let headers = result.response_header();
    let mut details = HashMap::from([(
        DETAIL_HTTP_STATUS.to_owned(),
        serde_json::json!(STATUS_TOO_MANY_REQUESTS),
    )]);
    let Some(counter) = result.counters.first() else {
        return details;
    };
    let window = counter.limit().seconds();
    let remaining = counter.remaining().unwrap_or_else(|| counter.max_value());
    let retry_after = counter
        .expires_in()
        .map_or(window, ceil_seconds)
        .clamp(1, window.max(1));
    details.extend([
        (
            DETAIL_RETRY_AFTER_SECONDS.to_owned(),
            serde_json::json!(retry_after),
        ),
        (
            DETAIL_LIMIT.to_owned(),
            serde_json::json!(counter.max_value()),
        ),
        (DETAIL_REMAINING.to_owned(), serde_json::json!(remaining)),
        (DETAIL_WINDOW_SECONDS.to_owned(), serde_json::json!(window)),
        (DETAIL_HTTP_HEADERS.to_owned(), serde_json::json!(headers)),
    ]);
    details
}

fn ceil_seconds(duration: Duration) -> u64 {
    duration
        .as_secs()
        .saturating_add(u64::from(duration.subsec_nanos() > 0))
}

/// The read capabilities that expose `attribute` in the bag.
fn granting_capabilities(attribute: &str) -> Vec<&'static str> {
    known_read_capabilities()
        .filter(|capability| {
            capability_namespaces(capability).iter().any(|prefix| {
                if prefix.ends_with('.') {
                    attribute.starts_with(prefix)
                } else {
                    attribute == *prefix
                }
            })
        })
        .collect()
}

/// Warn when a counter keyed on a value with no natural bound shares a small
/// in-memory store, where a full store resets counters, or grows a Redis index
/// that retains keys after the counters expire.
fn warn_on_unbounded_keys(
    name: &str,
    storage: Storage,
    capacity: u64,
    bindings: &BTreeMap<String, String>,
    counter_keys: &BTreeSet<String>,
) {
    if matches!(storage, Storage::Memory) && capacity >= DEFAULT_COUNTER_CAPACITY {
        return;
    }
    for (variable, attribute) in bindings {
        if !counter_keys.contains(variable)
            || (attribute != BAG_HTTP_CLIENT_ADDRESS && !is_caller_controlled(attribute))
        {
            continue;
        }
        match storage {
            Storage::Memory => tracing::warn!(
                plugin = name,
                binding = %variable,
                attribute = %attribute,
                counter_capacity = capacity,
                recommended = DEFAULT_COUNTER_CAPACITY,
                "ratelimit: a counter is keyed on an unbounded attribute but `counter_capacity` is \
                 small; once the store is full, a new key evicts a counter or is kept out, and \
                 that counter restarts at zero, so raise `counter_capacity`",
            ),
            Storage::Redis => tracing::warn!(
                plugin = name,
                binding = %variable,
                attribute = %attribute,
                "ratelimit: Redis retains counter keys in the per-limit index after counters \
                 expire; each distinct key can grow the index",
            ),
        }
    }
}

/// Refuse a binding the stage cannot read, and a pre-identity counter a caller
/// could reset by changing a value it controls.
fn check_stage_bindings(
    name: &str,
    mode: Mode,
    bindings: &BTreeMap<String, String>,
    counter_keys: &BTreeSet<String>,
) -> Result<(), Box<PluginError>> {
    let stage = mode.stage();
    for (variable, attribute) in bindings {
        if is_response_derived(attribute) {
            return Err(config_error(
                name,
                format!(
                    "binding '{variable}' reads `{attribute}`, which is only present after the \
                     model responds; bindings resolve at `{}`, before the response. Bind an \
                     input-time attribute instead",
                    stage.hook()
                ),
            ));
        }

        if stage == Stage::PreIdentity && is_identity_derived(attribute) {
            return Err(config_error(
                name,
                format!(
                    "binding '{variable}' reads `{attribute}`, which identity resolution sets, \
                     so it is never present at `{}`; declare `hooks: [{}]` or bind an \
                     attribute present before identity, such as `http.client_address`",
                    Stage::PreIdentity.hook(),
                    Stage::PostIdentity.hook(),
                ),
            ));
        }

        if stage != Stage::Llm && is_llm_input_derived(attribute) {
            return Err(config_error(
                name,
                format!(
                    "binding '{variable}' reads `{attribute}`, which llm input resolution sets, \
                     so it is never present at `{}` or `{}`; declare `hooks: [{}]`",
                    Stage::PreIdentity.hook(),
                    Stage::PostIdentity.hook(),
                    Stage::Llm.hook(),
                ),
            ));
        }

        if !counter_keys.contains(variable) || !is_caller_controlled(attribute) {
            continue;
        }
        if stage == Stage::PreIdentity {
            return Err(config_error(
                name,
                format!(
                    "binding '{variable}' keys a counter on `{attribute}`, which the caller \
                     chooses, so at `{}` a caller resets its counter by changing it; key the \
                     counter on `http.client_address`, or use the binding only in `conditions`",
                    Stage::PreIdentity.hook(),
                ),
            ));
        }
        tracing::warn!(
            plugin = name,
            binding = %variable,
            attribute = %attribute,
            "ratelimit: a counter is keyed on a caller-chosen attribute, so a caller can \
             start a fresh counter by changing it; prefer `subject.id`",
        );
    }
    Ok(())
}

pub(super) fn config_error(name: &str, message: impl Display) -> Box<PluginError> {
    PluginError::Config {
        message: format!("plugin '{name}': {message}"),
    }
    .boxed()
}

#[cfg(test)]
#[allow(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unwrap_used,
    reason = "tests"
)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use praxis_policy_core::plugin::PluginConfig;

    use super::check_stage_bindings;
    use crate::plugins::ratelimit::RateLimitFactory;
    use crate::plugins::ratelimit::config::{AccountingUnit, Mode};
    use praxis_policy_core::factory::PluginFactory as _;

    use std::time::Duration;

    use limitador::CheckResult;
    use limitador::counter::Counter;
    use limitador::limit::{Context, Limit};
    use praxis_policy_apl_cmf::constants::DETAIL_HTTP_HEADERS;

    use super::{DETAIL_LIMIT, DETAIL_REMAINING, DETAIL_RETRY_AFTER_SECONDS, exceeded_details};

    fn exhausted(max: u64, seconds: u64, expires_in: Option<Duration>) -> Counter {
        counter(max, seconds, 0, expires_in)
    }

    fn counter(max: u64, seconds: u64, remaining: u64, expires_in: Option<Duration>) -> Counter {
        let limit = Limit::new("unit", max, seconds, Vec::new(), Vec::new());
        let mut counter = Counter::new(limit, &Context::default())
            .expect("a limit without variables resolves")
            .expect("a limit without variables has a counter");
        counter.set_remaining(remaining);
        if let Some(duration) = expires_in {
            counter.set_expires_in(duration);
        }
        counter
    }

    fn limited(counters: Vec<Counter>) -> CheckResult {
        CheckResult {
            limited: true,
            counters,
            limit_name: None,
        }
    }

    #[test]
    fn a_denial_with_a_ttl_carries_all_three_headers() {
        let details = exceeded_details(&mut limited(vec![exhausted(
            10,
            60,
            Some(Duration::from_millis(42_500)),
        )]));

        assert_eq!(
            details[DETAIL_HTTP_HEADERS],
            serde_json::json!({
                "X-RateLimit-Limit": "10, 10;w=60",
                "X-RateLimit-Remaining": "0",
                "X-RateLimit-Reset": "42",
            }),
            "the reset is the counter's expiry, not its 60-second window"
        );
        assert_eq!(
            details[DETAIL_RETRY_AFTER_SECONDS],
            serde_json::json!(43),
            "`Retry-After` still rounds the expiry up"
        );
    }

    #[test]
    fn a_denial_without_a_ttl_omits_the_reset_header() {
        let details = exceeded_details(&mut limited(vec![exhausted(10, 60, None)]));

        assert_eq!(
            details[DETAIL_HTTP_HEADERS],
            serde_json::json!({
                "X-RateLimit-Limit": "10, 10;w=60",
                "X-RateLimit-Remaining": "0",
            }),
            "a counter with no TTL has no reset, and none is invented"
        );
        assert_eq!(details[DETAIL_LIMIT], serde_json::json!(10));
        assert_eq!(details[DETAIL_REMAINING], serde_json::json!(0));
        assert_eq!(
            details[DETAIL_RETRY_AFTER_SECONDS],
            serde_json::json!(60),
            "`Retry-After` keeps its window fallback"
        );
    }

    #[test]
    fn tied_counters_report_the_one_that_resets_last() {
        let details = exceeded_details(&mut limited(vec![
            exhausted(5, 1, Some(Duration::from_millis(400))),
            exhausted(1, 3600, Some(Duration::from_secs(1800))),
        ]));

        assert_eq!(
            details[DETAIL_HTTP_HEADERS]["X-RateLimit-Reset"],
            serde_json::json!("1800"),
            "the headers and `Retry-After` describe the same counter: {details:?}"
        );
        assert_eq!(details[DETAIL_RETRY_AFTER_SECONDS], serde_json::json!(1800));
        assert_eq!(details[DETAIL_LIMIT], serde_json::json!(1));
    }

    /// Guards the dependence on Limitador sorting by remaining: the counter
    /// with budget left resets last, so the latest-reset ordering alone
    /// would report it.
    #[test]
    fn an_exhausted_counter_wins_over_a_later_reset_with_budget_left() {
        let short = || exhausted(5, 60, Some(Duration::from_millis(42_500)));
        let long = || counter(100, 3600, 99, Some(Duration::from_secs(1800)));

        for counters in [vec![short(), long()], vec![long(), short()]] {
            let details = exceeded_details(&mut limited(counters));

            assert_eq!(
                details[DETAIL_HTTP_HEADERS],
                serde_json::json!({
                    "X-RateLimit-Limit": "5, 5;w=60, 100;w=3600",
                    "X-RateLimit-Remaining": "0",
                    "X-RateLimit-Reset": "42",
                }),
                "the headers describe the exhausted counter: {details:?}"
            );
            assert_eq!(details[DETAIL_RETRY_AFTER_SECONDS], serde_json::json!(43));
            assert_eq!(details[DETAIL_LIMIT], serde_json::json!(5));
            assert_eq!(details[DETAIL_REMAINING], serde_json::json!(0));
        }
    }

    fn new_error(hooks: &[&str], extra: serde_json::Value) -> String {
        let mut config = serde_json::json!({
            "namespace": "n",
            "limits": [{"max": 1, "seconds": 1}],
        });
        if let (Some(base), Some(extra)) = (config.as_object_mut(), extra.as_object()) {
            base.extend(extra.clone());
        }
        let plugin = PluginConfig {
            name: "rl".to_owned(),
            hooks: hooks.iter().map(|hook| (*hook).to_owned()).collect(),
            config: Some(config),
            ..Default::default()
        };
        RateLimitFactory
            .create(&plugin)
            .err()
            .map(|error| error.to_string())
            .unwrap_or_default()
    }

    #[test]
    fn a_hook_mismatch_is_reported_before_a_missing_fallback() {
        let both = &["ratelimit.llm_input", "ratelimit.llm_output"];
        let error = new_error(both, serde_json::json!({}));
        assert!(
            error.contains("both LLM hooks require `unit: tokens`"),
            "the hook mismatch wins over the fallback rule: {error}"
        );

        let error = new_error(
            &["ratelimit.llm_input"],
            serde_json::json!({"unit": "tokens"}),
        );
        assert!(
            error.contains("`unit: tokens` requires both"),
            "the hook mismatch wins over the missing fallback: {error}"
        );

        let error = new_error(both, serde_json::json!({"unit": "tokens"}));
        assert!(
            error.contains("`missing_usage_charge` is required"),
            "valid hooks then report the missing fallback: {error}"
        );

        let error = new_error(
            &["ratelimit.llm_input"],
            serde_json::json!({"missing_usage_charge": 1}),
        );
        assert!(
            error.contains("`missing_usage_charge` requires `unit: tokens`"),
            "a request-counting config refuses the fallback: {error}"
        );
    }

    #[test]
    fn token_mode_binding_after_the_response_fails_the_load() {
        let error = new_error(
            &["ratelimit.llm_input", "ratelimit.llm_output"],
            serde_json::json!({
                "unit": "tokens",
                "missing_usage_charge": 1,
                "bindings": {"used": "llm.output.tokens"},
                "limits": [{"max": 1, "seconds": 1, "variables": ["used"]}],
            }),
        );
        assert!(
            error.contains("llm.output.tokens"),
            "the load must refuse the response-time binding: {error}"
        );
    }

    fn token_mode() -> Mode {
        Mode::select(
            &[
                "ratelimit.llm_input".to_owned(),
                "ratelimit.llm_output".to_owned(),
            ],
            AccountingUnit::Tokens,
        )
        .expect("the token mode is valid")
    }

    #[test]
    fn token_mode_rejects_a_binding_resolved_after_the_response() {
        let bindings = BTreeMap::from([("tokens".to_owned(), "llm.output.tokens".to_owned())]);

        let error = check_stage_bindings("rl", token_mode(), &bindings, &BTreeSet::new())
            .err()
            .map(|error| error.to_string())
            .unwrap_or_default();

        assert!(
            error.contains("llm.output.tokens") && error.contains("ratelimit.llm_input"),
            "a response-time binding must be refused before the model runs: {error}"
        );
    }

    #[test]
    fn token_mode_allows_an_input_time_binding() {
        let bindings = BTreeMap::from([("model".to_owned(), "llm.model.id".to_owned())]);

        assert!(
            check_stage_bindings("rl", token_mode(), &bindings, &BTreeSet::new()).is_ok(),
            "an input-time binding is available at the check"
        );
    }
}
