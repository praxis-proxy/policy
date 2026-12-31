// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

use std::sync::Arc;

use praxis_policy_core::cmf::CmfHook;
use praxis_policy_core::error::PluginError;
use praxis_policy_core::factory::{PluginFactory, PluginInstance};
use praxis_policy_core::hooks::TypedHandlerAdapter;
use praxis_policy_core::http_hook::HttpHook;
use praxis_policy_core::plugin::{OnError, PluginConfig, PluginMode};
use praxis_policy_core::ratelimit_hook::{HOOK_RATELIMIT_LLM_INPUT, HOOK_RATELIMIT_LLM_OUTPUT};
use praxis_policy_core::registry::AnyHookHandler;

use serde::Deserialize as _;

use super::config::{Accounting, RateLimitConfig, Stage, Storage};
use super::handler::{CheckHandler, Limiter, RateLimit, ReportHandler, config_error};

/// The `kind:` value for the embedded request limiter.
pub const KIND: &str = "ratelimit/limitador";

/// Constructs a Limitador instance for one configured plugin.
///
/// Request counting registers on the one rate-limit hook `hooks:` declares.
/// `unit: tokens` registers a check on `ratelimit.llm_input` and a report on
/// `ratelimit.llm_output`.
pub struct RateLimitFactory;

impl PluginFactory for RateLimitFactory {
    fn create(&self, config: &PluginConfig) -> Result<PluginInstance, Box<PluginError>> {
        create_instance(config, || {
            Err(config_error(
                &config.name,
                "Redis storage requires the experimental-ratelimit-redis feature and a \
                 host-provided connection provider",
            ))
        })
    }
}

#[cfg(feature = "experimental-ratelimit-redis")]
impl RateLimitFactory {
    /// Create a factory that uses the host's provider for Redis-backed limits.
    pub fn with_redis_provider(
        provider: Arc<dyn limitador::storage::redis::AsyncRedisConnectionProvider>,
    ) -> impl PluginFactory {
        RedisRateLimitFactory(provider)
    }
}

#[cfg(feature = "experimental-ratelimit-redis")]
struct RedisRateLimitFactory(Arc<dyn limitador::storage::redis::AsyncRedisConnectionProvider>);

#[cfg(feature = "experimental-ratelimit-redis")]
impl PluginFactory for RedisRateLimitFactory {
    fn create(&self, config: &PluginConfig) -> Result<PluginInstance, Box<PluginError>> {
        create_instance(config, || {
            if !config
                .capabilities
                .contains(praxis_policy_core::host::PERSISTENT_RATELIMIT_CAPABILITY)
            {
                return Err(config_error(
                    &config.name,
                    "Redis storage requires check_persistent_ratelimit",
                ));
            }
            let storage =
                limitador::storage::redis::AsyncRedisStorage::from_provider(Arc::clone(&self.0));
            Ok(Limiter::Redis(
                limitador::AsyncRateLimiter::new_with_storage(Box::new(storage)),
            ))
        })
    }
}

fn create_instance(
    config: &PluginConfig,
    redis_limiter: impl FnOnce() -> Result<Limiter, Box<PluginError>>,
) -> Result<PluginInstance, Box<PluginError>> {
    check_dispatch(config)?;
    let name = config.name.as_str();
    let raw = config
        .config
        .as_ref()
        .ok_or_else(|| config_error(name, "ratelimit config is required"))?;
    let typed = RateLimitConfig::deserialize(raw)
        .map_err(|error| config_error(name, format!("invalid ratelimit config: {error}")))?;
    if matches!(typed.storage, Storage::Redis) && raw.get("counter_capacity").is_some() {
        return Err(config_error(
            name,
            "counter_capacity requires storage: memory",
        ));
    }
    typed
        .validate()
        .map_err(|message| config_error(name, message))?;

    let limiter = match typed.storage {
        Storage::Memory => Limiter::Memory {
            limiter: limitador::RateLimiter::new(typed.counter_capacity),
            lock: tokio::sync::Mutex::new(()),
        },
        Storage::Redis => redis_limiter()?,
    };
    let core = Arc::new(RateLimit::new(config.clone(), typed, limiter)?);
    let mode = core.mode();
    let handlers: Vec<(&'static str, Arc<dyn AnyHookHandler>)> =
        match (mode.stage(), core.accounting()) {
            (Stage::PreIdentity | Stage::PostIdentity, _) => vec![(
                mode.stage().hook(),
                Arc::new(TypedHandlerAdapter::<HttpHook, _>::new(Arc::clone(&core))),
            )],
            (Stage::Llm, Accounting::Requests) => vec![(
                HOOK_RATELIMIT_LLM_INPUT,
                Arc::new(TypedHandlerAdapter::<CmfHook, _>::new(Arc::clone(&core))),
            )],
            (Stage::Llm, Accounting::Tokens(accounting)) => {
                vec![
                    (
                        HOOK_RATELIMIT_LLM_INPUT,
                        Arc::new(TypedHandlerAdapter::<CmfHook, _>::new(Arc::new(
                            CheckHandler::new(Arc::clone(&core)),
                        ))),
                    ),
                    (
                        HOOK_RATELIMIT_LLM_OUTPUT,
                        Arc::new(TypedHandlerAdapter::<CmfHook, _>::new(Arc::new(
                            ReportHandler::new(Arc::clone(&core), accounting),
                        ))),
                    ),
                ]
            },
        };
    Ok(PluginInstance {
        plugin: core,
        handlers,
    })
}

// -----------------------------------------------------------------------------
// Private Utilities
// -----------------------------------------------------------------------------

/// The stage `config` runs at, once settings that could admit an unchecked
/// request are refused.
fn check_dispatch(config: &PluginConfig) -> Result<Stage, Box<PluginError>> {
    let name = config.name.as_str();
    let stage = Stage::from_hooks(&config.hooks).map_err(|message| config_error(name, message))?;
    if config.on_error != OnError::Fail {
        return Err(config_error(
            name,
            format!(
                "`on_error: {}` would admit a request the limiter could not check; remove it \
                 or set `on_error: fail`",
                config.on_error
            ),
        ));
    }
    if config.mode != PluginMode::Sequential {
        return Err(config_error(
            name,
            format!(
                "`mode: {}` cannot enforce a limit; remove it or set `mode: sequential`",
                config.mode
            ),
        ));
    }
    Ok(stage)
}

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use praxis_policy_core::factory::PluginFactory as _;
    use praxis_policy_core::plugin::PluginConfig;
    use praxis_policy_core::ratelimit_hook::{
        HOOK_RATELIMIT_LLM_INPUT, HOOK_RATELIMIT_LLM_OUTPUT, HOOK_RATELIMIT_POST_IDENTITY,
        HOOK_RATELIMIT_PRE_IDENTITY,
    };

    use super::{KIND, RateLimitFactory};

    #[test]
    fn create_registers_one_handler_on_the_declared_stage() {
        for hook in [
            HOOK_RATELIMIT_PRE_IDENTITY,
            HOOK_RATELIMIT_POST_IDENTITY,
            HOOK_RATELIMIT_LLM_INPUT,
        ] {
            let config = PluginConfig {
                name: "app-ratelimit".to_owned(),
                kind: KIND.to_owned(),
                hooks: vec![hook.to_owned()],
                config: Some(serde_json::json!({
                    "namespace": "factory-unit",
                    "bindings": {"http_method": "http.method"},
                    "limits": [{"max": 1, "seconds": 60, "conditions": ["http_method == 'GET'"]}],
                })),
                ..Default::default()
            };

            let instance = RateLimitFactory.create(&config);
            assert!(instance.is_ok(), "{hook}: a valid config builds");
            let Ok(instance) = instance else { return };
            let hooks: Vec<&str> = instance.handlers.iter().map(|(name, _)| *name).collect();
            assert_eq!(
                hooks,
                [hook],
                "{hook}: one handler on the declared stage only"
            );
            assert_eq!(
                instance.plugin.config().name,
                "app-ratelimit",
                "{hook}: the instance reports the config it was built from"
            );
        }
    }

    #[test]
    fn create_registers_check_and_report_for_token_mode() {
        let config = PluginConfig {
            name: "app-ratelimit".to_owned(),
            kind: KIND.to_owned(),
            hooks: vec![
                HOOK_RATELIMIT_LLM_INPUT.to_owned(),
                HOOK_RATELIMIT_LLM_OUTPUT.to_owned(),
            ],
            config: Some(serde_json::json!({
                "namespace": "factory-unit",
                "unit": "tokens",
                "missing_usage_charge": 100,
                "limits": [{"max": 1000, "seconds": 60}],
            })),
            ..Default::default()
        };

        let instance = RateLimitFactory.create(&config);
        assert!(instance.is_ok(), "a valid token config builds");
        let Ok(instance) = instance else { return };
        let hooks: Vec<&str> = instance.handlers.iter().map(|(name, _)| *name).collect();
        assert_eq!(
            hooks,
            [HOOK_RATELIMIT_LLM_INPUT, HOOK_RATELIMIT_LLM_OUTPUT],
            "token mode registers one handler on each LLM hook"
        );
    }

    #[test]
    fn create_refuses_an_invalid_limit_config() {
        for hook in [
            HOOK_RATELIMIT_PRE_IDENTITY,
            HOOK_RATELIMIT_POST_IDENTITY,
            HOOK_RATELIMIT_LLM_INPUT,
        ] {
            let config = PluginConfig {
                name: "app-ratelimit-0".to_owned(),
                kind: KIND.to_owned(),
                hooks: vec![hook.to_owned()],
                config: Some(serde_json::json!({"namespace": "factory-unit", "limits": []})),
                ..Default::default()
            };
            let error = RateLimitFactory
                .create(&config)
                .err()
                .map(|error| error.to_string());
            assert!(
                error
                    .as_deref()
                    .is_some_and(|error| error.contains("app-ratelimit")),
                "a config with no limits is refused, naming the plugin: {error:?}"
            );
        }
    }
}
