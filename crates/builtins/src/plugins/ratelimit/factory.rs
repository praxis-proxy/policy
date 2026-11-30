// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

use std::sync::Arc;

use praxis_policy_core::error::PluginError;
use praxis_policy_core::factory::{PluginFactory, PluginInstance};
use praxis_policy_core::hooks::TypedHandlerAdapter;
use praxis_policy_core::http_hook::HttpHook;
use praxis_policy_core::plugin::{OnError, PluginConfig, PluginMode};
use praxis_policy_core::registry::AnyHookHandler;

use super::config::Stage;
use super::handler::{RateLimit, config_error};

/// The `kind:` value for the embedded request limiter.
pub const KIND: &str = "ratelimit/limitador";

/// Constructs an in-memory Limitador instance for one configured plugin.
///
/// The instance registers on the one rate-limit hook its `hooks:` declares.
pub struct RateLimitFactory;

impl PluginFactory for RateLimitFactory {
    fn create(&self, config: &PluginConfig) -> Result<PluginInstance, Box<PluginError>> {
        let stage = check_dispatch(config)?;
        let core = Arc::new(RateLimit::new(config.clone(), stage)?);
        let handler: Arc<dyn AnyHookHandler> =
            Arc::new(TypedHandlerAdapter::<HttpHook, _>::new(Arc::clone(&core)));
        Ok(PluginInstance {
            plugin: core,
            handlers: vec![(stage.hook(), handler)],
        })
    }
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
        HOOK_RATELIMIT_POST_IDENTITY, HOOK_RATELIMIT_PRE_IDENTITY,
    };

    use super::{KIND, RateLimitFactory};

    #[test]
    fn create_registers_one_handler_on_the_declared_stage() {
        for hook in [HOOK_RATELIMIT_PRE_IDENTITY, HOOK_RATELIMIT_POST_IDENTITY] {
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
    fn create_refuses_an_invalid_limit_config() {
        let config = PluginConfig {
            name: "app-ratelimit".to_owned(),
            kind: KIND.to_owned(),
            hooks: vec![HOOK_RATELIMIT_POST_IDENTITY.to_owned()],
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
