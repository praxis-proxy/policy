// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

use std::fmt::Display;
use std::sync::Arc;

use praxis_policy_core::error::PluginError;
use praxis_policy_core::factory::{PluginFactory, PluginInstance};
use praxis_policy_core::plugin::{OnError, PluginConfig, PluginMode};
use serde::Deserialize as _;

use super::config::BudgetConfig;
use super::handlers;
use super::metering::MeteringBackend;
use super::store::ValkeyFlagStore;

// -----------------------------------------------------------------------------
// Constants
// -----------------------------------------------------------------------------

/// The `kind:` value for budget admission.
pub const KIND: &str = "budget/admission";

// -----------------------------------------------------------------------------
// Factory
// -----------------------------------------------------------------------------

/// Constructs `budget/admission` from configuration.
///
/// Both `ratelimit.llm_input` and `ratelimit.llm_output` are registered
/// whatever `hooks:` lists. The flag store connects on the first read, so an
/// unreachable store fails requests under `on_error`, not the load.
pub struct BudgetFactory;

impl PluginFactory for BudgetFactory {
    fn create(&self, config: &PluginConfig) -> Result<PluginInstance, Box<PluginError>> {
        let settings = parse(config)?;
        let store = ValkeyFlagStore::new(&settings.connection)
            .map_err(|message| config_error(&config.name, message))?;
        let backend = Arc::new(MeteringBackend::new(Arc::new(store)));
        handlers::instance(config.clone(), settings, backend)
    }
}

/// Checks the dispatch settings and returns the validated typed config.
pub(super) fn parse(config: &PluginConfig) -> Result<BudgetConfig, Box<PluginError>> {
    let name = config.name.as_str();
    if config.mode != PluginMode::Sequential {
        return Err(config_error(
            name,
            format!(
                "`mode: {}` cannot enforce a budget; remove it or set `mode: sequential`",
                config.mode
            ),
        ));
    }
    if config.on_error != OnError::Fail {
        return Err(config_error(
            name,
            format!(
                "`on_error: {}` would admit a request whose budget was never read; remove it \
                 or set `on_error: fail`, and use the config's on_error for read failures",
                config.on_error
            ),
        ));
    }

    let raw = config
        .config
        .as_ref()
        .ok_or_else(|| config_error(name, "budget config with an identity.tenant is required"))?;
    let settings = BudgetConfig::deserialize(raw)
        .map_err(|error| config_error(name, format!("invalid budget config: {error}")))?;
    settings
        .validate(&config.capabilities)
        .map_err(|message| config_error(name, message))?;
    Ok(settings)
}

pub(super) fn config_error(name: &str, message: impl Display) -> Box<PluginError> {
    PluginError::Config {
        message: format!("plugin '{name}': {message}"),
    }
    .boxed()
}

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use praxis_policy_core::factory::PluginFactory as _;
    use praxis_policy_core::plugin::{OnError, PluginConfig, PluginMode};
    use serde_json::json;

    use super::{BudgetFactory, KIND, parse};

    #[test]
    fn a_valid_config_loads_with_both_hooks() -> Result<(), String> {
        let mut only_input = config();
        only_input.hooks = vec!["ratelimit.llm_input".to_owned()];

        let instance = BudgetFactory
            .create(&only_input)
            .map_err(|e| e.to_string())?;

        let hooks: Vec<&str> = instance.handlers.iter().map(|(hook, _)| *hook).collect();
        assert_eq!(
            hooks,
            ["ratelimit.llm_input", "ratelimit.llm_output"],
            "both hooks register whatever hooks: lists"
        );
        Ok(())
    }

    #[test]
    fn a_missing_config_or_tenant_is_refused() {
        let mut absent = config();
        absent.config = None;
        let mut no_tenant = config();
        no_tenant.config = Some(json!({
            "connection": { "endpoint": "localhost:6379" },
            "identity": { "subjects": [] }
        }));

        for config in [absent, no_tenant] {
            let err = parse(&config).err().map(|e| e.to_string());
            assert!(
                err.as_ref().is_some_and(|e| e.contains("tenant")),
                "the tenant is required: {err:?}"
            );
        }
    }

    #[test]
    fn dispatch_settings_that_could_skip_the_read_are_refused() {
        let mut concurrent = config();
        concurrent.mode = PluginMode::Concurrent;
        let mut ignore = config();
        ignore.on_error = OnError::Ignore;

        for (config, expected) in [(concurrent, "mode:"), (ignore, "on_error:")] {
            let err = parse(&config).err().map(|e| e.to_string());
            assert!(
                err.as_ref().is_some_and(|e| e.contains(expected)),
                "expected {expected:?} in {err:?}"
            );
        }
    }

    #[test]
    fn config_errors_fail_the_load() {
        let mut typo = config();
        typo.config = Some(json!({
            "connection": { "endpoint": "localhost:6379" },
            "identity": { "tenant": { "value": "team-alpha" } },
            "onError": "deny"
        }));
        let mut uncovered = config();
        uncovered.capabilities.remove("read_teams");

        for config in [typo, uncovered] {
            let err = BudgetFactory.create(&config).err().map(|e| e.to_string());
            assert!(
                err.as_ref().is_some_and(|e| e.contains("plugin 'budget'")),
                "a config problem fails the load naming the plugin: {err:?}"
            );
        }
    }

    // -------------------------------------------------------------------------
    // Test Utilities
    // -------------------------------------------------------------------------

    fn config() -> PluginConfig {
        PluginConfig {
            capabilities: ["read_subject", "read_teams", "read_claims"]
                .map(str::to_owned)
                .into(),
            config: Some(json!({
                "connection": { "endpoint": "localhost:6379" },
                "identity": { "tenant": { "value": "team-alpha" } }
            })),
            hooks: vec![
                "ratelimit.llm_input".to_owned(),
                "ratelimit.llm_output".to_owned(),
            ],
            kind: KIND.to_owned(),
            name: "budget".to_owned(),
            ..Default::default()
        }
    }
}
