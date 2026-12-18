// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

use std::fmt::Display;

use praxis_policy_core::error::PluginError;
use praxis_policy_core::factory::{PluginFactory, PluginInstance};
use praxis_policy_core::plugin::{OnError, PluginConfig, PluginMode};
use serde::Deserialize as _;

use super::config::BudgetConfig;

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
/// Every admission read is keyed on the document's tenant, which this engine
/// does not provide yet, so a valid configuration is still refused, after its
/// dispatch settings and bindings are checked.
pub struct BudgetFactory;

impl PluginFactory for BudgetFactory {
    fn create(&self, config: &PluginConfig) -> Result<PluginInstance, Box<PluginError>> {
        parse(config)?;
        Err(config_error(
            &config.name,
            "budget admission keys every read on the document's tenant.id, which this engine \
             does not provide yet",
        ))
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

    let settings = match &config.config {
        Some(raw) => BudgetConfig::deserialize(raw)
            .map_err(|error| config_error(name, format!("invalid budget config: {error}")))?,
        None => BudgetConfig::default(),
    };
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
    fn a_valid_config_is_refused_for_want_of_a_tenant() {
        let err = BudgetFactory.create(&config()).err().map(|e| e.to_string());

        assert!(
            err.as_ref().is_some_and(|e| e.contains("tenant.id")),
            "the refusal names the missing tenant: {err:?}"
        );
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
    fn config_errors_surface_before_the_tenant_refusal() {
        let mut typo = config();
        typo.config = Some(json!({ "onError": "deny" }));
        let mut uncovered = config();
        uncovered.capabilities.remove("read_teams");

        for config in [typo, uncovered] {
            let err = BudgetFactory.create(&config).err().map(|e| e.to_string());
            assert!(
                err.as_ref().is_some_and(|e| !e.contains("tenant.id")),
                "a config problem is reported first: {err:?}"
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
