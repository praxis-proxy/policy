// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

// The plugins a route handler may run.
//
// A handler belongs to the configuration that installed it, and can still be
// running after another one is loaded. Resolving its plugins by name in the
// configuration in force would join one policy's permissions with the other's
// plugins, so a handler resolves them here instead.

use std::sync::{Arc, Weak};

use arc_swap::ArcSwap;

use crate::factory::FactoryContext;
use crate::plugin::{OnError, PluginConfig, PluginMode};
use crate::registry::PluginRegistry;

/// The plugins of one loaded configuration.
///
/// Follows plugins registered or unregistered while that configuration is in
/// force. Once another one is loaded it gains no plugin, and still loses each
/// one that is unregistered.
#[derive(Clone)]
pub struct LoadedPlugins(Arc<Load>);

struct Load {
    /// The loads before this one that a request may still be running under.
    earlier: Vec<Weak<Load>>,
    lineup: ArcSwap<PluginLineup>,
}

impl LoadedPlugins {
    pub(crate) fn new(
        registry: Arc<PluginRegistry>,
        factory_context: FactoryContext,
        declared: Arc<[PluginConfig]>,
        previous: Option<&Self>,
    ) -> Self {
        let earlier = previous.map_or_else(Vec::new, |previous| {
            let older = previous.0.earlier.iter();
            older
                .filter(|load| load.strong_count() > 0)
                .cloned()
                .chain([Arc::downgrade(&previous.0)])
                .collect()
        });
        Self(Arc::new(Load {
            earlier,
            lineup: ArcSwap::from_pointee(PluginLineup {
                factory_context,
                declared,
                registry,
            }),
        }))
    }

    /// The plugins registered now. The engine replaces the lineup when a plugin
    /// is registered or unregistered, a route annotation changes, or it shuts
    /// down, so a caller that keeps what it derived from one compares the
    /// pointers to know when to derive it again.
    #[must_use]
    pub fn current(&self) -> Arc<PluginLineup> {
        self.0.lineup.load_full()
    }

    pub(crate) fn update(&self, registry: Arc<PluginRegistry>) {
        self.0.update(registry);
    }

    /// Take the plugins that are no longer registered from the earlier loads,
    /// so that no request still running under one resolves them. A plan it
    /// resolved before keeps them.
    pub(crate) fn retire_unregistered(&self) {
        let registered = self.current();
        for load in self.0.earlier.iter().filter_map(Weak::upgrade) {
            let lineup = load.lineup.load_full();
            let gone: Vec<String> = lineup
                .registry
                .plugin_names()
                .into_iter()
                .filter(|name| !lineup.same_instance(&registered, name))
                .collect();
            if gone.is_empty() {
                continue;
            }
            let mut registry = PluginRegistry::clone(&lineup.registry);
            for name in &gone {
                registry.unregister(name);
            }
            load.update(Arc::new(registry));
        }
    }

    /// Have the routes of the earlier loads resolve their plugins again.
    pub(crate) fn replace_earlier_lineups(&self) {
        for load in self.0.earlier.iter().filter_map(Weak::upgrade) {
            load.update(Arc::clone(&load.lineup.load().registry));
        }
    }
}

impl Load {
    fn update(&self, registry: Arc<PluginRegistry>) {
        let current = self.lineup.load();
        self.lineup.store(Arc::new(PluginLineup {
            factory_context: current.factory_context.clone(),
            declared: Arc::clone(&current.declared),
            registry,
        }));
    }
}

/// The plugins registered at one moment. Pass it to
/// [`PolicyEngine::build_override_entries_from`].
///
/// [`PolicyEngine::build_override_entries_from`]: crate::engine::PolicyEngine::build_override_entries_from
pub struct PluginLineup {
    factory_context: FactoryContext,
    /// The plugins as the configuration declares them.
    declared: Arc<[PluginConfig]>,
    registry: Arc<PluginRegistry>,
}

impl PluginLineup {
    pub(crate) fn factory_context(&self) -> &FactoryContext {
        &self.factory_context
    }

    pub(crate) fn registry(&self) -> &PluginRegistry {
        &self.registry
    }

    /// How the plugin registered as `name` could let a request on that the one the
    /// configuration declares would have stopped, if it could. A host can register
    /// a plugin again after the load, with another mode or `on_error`.
    ///
    /// `on_error` is the route's own setting, which counts instead of both.
    #[must_use]
    pub fn weaker_than_declared(&self, name: &str, on_error: Option<OnError>) -> Option<String> {
        let declared = self.declared.iter().find(|plugin| plugin.name == name)?;
        let registered = self.registry.get(name)?;
        let registered = registered.trusted_config();
        weaker_mode(declared, registered).or_else(|| match on_error {
            Some(_) => None,
            None => weaker_on_error(declared, registered),
        })
    }

    /// Whether `name` is the same registration here and in `other`.
    fn same_instance(&self, other: &Self, name: &str) -> bool {
        match (self.registry.get(name), other.registry.get(name)) {
            (Some(here), Some(there)) => Arc::ptr_eq(&here, &there),
            _ => false,
        }
    }
}

/// [`PluginLineup::weaker_than_declared`] for a plugin that no route overrides.
pub(crate) fn weaker_than_declared(
    declared: &PluginConfig,
    registered: &PluginConfig,
) -> Option<String> {
    weaker_mode(declared, registered).or_else(|| weaker_on_error(declared, registered))
}

/// `sequential` can do all that the other modes can.
fn weaker_mode(declared: &PluginConfig, registered: &PluginConfig) -> Option<String> {
    let weaker = declared.mode.can_block()
        && registered.mode != declared.mode
        && registered.mode != PluginMode::Sequential;
    weaker.then(|| {
        format!(
            "runs in mode `{}`, and the configuration declares `{}`",
            registered.mode, declared.mode
        )
    })
}

fn weaker_on_error(declared: &PluginConfig, registered: &PluginConfig) -> Option<String> {
    // An error of a plugin that cannot block does not stop a request either. Under
    // `disable`, one error also ends the refusals that `ignore` keeps.
    let weaker = declared.mode.can_block()
        && registered.on_error != declared.on_error
        && (declared.on_error == OnError::Fail || registered.on_error == OnError::Disable);
    weaker.then(|| {
        format!(
            "runs with `on_error: {}`, and the configuration declares `{}`",
            registered.on_error, declared.on_error
        )
    })
}

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[cfg(test)]
#[allow(clippy::expect_used, reason = "tests")]
mod tests {
    use super::*;
    use crate::config::PolicyConfig;
    use crate::engine::PolicyEngine;

    #[tokio::test]
    async fn shutdown_replaces_the_lineups_of_earlier_loads() {
        let engine = PolicyEngine::default();
        engine.initialize().await.expect("it initializes");
        let earlier = engine.loaded_plugins();
        engine
            .load_config(PolicyConfig::default())
            .expect("an empty config loads");
        let before = earlier.current();

        engine.shutdown().await;

        assert!(
            !Arc::ptr_eq(&before, &earlier.current()),
            "what a route derived from this lineup may hold instances that were shut down"
        );
    }
}
