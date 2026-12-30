// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Plugin metadata returned to the host through `PolicyEngine`, using the
//! document marked `<!-- evaluate: plugin-metadata -->` in the host
//! integration guide.

#![expect(clippy::expect_used, reason = "test code")]

use std::sync::Arc;

use serde_json::json;

use praxis_policy_core::cmf::constants::ENTITY_LLM;
use praxis_policy_core::cmf::{CmfHook, Message, MessagePayload, Role};
use praxis_policy_core::context::PluginContext;
use praxis_policy_core::engine::PolicyEngine;
use praxis_policy_core::error::{PluginError, PluginViolation};
use praxis_policy_core::executor::PipelineResult;
use praxis_policy_core::extensions::{Extensions, MetaExtension};
use praxis_policy_core::factory::{PluginFactory, PluginInstance};
use praxis_policy_core::hooks::TypedHandlerAdapter;
use praxis_policy_core::hooks::trait_def::{HookHandler, PluginResult};
use praxis_policy_core::plugin::{Plugin, PluginConfig};
use praxis_policy_core::ratelimit_hook::HOOK_RATELIMIT_LLM_INPUT;

const MARKER: &str = "<!-- evaluate: plugin-metadata -->";

/// The yaml block after the marker on the host integration page.
fn documented_example() -> String {
    let page = include_str!("../../../docs/content/guides/host-integration-guide.md");
    let mut lines = page.lines();
    lines
        .by_ref()
        .find(|l| l.trim() == MARKER)
        .expect("the host integration page marks its plugin metadata example");
    let fence = lines
        .by_ref()
        .find(|l| !l.trim().is_empty())
        .expect("a fence after the marker");
    assert_eq!(
        fence.trim(),
        "```yaml",
        "the marker must precede a yaml fence"
    );
    let body: Vec<&str> = lines.take_while(|l| !l.starts_with("```")).collect();
    body.join("\n")
}

/// Returns `{"tier": <config.tier>}` on every request.
struct UsageTag {
    config: PluginConfig,
    tier: serde_json::Value,
}

impl Plugin for UsageTag {
    fn config(&self) -> &PluginConfig {
        &self.config
    }
}

impl HookHandler<CmfHook> for UsageTag {
    async fn handle(
        &self,
        _payload: &MessagePayload,
        _extensions: &Extensions,
        _ctx: &mut PluginContext,
    ) -> PluginResult<MessagePayload> {
        let mut result = PluginResult::allow();
        result.metadata = Some(json!({ "tier": self.tier }));
        result
    }
}

/// Denies the model named by `config.refuse`, returning metadata the engine
/// must drop.
struct ModelGate {
    config: PluginConfig,
    refuse: String,
}

impl Plugin for ModelGate {
    fn config(&self) -> &PluginConfig {
        &self.config
    }
}

impl HookHandler<CmfHook> for ModelGate {
    async fn handle(
        &self,
        _payload: &MessagePayload,
        extensions: &Extensions,
        _ctx: &mut PluginContext,
    ) -> PluginResult<MessagePayload> {
        let model = extensions
            .meta
            .as_ref()
            .and_then(|meta| meta.entity_name.as_deref());
        if model != Some(self.refuse.as_str()) {
            return PluginResult::allow();
        }
        let mut result = PluginResult::deny(PluginViolation::new(
            "model_gate.refused",
            "this model is refused",
        ));
        result.metadata = Some(json!({ "refused": self.refuse }));
        result
    }
}

fn setting(config: &PluginConfig, key: &str) -> serde_json::Value {
    config
        .config
        .as_ref()
        .and_then(|c| c.get(key))
        .cloned()
        .unwrap_or_default()
}

struct UsageTagFactory;

impl PluginFactory for UsageTagFactory {
    fn create(&self, config: &PluginConfig) -> Result<PluginInstance, Box<PluginError>> {
        let plugin = Arc::new(UsageTag {
            config: config.clone(),
            tier: setting(config, "tier"),
        });
        Ok(PluginInstance {
            plugin: plugin.clone(),
            handlers: vec![(
                HOOK_RATELIMIT_LLM_INPUT,
                Arc::new(TypedHandlerAdapter::<CmfHook, _>::new(plugin)),
            )],
        })
    }
}

struct ModelGateFactory;

impl PluginFactory for ModelGateFactory {
    fn create(&self, config: &PluginConfig) -> Result<PluginInstance, Box<PluginError>> {
        let plugin = Arc::new(ModelGate {
            config: config.clone(),
            refuse: setting(config, "refuse")
                .as_str()
                .unwrap_or_default()
                .to_owned(),
        });
        Ok(PluginInstance {
            plugin: plugin.clone(),
            handlers: vec![(
                HOOK_RATELIMIT_LLM_INPUT,
                Arc::new(TypedHandlerAdapter::<CmfHook, _>::new(plugin)),
            )],
        })
    }
}

fn engine() -> Arc<PolicyEngine> {
    let engine = Arc::new(PolicyEngine::default());
    engine.register_factory("example/usage-tag", Box::new(UsageTagFactory));
    engine.register_factory("example/model-gate", Box::new(ModelGateFactory));
    engine
        .load_config_yaml(&documented_example())
        .expect("the documented example loads");
    engine
}

async fn request(engine: &PolicyEngine, model: &str) -> PipelineResult {
    let extensions = Extensions {
        meta: Some(Arc::new(MetaExtension {
            entity_type: Some(ENTITY_LLM.to_owned()),
            entity_name: Some(model.to_owned()),
            ..Default::default()
        })),
        ..Default::default()
    };
    engine
        .invoke_named::<CmfHook>(
            HOOK_RATELIMIT_LLM_INPUT,
            MessagePayload {
                message: Message::text(Role::User, "hello"),
            },
            extensions,
            None,
        )
        .await
        .0
}

#[tokio::test]
async fn an_allowed_request_returns_each_plugins_metadata_by_name() {
    let result = request(&engine(), "gpt-4o").await;

    assert!(!result.is_denied(), "gpt-4o is allowed");
    assert_eq!(
        result.metadata,
        Some(json!({ "usage-tag": { "tier": "gold" } })),
        "model-gate returned no metadata, so it adds no key"
    );
}

#[tokio::test]
async fn a_denied_request_keeps_earlier_metadata_and_drops_the_deniers() {
    let result = request(&engine(), "legacy-model").await;

    let violation = result.violation.as_ref().expect("legacy-model is denied");
    assert_eq!(violation.code, "model_gate.refused");
    assert_eq!(
        result.metadata,
        Some(json!({ "usage-tag": { "tier": "gold" } })),
        "the denier's own metadata is dropped"
    );
}
