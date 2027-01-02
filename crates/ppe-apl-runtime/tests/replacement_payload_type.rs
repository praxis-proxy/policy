// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

// A plugin that changes the payload returns one of the hook's own type. A
// handler registered without the typed adapter can return another, which the
// engine treats as a result it cannot read: it never becomes the payload. These
// cases run in both dispatch modes and under both modes that may change one.

#![allow(
    missing_docs,
    clippy::expect_used,
    clippy::panic,
    clippy::unwrap_used,
    reason = "test code"
)]

use std::any::Any;
use std::sync::Arc;

use async_trait::async_trait;

use praxis_policy_core::cmf::enums::Role;
use praxis_policy_core::cmf::{CmfHook, ContentPart, Message, MessagePayload, ToolCall};
use praxis_policy_core::context::PluginContext;
use praxis_policy_core::engine::PolicyEngine;
use praxis_policy_core::error::PluginError;
use praxis_policy_core::executor::{ErasedResultFields, PipelineResult};
use praxis_policy_core::extensions::MetaExtension;
use praxis_policy_core::factory::{PluginFactory, PluginInstance};
use praxis_policy_core::hooks::payload::{Extensions, PluginPayload};
use praxis_policy_core::http_hook::HttpPayload;
use praxis_policy_core::plugin::{Plugin, PluginConfig};
use praxis_policy_core::registry::AnyHookHandler;

use praxis_policy_apl_runtime::{AplOptions, register_apl};

/// A hook, with the route entity and the phase a policy names it by.
#[derive(Clone, Copy)]
struct Hook {
    name: &'static str,
    entity: &'static str,
    phase: &'static str,
}

const TOOL_PRE: Hook = Hook {
    name: "cmf.tool_pre_invoke",
    entity: "tool",
    phase: "pre_invocation",
};
const LLM_POST: Hook = Hook {
    name: "cmf.llm_output",
    entity: "llm",
    phase: "post_invocation",
};

#[derive(Clone, Copy, Debug)]
enum Dispatch {
    Policy,
    Hooks,
}

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[tokio::test]
async fn a_sequential_plugin_that_returns_another_type_is_denied() {
    let mut failures = Vec::new();
    for hook in [TOOL_PRE, LLM_POST] {
        for dispatch in [Dispatch::Policy, Dispatch::Hooks] {
            let result = run(hook, dispatch, "sequential", "fail").await;
            let code = result.violation.as_ref().map(|v| v.code.clone());
            if !result.is_denied() || code.as_deref() != Some("plugin_error") {
                failures.push(format!("{} {dispatch:?}: {}", hook.name, describe(&result)));
            }
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
}

#[tokio::test]
async fn a_payload_of_another_type_is_dropped_where_the_plugin_cannot_deny() {
    let mut failures = Vec::new();
    for hook in [TOOL_PRE, LLM_POST] {
        for dispatch in [Dispatch::Policy, Dispatch::Hooks] {
            for (mode, on_error) in [("transform", "fail"), ("sequential", "ignore")] {
                let result = run(hook, dispatch, mode, on_error).await;
                if result.is_denied() || !kept_the_message(&result) {
                    failures.push(format!(
                        "{} {dispatch:?} {mode}, on_error {on_error}: {}",
                        hook.name,
                        describe(&result)
                    ));
                }
            }
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
}

// -----------------------------------------------------------------------------
// Test Utilities
// -----------------------------------------------------------------------------

async fn run(hook: Hook, dispatch: Dispatch, mode: &str, on_error: &str) -> PipelineResult {
    let engine = Arc::new(PolicyEngine::default());
    engine.register_factory("swapper", Box::new(SwapperFactory { hook: hook.name }));
    let plugin = format!(
        "plugins:\n  - name: swapper\n    kind: swapper\n    hooks: [{}]\n    mode: {mode}\n    \
         on_error: {on_error}\n",
        hook.name
    );
    let yaml = match dispatch {
        Dispatch::Policy => {
            register_apl(&engine, AplOptions::in_process());
            format!(
                "engine_settings:\n  dispatch: policy\n{plugin}routes:\n  - {}: '*'\n    \
                 authorization:\n      {}:\n        - \"run(swapper)\"\n",
                hook.entity, hook.phase
            )
        },
        Dispatch::Hooks => format!("engine_settings:\n  dispatch: hooks\n{plugin}"),
    };
    engine.load_config_yaml(&yaml).expect("load_config_yaml");
    engine.initialize().await.expect("initialize");
    let extensions = Extensions {
        meta: Some(Arc::new(MetaExtension {
            entity_type: Some(hook.entity.to_owned()),
            entity_name: Some(
                if hook.entity == "tool" {
                    "echo"
                } else {
                    "model"
                }
                .to_owned(),
            ),
            ..Default::default()
        })),
        ..Default::default()
    };
    let payload = MessagePayload { message: message() };
    let (result, _background) = engine
        .invoke_named::<CmfHook>(hook.name, payload, extensions, None)
        .await;
    result
}

fn message() -> Message {
    let call = ContentPart::ToolCall {
        content: ToolCall {
            tool_call_id: "tc_1".to_owned(),
            name: "echo".to_owned(),
            arguments: Default::default(),
            namespace: None,
        },
    };
    Message::with_content(Role::Assistant, vec![call])
}

/// Whether the host reads the message it gave, or none, as the payload.
fn kept_the_message(result: &PipelineResult) -> bool {
    result.modified_payload.as_ref().is_none_or(|payload| {
        payload
            .as_any()
            .downcast_ref::<MessagePayload>()
            .is_some_and(|payload| content(&payload.message) == content(&message()))
    })
}

fn content(message: &Message) -> String {
    serde_json::to_string(&message.content).expect("parts serialize")
}

fn describe(result: &PipelineResult) -> String {
    let payload = result.modified_payload.as_ref().map(|payload| {
        if payload.as_any().is::<MessagePayload>() {
            "a message"
        } else {
            "another type"
        }
    });
    format!(
        "denied {}, code {:?}, payload {payload:?}",
        result.is_denied(),
        result.violation.as_ref().map(|v| v.code.as_str())
    )
}

/// Allows, and returns an HTTP payload in the place of the message.
struct Swapper {
    config: PluginConfig,
}

impl Plugin for Swapper {
    fn config(&self) -> &PluginConfig {
        &self.config
    }
}

#[async_trait]
impl AnyHookHandler for Swapper {
    async fn invoke(
        &self,
        _payload: &dyn PluginPayload,
        _extensions: &Extensions,
        _ctx: &mut PluginContext,
    ) -> Result<Box<dyn Any + Send + Sync>, Box<PluginError>> {
        Ok(Box::new(ErasedResultFields {
            continue_processing: true,
            modified_payload: Some(Box::new(HttpPayload)),
            modified_extensions: None,
            violation: None,
            published_session: None,
        }))
    }

    fn hook_type_name(&self) -> &'static str {
        "cmf"
    }
}

struct SwapperFactory {
    hook: &'static str,
}

impl PluginFactory for SwapperFactory {
    fn create(&self, config: &PluginConfig) -> Result<PluginInstance, Box<PluginError>> {
        let plugin = Arc::new(Swapper {
            config: config.clone(),
        });
        Ok(PluginInstance {
            plugin: plugin.clone(),
            handlers: vec![(self.hook, plugin)],
        })
    }
}
