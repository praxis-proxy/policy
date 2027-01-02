// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Policy steps whose plugin a host registers again or turns off after the load.

#![allow(missing_docs, clippy::expect_used, reason = "test code")]

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use async_trait::async_trait;

use praxis_policy_apl_runtime::{AplOptions, DispatchCache, MemorySessionStore, register_apl};
use praxis_policy_core::cmf::enums::Role;
use praxis_policy_core::cmf::{CmfHook, ContentPart, Message, MessagePayload, ToolCall};
use praxis_policy_core::context::PluginContext;
use praxis_policy_core::engine::PolicyEngine;
use praxis_policy_core::error::{PluginError, PluginViolation};
use praxis_policy_core::extensions::MetaExtension;
use praxis_policy_core::factory::{PluginFactory, PluginInstance};
use praxis_policy_core::hooks::adapter::TypedHandlerAdapter;
use praxis_policy_core::hooks::payload::Extensions;
use praxis_policy_core::hooks::trait_def::{HookHandler, PluginResult};
use praxis_policy_core::plugin::{OnError, Plugin, PluginConfig, PluginMode};

const HOOK: &str = "cmf.tool_pre_invoke";
const REFUSED: &str = "refused by the gate";

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

/// A mode or `on_error` that ignores a refusal would let the call on.
#[tokio::test]
async fn a_gate_registered_again_that_cannot_refuse_denies() {
    use OnError::{Disable, Fail, Ignore};
    use PluginMode::{Audit, Concurrent, Disabled, FireAndForget, Sequential, Transform};

    for (declared, route, mode, on_error, runs) in [
        ("", "", Sequential, Fail, true),
        ("", "", Audit, Fail, false),
        ("", "", Transform, Fail, false),
        ("", "", Concurrent, Fail, false),
        ("", "", FireAndForget, Fail, false),
        ("", "", Disabled, Fail, false),
        ("", "", Sequential, Ignore, false),
        ("", "", Sequential, Disable, false),
        ("mode: concurrent, ", "", Sequential, Fail, true),
        ("on_error: ignore, ", "", Sequential, Ignore, true),
        ("on_error: ignore, ", "", Sequential, Fail, true),
        // After one error, it would no longer refuse.
        ("on_error: ignore, ", "", Sequential, Disable, false),
        ("on_error: disable, ", "", Sequential, Disable, true),
        ("on_error: disable, ", "", Sequential, Ignore, true),
        // What the route says counts, not what the plugin is registered with.
        ("", "on_error: fail", Sequential, Ignore, true),
        ("", "on_error: fail", Audit, Fail, false),
    ] {
        for policy in [
            "authorization: { pre_invocation: [run(gate)] }",
            "args: { x: run(gate) }",
        ] {
            let case = format!("{declared}{route} {mode} {on_error}: {policy}");
            let policy = format!("{policy}\n    plugins: {{ gate: {{ {route} }} }}");
            let (engine, calls) = engine(declared, &policy).await;
            assert_eq!(call(&engine).await.as_deref(), Some(REFUSED), "{case}");

            let gate = engine.unregister("gate").expect("it is registered");
            let config = PluginConfig {
                mode,
                on_error,
                ..gate.trusted_config().clone()
            };
            let again = Arc::new(Gate {
                config: config.clone(),
                calls: Arc::clone(&calls),
            });
            engine
                .register_handler_for_names::<CmfHook, _>(again, config, &[HOOK])
                .expect("it registers");

            calls.store(0, Ordering::Release);
            let denied = call(&engine).await.expect(&case);
            assert_eq!(denied == REFUSED, runs, "{case}: {denied}");
            assert_eq!(calls.load(Ordering::Acquire), usize::from(runs), "{case}");
        }
    }
}

/// A plugin that only watches does not have to be able to refuse.
#[tokio::test]
async fn a_watcher_can_be_registered_again() {
    let policy = "authorization: { pre_invocation: [run(gate)] }";
    let (engine, calls) = engine("mode: audit, ", policy).await;
    assert_eq!(call(&engine).await, None);
    // Its errors never stopped a call, so its `on_error` does not matter.
    for on_error in [OnError::Fail, OnError::Ignore] {
        let mut config = engine
            .unregister("gate")
            .expect("it is registered")
            .trusted_config()
            .clone();
        config.on_error = on_error;
        let again = Arc::new(Gate {
            config: config.clone(),
            calls: Arc::clone(&calls),
        });
        engine
            .register_handler_for_names::<CmfHook, _>(again, config, &[HOOK])
            .expect("it registers");
        assert_eq!(call(&engine).await, None, "{on_error}");
    }
    assert_eq!(calls.load(Ordering::Acquire), 3, "it sees every call");
}

/// Without the gate, no one would refuse the call.
#[tokio::test]
async fn a_gate_that_the_host_turns_off_denies() {
    for (declared, denies) in [
        ("", true),
        ("mode: concurrent, ", true),
        // An error may turn it off too, and the call then goes on.
        ("on_error: disable, ", false),
        ("on_error: ignore, ", false),
        ("mode: audit, ", false),
    ] {
        for policy in [
            "authorization: { pre_invocation: [run(gate)] }",
            "args: { x: run(gate) }",
        ] {
            let case = format!("{declared}: {policy}");
            let (engine, calls) = engine(declared, policy).await;
            engine.get_plugin("gate").expect("registered").disable();

            let reason = call(&engine).await;
            assert_eq!(reason.is_some(), denies, "{case}: {reason:?}");
            assert!(
                reason.is_none_or(|reason| reason.contains("has been turned off")),
                "{case}"
            );
            assert_eq!(calls.load(Ordering::Acquire), 0, "{case}");
        }
    }
}

/// Such a route runs the plugin under a reference of its own.
#[tokio::test]
async fn a_route_with_its_own_settings_keeps_a_gate_that_the_host_turns_off() {
    for settings in ["capabilities: []", "on_error: fail", "config: { a: 1 }"] {
        for policy in [
            "authorization: { pre_invocation: [run(gate)] }",
            "args: { x: run(gate) }",
        ] {
            let policy = format!("{policy}\n    plugins: {{ gate: {{ {settings} }} }}");
            let (engine, calls) = engine("", &policy).await;
            engine.get_plugin("gate").expect("registered").disable();

            assert_eq!(call(&engine).await.as_deref(), Some(REFUSED), "{policy}");
            assert_eq!(calls.load(Ordering::Acquire), 1, "{policy}");
        }
    }
}

// -----------------------------------------------------------------------------
// Test Utilities
// -----------------------------------------------------------------------------

/// An engine with a tool under `policy`, and how often its gate has run.
async fn engine(declared: &str, policy: &str) -> (Arc<PolicyEngine>, Arc<AtomicUsize>) {
    let calls = Arc::new(AtomicUsize::new(0));
    let engine = Arc::new(PolicyEngine::default());
    engine.register_factory("gate", Box::new(GateFactory(Arc::clone(&calls))));
    register_apl(
        &engine,
        AplOptions {
            dispatch_cache: Arc::new(DispatchCache::new()),
            session_store: Arc::new(MemorySessionStore::new()),
            pdps: Vec::new(),
            pdp_factories: Vec::new(),
            session_store_factories: Vec::new(),
            base_capabilities: None,
        },
    );
    engine
        .load_config_yaml(&format!(
            "plugins:\n  - {{ name: gate, {declared}kind: gate, hooks: [{HOOK}] }}\n\
             routes:\n  - tool: t\n    {policy}\n"
        ))
        .expect("the configuration loads");
    engine.initialize().await.expect("initialize");
    (engine, calls)
}

/// The reason that a call of the tool is denied with, if it is.
async fn call(engine: &PolicyEngine) -> Option<String> {
    let mut message = Message::text(Role::User, "");
    message.content = vec![ContentPart::ToolCall {
        content: ToolCall {
            tool_call_id: "1".to_owned(),
            name: "t".to_owned(),
            arguments: HashMap::from([("x".to_owned(), serde_json::json!("a"))]),
            namespace: None,
        },
    }];
    let extensions = Extensions {
        meta: Some(Arc::new(MetaExtension {
            entity_type: Some("tool".to_owned()),
            entity_name: Some("t".to_owned()),
            ..Default::default()
        })),
        ..Default::default()
    };
    let (result, tasks) = engine
        .invoke_named::<CmfHook>(HOOK, MessagePayload { message }, extensions, None)
        .await;
    tasks.wait_for_background_tasks().await;
    result.violation.map(|violation| violation.reason)
}

/// Refuses every call.
struct Gate {
    config: PluginConfig,
    calls: Arc<AtomicUsize>,
}

#[async_trait]
impl Plugin for Gate {
    fn config(&self) -> &PluginConfig {
        &self.config
    }
}

impl HookHandler<CmfHook> for Gate {
    async fn handle(
        &self,
        _payload: &MessagePayload,
        _extensions: &Extensions,
        _context: &mut PluginContext,
    ) -> PluginResult<MessagePayload> {
        self.calls.fetch_add(1, Ordering::AcqRel);
        PluginResult::deny(PluginViolation::new("gate.refused", REFUSED))
    }
}

struct GateFactory(Arc<AtomicUsize>);

impl PluginFactory for GateFactory {
    fn create(&self, config: &PluginConfig) -> Result<PluginInstance, Box<PluginError>> {
        let plugin = Arc::new(Gate {
            config: config.clone(),
            calls: Arc::clone(&self.0),
        });
        Ok(PluginInstance {
            plugin: Arc::<Gate>::clone(&plugin),
            handlers: vec![(
                HOOK,
                Arc::new(TypedHandlerAdapter::<CmfHook, _>::new(plugin)),
            )],
        })
    }
}
