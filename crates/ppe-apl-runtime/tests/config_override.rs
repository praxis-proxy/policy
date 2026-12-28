// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

// Route-level `config:` override propagation. The unified-config spec
// allows a route to declare `plugins.<name>.config: { ... }` that
// REPLACES (not merges) the plugin's base config for THIS route only.
//
// Under the hood:
//
//   1. `AplConfigVisitor` parses the override into `CompiledRoute.plugin_overrides`.
//   2. `RouteDispatchPlan::build` calls `engine.build_override_entries(name, config, caps, on_error)`.
//   3. praxis-policy-core's `build_override_entries` invokes the plugin factory
//      with the merged `PluginConfig`, calls `initialize()` on the
//      result, and wraps every returned handler in a fresh `PluginRef`
//      with an independent circuit breaker.
//
// These tests prove the value the route declared actually reaches the
// plugin's `Plugin::config()` (factory was called with the override)
// and that the base instance is unaffected when a *separate* route
// uses the base config.

#![allow(
    missing_docs,
    clippy::field_reassign_with_default,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::print_stderr,
    clippy::print_stdout,
    clippy::unwrap_used,
    reason = "test and example code"
)]
use std::sync::Arc;

use async_trait::async_trait;

use praxis_policy_core::cmf::enums::Role;
use praxis_policy_core::cmf::{CmfHook, Message, MessagePayload};
use praxis_policy_core::context::PluginContext;
use praxis_policy_core::engine::PolicyEngine;
use praxis_policy_core::error::{PluginError as CoreError, PluginViolation};
use praxis_policy_core::extensions::MetaExtension;
use praxis_policy_core::factory::{PluginFactory, PluginInstance};
use praxis_policy_core::hooks::adapter::TypedHandlerAdapter;
use praxis_policy_core::hooks::payload::Extensions;
use praxis_policy_core::hooks::trait_def::{HookHandler, PluginResult};
use praxis_policy_core::plugin::{Plugin, PluginConfig};

use praxis_policy_apl_runtime::{AplOptions, DispatchCache, MemorySessionStore, register_apl};

const CONCURRENT_OVERRIDE_POLICY: &str = r#"
engine_settings:
  dispatch: policy
plugins:
  - name: gate
    kind: allowlist-gate
    hooks: [cmf.tool_pre_invoke]
    config:
      allowlist: ["closed"]
routes:
  - tool: tool_b
    plugins:
      gate:
        config:
          allowlist: ["open"]
    authorization:
      pre_invocation:
        - "run(gate)"
"#;

// =====================================================================
// Fixtures
// =====================================================================

/// Plugin that reads its OWN `config.allowlist` (a list of strings) and
/// denies the request unless `"open"` is in the list. The point is that
/// each instance (base vs override) reads from its own
/// `Plugin::config()` — which is set at factory-construction time.
/// If the route override never reaches the factory, the override
/// instance has the base config and the gate behaves the same as base.
struct AllowlistGate {
    cfg: PluginConfig,
    initialized: Arc<std::sync::atomic::AtomicUsize>,
}

impl AllowlistGate {
    fn allowlist(&self) -> Vec<String> {
        self.cfg
            .config
            .as_ref()
            .and_then(|v| v.get("allowlist"))
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|x| x.as_str().map(String::from))
                    .collect()
            })
            .unwrap_or_default()
    }
}

#[async_trait]
impl Plugin for AllowlistGate {
    fn config(&self) -> &PluginConfig {
        &self.cfg
    }

    async fn initialize(&self) -> Result<(), Box<CoreError>> {
        self.initialized
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        tokio::task::yield_now().await;
        Ok(())
    }
}

impl HookHandler<CmfHook> for AllowlistGate {
    async fn handle(
        &self,
        _payload: &MessagePayload,
        _extensions: &Extensions,
        _ctx: &mut PluginContext,
    ) -> PluginResult<MessagePayload> {
        if self.allowlist().iter().any(|s| s == "open") {
            PluginResult::allow()
        } else {
            PluginResult::deny(PluginViolation::new(
                "policy.config_gate",
                format!(
                    "allowlist does not include 'open' — saw {:?}",
                    self.allowlist()
                ),
            ))
        }
    }
}

/// Counts the instances put into service, so we can prove the override
/// route got a *new* instance, not a shared one. Loading also calls the
/// factory once per route override to check it, but never initializes that
/// instance, so it is not counted. Two
/// `mgr.invoke_named` calls against two different routes should
/// trigger exactly two factory calls: one at `load_config` for the
/// base, one at `build_override_entries` for the override route. The
/// dispatch cache memoizes the override entry, so subsequent invokes
/// against the same route don't re-instantiate.
struct AllowlistGateFactory {
    instance_count: Arc<std::sync::atomic::AtomicUsize>,
}

impl PluginFactory for AllowlistGateFactory {
    fn create(&self, config: &PluginConfig) -> Result<PluginInstance, Box<CoreError>> {
        // A gate marked `strict` refuses a lenient `on_error`, and any gate
        // refuses an allowlist naming "rejected", as a real factory refuses
        // settings it cannot run under.
        let settings = config.config.as_ref();
        let strict = settings
            .and_then(|v| v.get("strict"))
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false);
        if strict && config.on_error != praxis_policy_core::plugin::OnError::Fail {
            return Err(Box::new(CoreError::Config {
                message: "a strict gate needs `on_error: fail`".to_owned(),
            }));
        }
        let rejected = settings
            .and_then(|v| v.get("allowlist"))
            .and_then(serde_json::Value::as_array)
            .is_some_and(|list| list.iter().any(|item| item == "rejected"));
        if rejected {
            return Err(Box::new(CoreError::Config {
                message: "the allowlist is rejected".to_owned(),
            }));
        }
        let plugin = Arc::new(AllowlistGate {
            cfg: config.clone(),
            initialized: Arc::clone(&self.instance_count),
        });
        Ok(PluginInstance {
            plugin: plugin.clone(),
            handlers: vec![(
                "cmf.tool_pre_invoke",
                Arc::new(TypedHandlerAdapter::<CmfHook, _>::new(plugin)),
            )],
        })
    }
}

// =====================================================================
// Helpers
// =====================================================================

fn cmf_payload() -> MessagePayload {
    MessagePayload {
        message: Message::text(Role::User, "x"),
    }
}

fn meta_for_tool(name: &str) -> MetaExtension {
    let mut meta = MetaExtension::default();
    meta.entity_type = Some("tool".to_owned());
    meta.entity_name = Some(name.to_owned());
    meta
}

async fn build_manager(yaml: &str) -> (Arc<PolicyEngine>, Arc<std::sync::atomic::AtomicUsize>) {
    let instance_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let mgr = Arc::new(PolicyEngine::default());
    mgr.register_factory(
        "allowlist-gate",
        Box::new(AllowlistGateFactory {
            instance_count: Arc::clone(&instance_count),
        }),
    );
    register_apl(
        &mgr,
        AplOptions {
            dispatch_cache: Arc::new(DispatchCache::new()),
            session_store: Arc::new(MemorySessionStore::new()),
            pdps: Vec::new(),
            pdp_factories: Vec::new(),
            session_store_factories: Vec::new(),
            base_capabilities: None,
        },
    );
    mgr.load_config_yaml(yaml).expect("load_config_yaml");
    mgr.initialize().await.expect("initialize");
    (mgr, instance_count)
}

// =====================================================================
// Scenarios
// =====================================================================

/// Base config: `allowlist: ["closed"]` → plugin denies. Route
/// `tool_a` doesn't override, so it uses the base — should deny.
/// Route `tool_b` overrides `allowlist: ["open"]` → factory builds a
/// new instance with that config → plugin allows. Proves the override
/// reaches the factory and the new instance reads it.
#[tokio::test]
async fn config_override_replaces_base_config_for_route() {
    const YAML: &str = r#"
engine_settings:
  dispatch: policy
plugins:
  - name: gate
    kind: allowlist-gate
    hooks: [cmf.tool_pre_invoke]
    config:
      allowlist: ["closed"]
routes:
  - tool: tool_a
    authorization:
      pre_invocation:
        - "run(gate)"
  - tool: tool_b
    plugins:
      gate:
        config:
          allowlist: ["open"]
    authorization:
      pre_invocation:
        - "run(gate)"
"#;
    let (mgr, instance_count) = build_manager(YAML).await;

    // tool_a uses the base config → denies.
    let ext_a = Extensions {
        meta: Some(Arc::new(meta_for_tool("tool_a"))),
        ..Default::default()
    };
    let (res_a, _) = mgr
        .invoke_named::<CmfHook>("cmf.tool_pre_invoke", cmf_payload(), ext_a, None)
        .await;
    let v = res_a
        .violation
        .expect("base config has no 'open' — should deny");
    assert_eq!(v.code, "policy.config_gate");
    assert!(
        v.reason.contains("\"closed\""),
        "violation should report the base allowlist, got: {}",
        v.reason
    );

    // tool_b uses the override → allows.
    let ext_b = Extensions {
        meta: Some(Arc::new(meta_for_tool("tool_b"))),
        ..Default::default()
    };
    let (res_b, _) = mgr
        .invoke_named::<CmfHook>("cmf.tool_pre_invoke", cmf_payload(), ext_b, None)
        .await;
    assert!(
        res_b.continue_processing,
        "override should allow — violation: {:?}",
        res_b.violation
    );

    // Factory invoked exactly twice: once at load_config for the base,
    // once at build_override_entries for tool_b. tool_a doesn't override,
    // so no extra call. Subsequent invokes hit the dispatch cache.
    assert_eq!(
        instance_count.load(std::sync::atomic::Ordering::SeqCst),
        2,
        "expected one factory call for base + one for override; \
         a different count means caching / override path is wrong"
    );
}

/// An override is for the plugin, wherever the request's policy runs it. That
/// includes the steps that a default, a group or a route takes over from
/// `global`.
#[tokio::test]
async fn an_override_reaches_the_steps_of_the_global_policy() {
    const OPEN: &str = "plugins: { gate: { config: { allowlist: [open] } } }";
    for place in ["nowhere", "default", "group", "route"] {
        let at = |here| if place == here { OPEN } else { "" };
        let (mgr, _instances) = build_manager(&format!(
            "
engine_settings:
  dispatch: policy
plugins:
  - name: gate
    kind: allowlist-gate
    hooks: [cmf.tool_pre_invoke]
    config:
      allowlist: [closed]
global:
  authorization:
    pre_invocation: [run(gate)]
  defaults:
    tool: {{ {} }}
groups:
  team: {{ {} }}
routes:
  - tool: tool_a
    groups: team
    {}
",
            at("default"),
            at("group"),
            at("route"),
        ))
        .await;
        let ext = Extensions {
            meta: Some(Arc::new(meta_for_tool("tool_a"))),
            ..Default::default()
        };
        let (result, _bg) = mgr
            .invoke_named::<CmfHook>("cmf.tool_pre_invoke", cmf_payload(), ext, None)
            .await;
        assert_eq!(result.continue_processing, place != "nowhere", "{place}");
    }
}

/// Run `tool_b` twice. The dispatch cache must memoize the override
/// instance built on the first call so the second call doesn't trigger
/// another factory invocation. Two routes with overrides should still
/// produce exactly 1 + N instances (base + one per overriding route),
/// regardless of how many invokes hit each route.
#[tokio::test]
async fn dispatch_cache_memoizes_override_instances() {
    const YAML: &str = r#"
engine_settings:
  dispatch: policy
plugins:
  - name: gate
    kind: allowlist-gate
    hooks: [cmf.tool_pre_invoke]
    config:
      allowlist: ["closed"]
routes:
  - tool: tool_b
    plugins:
      gate:
        config:
          allowlist: ["open"]
    authorization:
      pre_invocation:
        - "run(gate)"
"#;
    let (mgr, instance_count) = build_manager(YAML).await;

    let ext = Extensions {
        meta: Some(Arc::new(meta_for_tool("tool_b"))),
        ..Default::default()
    };

    // Three invokes against tool_b. The factory should fire once for
    // the base (at load_config) and once for the override (at the
    // first dispatch); the second + third dispatches hit the cache.
    for _ in 0..3 {
        let (res, _) = mgr
            .invoke_named::<CmfHook>("cmf.tool_pre_invoke", cmf_payload(), ext.clone(), None)
            .await;
        assert!(res.continue_processing, "{:?}", res.violation);
    }

    assert_eq!(
        instance_count.load(std::sync::atomic::Ordering::SeqCst),
        2,
        "factory should be called exactly twice across three invokes — \
         the dispatch cache must reuse the override instance after the \
         first build"
    );
}

/// Override only `on_error` (no `config:`). Per the spec, this should
/// take the fast path inside `build_override_entries`: shared base
/// plugin Arc, fresh `PluginRef` with merged `TrustedConfig`. Loading
/// checks the override through the factory, but no second instance is
/// put into service.
#[tokio::test]
async fn caps_only_override_does_not_reinstantiate() {
    const YAML: &str = r#"
engine_settings:
  dispatch: policy
plugins:
  - name: gate
    kind: allowlist-gate
    hooks: [cmf.tool_pre_invoke]
    config:
      allowlist: ["open"]
routes:
  - tool: tool_c
    plugins:
      gate:
        on_error: ignore
    authorization:
      pre_invocation:
        - "run(gate)"
"#;
    let (mgr, instance_count) = build_manager(YAML).await;

    let ext = Extensions {
        meta: Some(Arc::new(meta_for_tool("tool_c"))),
        ..Default::default()
    };
    let (res, _) = mgr
        .invoke_named::<CmfHook>("cmf.tool_pre_invoke", cmf_payload(), ext, None)
        .await;
    assert!(res.continue_processing);

    // Only the base instance is in service. The override only changes
    // on_error, so the shared-base PluginRef path fires and the route
    // variant gets no instance of its own.
    assert_eq!(
        instance_count.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "caps/on_error-only override must NOT build its own instance; \
         doing so would burn resources for a trivial config diff"
    );
}

// ---------------------------------------------------------------------
// Extended coverage — two routes with distinct config overrides for
// the same plugin, and on_error-override plumbing verification.
// ---------------------------------------------------------------------

/// Two routes (`tool_a`, `tool_b`) reference the same plugin (`gate`)
/// with DIFFERENT config overrides. The dispatch cache must produce
/// two independent instances, one per route, each carrying its own
/// override config — proves the cache key (`route_key`) keeps the
/// instances separate. Verified by the per-route runtime behavior
/// AND by the factory-call count: base + `override_a` + `override_b` = 3.
#[tokio::test]
async fn two_routes_with_distinct_overrides_produce_distinct_instances() {
    const YAML: &str = r#"
engine_settings:
  dispatch: policy
plugins:
  - name: gate
    kind: allowlist-gate
    hooks: [cmf.tool_pre_invoke]
    config:
      allowlist: ["closed"]
routes:
  - tool: tool_a
    plugins:
      gate:
        config:
          allowlist: ["alpha"]
    authorization:
      pre_invocation:
        - "run(gate)"
  - tool: tool_b
    plugins:
      gate:
        config:
          allowlist: ["open"]
    authorization:
      pre_invocation:
        - "run(gate)"
"#;
    let (mgr, instance_count) = build_manager(YAML).await;

    // tool_a override: allowlist=["alpha"] — gate denies (no "open").
    let ext_a = Extensions {
        meta: Some(Arc::new(meta_for_tool("tool_a"))),
        ..Default::default()
    };
    let (res_a, _) = mgr
        .invoke_named::<CmfHook>("cmf.tool_pre_invoke", cmf_payload(), ext_a, None)
        .await;
    let v_a = res_a
        .violation
        .expect("tool_a override has no 'open' — should deny");
    assert!(
        v_a.reason.contains("\"alpha\""),
        "tool_a violation should report its own override allowlist (alpha), got: {}",
        v_a.reason,
    );

    // tool_b override: allowlist=["open"] — gate allows.
    let ext_b = Extensions {
        meta: Some(Arc::new(meta_for_tool("tool_b"))),
        ..Default::default()
    };
    let (res_b, _) = mgr
        .invoke_named::<CmfHook>("cmf.tool_pre_invoke", cmf_payload(), ext_b, None)
        .await;
    assert!(
        res_b.continue_processing,
        "tool_b override has 'open' — should allow: {:?}",
        res_b.violation,
    );

    // Factory invocation count: base (at load_config) + tool_a
    // override (at first tool_a dispatch) + tool_b override (at first
    // tool_b dispatch). Three total — proves the cache holds two
    // distinct instances rather than collapsing them.
    assert_eq!(
        instance_count.load(std::sync::atomic::Ordering::SeqCst),
        3,
        "expected 3 factory calls (base + tool_a override + tool_b override); \
         a smaller count means overrides collapsed across routes",
    );
}

#[tokio::test]
async fn concurrent_first_requests_share_one_override_per_generation() {
    let (manager, instance_count) = build_manager(CONCURRENT_OVERRIDE_POLICY).await;
    for generation in 0..2 {
        if generation > 0 {
            let previous = manager.config_generation();
            manager.remove_route_annotation("tool", "unused", None, "cmf.tool_pre_invoke");
            assert!(
                manager.config_generation() > previous,
                "route annotation changes must invalidate cached plans"
            );
        }
        let mut tasks = tokio::task::JoinSet::new();
        for _ in 0..20 {
            let manager = Arc::clone(&manager);
            tasks.spawn(async move {
                let extensions = Extensions {
                    meta: Some(Arc::new(meta_for_tool("tool_b"))),
                    ..Default::default()
                };
                let (result, _) = manager
                    .invoke_named::<CmfHook>("cmf.tool_pre_invoke", cmf_payload(), extensions, None)
                    .await;
                assert!(result.continue_processing, "{:?}", result.violation);
            });
        }
        while let Some(result) = tasks.join_next().await {
            result.expect("request task completes");
        }
        assert_eq!(
            instance_count.load(std::sync::atomic::Ordering::SeqCst),
            generation + 2,
            "one base instance plus one shared override instance per generation"
        );
    }
}

/// Override changes `on_error` only — sanity-check that the override
/// VALUE actually lands on the per-route plugin entry's `trusted_config`,
/// not just that the factory wasn't re-invoked.
///
/// Counterpart to `caps_only_override_does_not_reinstantiate` (which
/// only checks the perf optimization). This test verifies the
/// PLUMBING: build the plan with and without an `on_error` override,
/// then read the resolved entry's `trusted_config` to confirm the
/// override actually flowed through (`Ignore`) vs the base default
/// (`Fail`).
#[tokio::test]
async fn on_error_override_plumbs_through_to_trusted_config() {
    use std::collections::HashMap;

    use praxis_policy_apl_core::plugin_decl::{PluginDeclaration, PluginOverride, PluginRegistry};
    use praxis_policy_apl_core::rules::{CompiledRoute, Effect};
    use praxis_policy_apl_runtime::{DispatchCache, RouteDispatchPlan};
    use praxis_policy_core::plugin::OnError;

    // Single-plugin praxis-policy-core config — load it via the engine so the
    // plugin is registered. No APL visitor / routes wiring needed —
    // we'll build the routes manually below to focus on what the
    // dispatch plan does with overrides.
    const YAML: &str = r#"
engine_settings:
  dispatch: hooks
plugins:
  - name: gate
    kind: allowlist-gate
    hooks: [cmf.tool_pre_invoke]
    config:
      allowlist: ["open"]
"#;
    let (mgr, _) = build_manager(YAML).await;

    // Construct the APL plugin registry by hand, the way a document's root
    // `plugins:` block would supply it. `RouteDispatchPlan::build` consults this
    // to know which plugins to resolve through praxis-policy-core.
    let mut registry = PluginRegistry::new();
    registry.insert(
        "gate".to_owned(),
        PluginDeclaration {
            name: "gate".to_owned(),
            kind: "allowlist-gate".to_owned(),
            hooks: vec!["cmf.tool_pre_invoke".to_owned()],
            capabilities: Vec::new(),
            config: None,
            on_error: None,
            extra: HashMap::new(),
        },
    );

    let cache = DispatchCache::new();

    // Override route — sets `on_error: ignore` only.
    let mut route_override = CompiledRoute::default();
    route_override.route_key = "override-route".into();
    route_override.pre_invocation.push(Effect::Plugin {
        name: "gate".into(),
    });
    let mut override_block = PluginOverride::default();
    override_block.on_error = Some("ignore".into());
    route_override
        .plugin_overrides
        .insert("gate".to_owned(), override_block);
    let plan_override: std::sync::Arc<RouteDispatchPlan> = cache
        .get_or_build(&Arc::new(route_override), &registry, &mgr)
        .await;
    let entry_override = plan_override
        .plugins
        .get("gate")
        .expect("gate must resolve on override route")
        .entries_by_hook
        .values()
        .next()
        .expect("override route entry present");
    assert_eq!(
        entry_override.plugin_ref.trusted_config().on_error,
        OnError::Ignore,
        "override route should carry on_error=Ignore on its entry",
    );

    // Base-config route — no overrides; should carry default Fail.
    let mut route_base = CompiledRoute::default();
    route_base.route_key = "base-route".into();
    route_base.pre_invocation.push(Effect::Plugin {
        name: "gate".into(),
    });
    let plan_base = cache
        .get_or_build(&Arc::new(route_base), &registry, &mgr)
        .await;
    let entry_base = plan_base
        .plugins
        .get("gate")
        .expect("gate must resolve on base route")
        .entries_by_hook
        .values()
        .next()
        .expect("base route entry present");
    assert_eq!(
        entry_base.plugin_ref.trusted_config().on_error,
        OnError::Fail,
        "base route should carry the default on_error=Fail",
    );
}

/// A route `plugins:` override is checked by the plugin's factory at load, as
/// the plugin's own entry is. An `on_error`-only override, which runs without
/// a factory call, cannot set a value the factory refuses, an unknown
/// `on_error` is refused rather than dropped, and a framework-only capability
/// cannot be granted.
#[test]
fn a_route_override_the_factory_refuses_fails_the_load() {
    for (route_override, expected) in [
        ("on_error: ignore", "a strict gate needs `on_error: fail`"),
        ("on_error: disable", "a strict gate needs `on_error: fail`"),
        (
            "config:\n          allowlist: [\"rejected\"]",
            "the allowlist is rejected",
        ),
        ("on_error: lenient", "unknown `on_error: lenient`"),
        (
            "capabilities: [__framework_publish_metadata]",
            "granted only by the framework",
        ),
    ] {
        let yaml = format!(
            r#"
engine_settings:
  dispatch: policy
plugins:
  - name: gate
    kind: allowlist-gate
    hooks: [cmf.tool_pre_invoke]
    config:
      strict: true
      allowlist: ["open"]
routes:
  - tool: tool_a
    plugins:
      gate:
        {route_override}
    authorization:
      pre_invocation:
        - "run(gate)"
"#
        );
        let mgr = Arc::new(PolicyEngine::default());
        mgr.register_factory(
            "allowlist-gate",
            Box::new(AllowlistGateFactory {
                instance_count: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            }),
        );
        register_apl(
            &mgr,
            AplOptions {
                dispatch_cache: Arc::new(DispatchCache::new()),
                session_store: Arc::new(MemorySessionStore::new()),
                pdps: Vec::new(),
                pdp_factories: Vec::new(),
                session_store_factories: Vec::new(),
                base_capabilities: None,
            },
        );
        let Err(e) = mgr.load_config_yaml(&yaml) else {
            panic!("the override must fail the load:\n{yaml}")
        };
        assert!(e.to_string().contains(expected), "{e}");
    }
}
