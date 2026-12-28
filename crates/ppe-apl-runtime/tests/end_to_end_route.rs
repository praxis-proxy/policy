// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

// End-to-end integration: APL YAML config → `compile_test_policy` →
// `evaluate_route` → `CmfPluginInvoker::invoke` → typed PPE dispatch
// via `invoke_named::<CmfHook>` → real plugin handler → result mapped
// back through praxis-policy-apl-core's `Decision`.
//
// This is the load-bearing test for v0 — it proves praxis-policy-apl-core +
// praxis-policy-apl-runtime + praxis-policy-core compose through their public surfaces.
//
// The earlier `cmf_invoker_dispatch.rs` exercised the invoker
// directly. This file goes one layer up: the host writes a tiny APL
// route YAML, the evaluator drives the route, and the invoker is the
// only thing that translates plugin-named steps into CMF hook calls.

#![allow(
    missing_docs,
    clippy::needless_raw_string_hashes,
    clippy::field_reassign_with_default,
    clippy::needless_raw_strings,
    trivial_casts,
    clippy::expect_used,
    clippy::get_unwrap,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::print_stderr,
    clippy::print_stdout,
    clippy::unwrap_used,
    reason = "test and example code"
)]
use std::collections::HashMap;
use std::num::NonZeroUsize;
use std::sync::{Arc, Weak};
use std::time::Duration;

use async_trait::async_trait;
use praxis_policy_core::cmf::enums::Role;
use praxis_policy_core::cmf::{
    CmfHook, ContentPart, Message, MessagePayload, ToolCall, ToolResult,
};
use praxis_policy_core::context::PluginContext;
use praxis_policy_core::engine::PolicyEngine;
use praxis_policy_core::error::{PluginError as CoreError, PluginViolation};
use praxis_policy_core::executor::PipelineResult;
use praxis_policy_core::factory::{PluginFactory, PluginInstance};
use praxis_policy_core::hooks::adapter::TypedHandlerAdapter;
use praxis_policy_core::hooks::payload::Extensions;
use praxis_policy_core::hooks::trait_def::{HookHandler, PluginResult};
use praxis_policy_core::pdp::{CachedPdpResolver, DecisionCacheConfig};
use praxis_policy_core::plugin::{Plugin, PluginConfig};

use praxis_policy_apl_core::pipeline::TaintScope;
use praxis_policy_apl_core::test_util::compile_test_policy;
use praxis_policy_apl_core::{
    AttributeBag, AttributeTree, Decision, MAX_STRUCTURED_DEPTH, NoopDelegationInvoker,
    NoopElicitationInvoker, PdpCall, PdpDecision, PdpDialect, PdpError, PdpResolver, RoutePayload,
    evaluate_route, route::StructuredInput,
};

use praxis_policy_apl_runtime::{
    AplOptions, CmfPluginInvoker, DispatchCache, MemorySessionStore, SessionStore,
    SessionStoreError, register_apl,
};

// Build Extensions carrying a client/upstream session id (tier-0) AND an
// authenticated subject, and return the session-store key the resolver
// derives for them. Tier-0 session ids are subject-bound, so these tests must key the store by the resolved value rather
// than the raw string they supply.
fn session_ext_and_key(session_id: &str, subject_id: &str) -> (Extensions, String) {
    let mut agent = praxis_policy_core::extensions::AgentExtension::default();
    agent.session_id = Some(session_id.into());
    let mut subject = praxis_policy_core::extensions::SubjectExtension::default();
    subject.id = Some(subject_id.into());
    let ext = Extensions {
        agent: Some(Arc::new(agent)),
        security: Some(Arc::new(
            praxis_policy_core::extensions::SecurityExtension {
                subject: Some(subject),
                ..Default::default()
            },
        )),
        ..Default::default()
    };
    let key = praxis_policy_apl_runtime::session_resolver::resolve_session(&ext)
        .expect("session id hashing succeeds")
        .expect("subject-bound session resolves")
        .0;
    (ext, key)
}

// ---------------------------------------------------------------------
// Stub PDP — praxis-policy-apl-core requires `&dyn PdpResolver`, but no scenario in
// this file exercises a PDP step, so an always-allow stub is enough.
// ---------------------------------------------------------------------

struct AllowPdp;

#[async_trait]
impl PdpResolver for AllowPdp {
    fn dialect(&self) -> PdpDialect {
        PdpDialect::Cedar
    }
    async fn evaluate(
        &self,
        _call: &PdpCall,
        _bag: &AttributeBag,
    ) -> Result<PdpDecision, PdpError> {
        Ok(PdpDecision {
            cacheable: true,
            decision: Decision::Allow,
            diagnostics: vec![],
        })
    }
}

// ---------------------------------------------------------------------
// Test CMF plugins — minimal handlers registered on `cmf.tool_pre_invoke`
// (the hook `CmfPluginInvoker` dispatches `PluginInvocation::Step` to
// by default). Duplicated from `cmf_invoker_dispatch.rs` because cargo
// test files don't share modules without a `tests/common/` layout, and
// the fixtures are tiny enough that mild duplication beats the layout
// churn for v0.
// ---------------------------------------------------------------------

struct AllowPlugin {
    cfg: PluginConfig,
}

#[async_trait]
impl Plugin for AllowPlugin {
    fn config(&self) -> &PluginConfig {
        &self.cfg
    }
}

impl HookHandler<CmfHook> for AllowPlugin {
    async fn handle(
        &self,
        _payload: &MessagePayload,
        _extensions: &Extensions,
        _ctx: &mut PluginContext,
    ) -> PluginResult<MessagePayload> {
        PluginResult::allow()
    }
}

struct AllowPluginFactory;
impl PluginFactory for AllowPluginFactory {
    fn create(&self, config: &PluginConfig) -> Result<PluginInstance, Box<CoreError>> {
        let plugin = Arc::new(AllowPlugin {
            cfg: config.clone(),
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

struct DenyPlugin {
    cfg: PluginConfig,
}

#[async_trait]
impl Plugin for DenyPlugin {
    fn config(&self) -> &PluginConfig {
        &self.cfg
    }
}

impl HookHandler<CmfHook> for DenyPlugin {
    async fn handle(
        &self,
        _payload: &MessagePayload,
        _extensions: &Extensions,
        _ctx: &mut PluginContext,
    ) -> PluginResult<MessagePayload> {
        PluginResult::deny(PluginViolation::new(
            "policy.forbidden",
            "scope-gate fixture denied this call",
        ))
    }
}

struct DenyPluginFactory;
impl PluginFactory for DenyPluginFactory {
    fn create(&self, config: &PluginConfig) -> Result<PluginInstance, Box<CoreError>> {
        let plugin = Arc::new(DenyPlugin {
            cfg: config.clone(),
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

// ---------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------

async fn manager_with(kind: &str, factory: Box<dyn PluginFactory>) -> Arc<PolicyEngine> {
    let mgr = PolicyEngine::default();
    mgr.register_factory(kind, factory);
    let yaml = format!(
        "engine_settings:\n  dispatch: hooks\nplugins:\n  - name: {kind}\n    kind: {kind}\n"
    );
    let cfg = praxis_policy_core::config::parse_config(&yaml).expect("parse_config");
    mgr.load_config(cfg).expect("load_config");
    mgr.initialize().await.expect("initialize");
    Arc::new(mgr)
}

fn empty_payload() -> RoutePayload {
    RoutePayload::new(serde_json::json!({}))
}

fn cmf_payload() -> MessagePayload {
    MessagePayload {
        message: Message::text(Role::User, "irrelevant for v0 step-only test"),
    }
}

// ---------------------------------------------------------------------
// Scenarios
// ---------------------------------------------------------------------

/// Route with one policy step `run(scope-gate)`. The PPE plugin
/// registered under that name returns `allow()`. `evaluate_route` must
/// therefore return `Decision::Allow` end-to-end. The hook name is now
/// resolved from the root `plugins:` block in YAML — no hardcoded
/// defaults on the invoker.
#[tokio::test]
async fn route_with_allow_plugin_evaluates_allow() {
    const YAML: &str = r#"
plugins:
  - name: scope-gate
    kind: scope-gate
    hooks: [cmf.tool_pre_invoke]
route:
  authorization:
    pre_invocation:
      - "run(scope-gate)"
"#;

    let mgr = manager_with("scope-gate", Box::new(AllowPluginFactory)).await;
    let cfg = compile_test_policy("get_weather", YAML).expect("compile_test_policy");
    let route = &Arc::new(cfg.route.clone());
    let cache = DispatchCache::new();
    let plan = cache.get_or_build(route, &cfg.plugins, &mgr).await;
    let invoker = Arc::new(
        CmfPluginInvoker::for_request(
            mgr,
            Extensions::default(),
            cmf_payload(),
            plan,
            Arc::new(MemorySessionStore::new()),
        )
        .await
        .expect("for_request"),
    );

    let mut bag = AttributeBag::new();
    let mut payload = empty_payload();
    let decision = evaluate_route(
        route,
        &mut bag,
        &mut payload,
        &(Arc::new(AllowPdp) as Arc<dyn praxis_policy_apl_core::PdpResolver>),
        &(invoker.clone() as Arc<dyn praxis_policy_apl_core::PluginInvoker>),
        &(Arc::new(NoopDelegationInvoker) as Arc<dyn praxis_policy_apl_core::DelegationInvoker>),
        &(Arc::new(NoopElicitationInvoker) as Arc<dyn praxis_policy_apl_core::ElicitationInvoker>),
    )
    .await;

    assert_eq!(decision.decision, Decision::Allow);
    assert!(decision.taints.is_empty());
    assert!(!decision.args_modified);
    assert!(!decision.result_modified);
}

/// Same route shape, but the PPE plugin denies. `evaluate_route` must
/// surface that as `Decision::Deny` with the violation reason + code
/// flowed through `CmfPluginInvoker`.
#[tokio::test]
async fn route_with_deny_plugin_surfaces_violation_through_route_decision() {
    const YAML: &str = r#"
plugins:
  - name: scope-gate
    kind: scope-gate
    hooks: [cmf.tool_pre_invoke]
route:
  authorization:
    pre_invocation:
      - "run(scope-gate)"
"#;

    let mgr = manager_with("scope-gate", Box::new(DenyPluginFactory)).await;
    let cfg = compile_test_policy("get_weather", YAML).expect("compile_test_policy");
    let route = &Arc::new(cfg.route.clone());
    let cache = DispatchCache::new();
    let plan = cache.get_or_build(route, &cfg.plugins, &mgr).await;
    let invoker = Arc::new(
        CmfPluginInvoker::for_request(
            mgr,
            Extensions::default(),
            cmf_payload(),
            plan,
            Arc::new(MemorySessionStore::new()),
        )
        .await
        .expect("for_request"),
    );

    let mut bag = AttributeBag::new();
    let mut payload = empty_payload();
    let decision = evaluate_route(
        route,
        &mut bag,
        &mut payload,
        &(Arc::new(AllowPdp) as Arc<dyn praxis_policy_apl_core::PdpResolver>),
        &(invoker.clone() as Arc<dyn praxis_policy_apl_core::PluginInvoker>),
        &(Arc::new(NoopDelegationInvoker) as Arc<dyn praxis_policy_apl_core::DelegationInvoker>),
        &(Arc::new(NoopElicitationInvoker) as Arc<dyn praxis_policy_apl_core::ElicitationInvoker>),
    )
    .await;

    match decision.decision {
        Decision::Deny {
            reason,
            rule_source,
        } => {
            assert_eq!(
                reason.as_deref(),
                Some("scope-gate fixture denied this call"),
                "violation reason should flow back through CmfPluginInvoker → \
                 PluginOutcome → evaluate_steps → RouteDecision"
            );
            assert_eq!(rule_source, "policy.forbidden");
        },
        other => panic!("expected Decision::Deny, got {other:?}"),
    }
}

// ---------------------------------------------------------------------
// Taint extraction — plugin adds a security label via cow_copy +
// modify_extensions; invoker diffs labels, surfaces the new ones as
// TaintEvent in PluginOutcome.taints. evaluate_steps accumulates them
// into RouteDecision.taints. SessionStore receives the new label via
// persist_session.
// ---------------------------------------------------------------------

struct TaintingPlugin {
    cfg: PluginConfig,
}

#[async_trait]
impl Plugin for TaintingPlugin {
    fn config(&self) -> &PluginConfig {
        &self.cfg
    }
}

impl HookHandler<CmfHook> for TaintingPlugin {
    async fn handle(
        &self,
        _payload: &MessagePayload,
        extensions: &Extensions,
        _ctx: &mut PluginContext,
    ) -> PluginResult<MessagePayload> {
        // cow_copy gives an OwnedExtensions handle inheriting any write
        // tokens the executor set up (append_labels grants the
        // labels_write_token automatically because the registration
        // declares the capability).
        let mut owned = extensions.cow_copy();
        let security = owned.security.get_or_insert_with(Default::default);
        security.add_label("PII");
        PluginResult::modify_extensions(owned)
    }
}

struct TaintingPluginFactory;
impl PluginFactory for TaintingPluginFactory {
    fn create(&self, config: &PluginConfig) -> Result<PluginInstance, Box<CoreError>> {
        let plugin = Arc::new(TaintingPlugin {
            cfg: config.clone(),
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

/// Build a engine whose registered plugin has `append_labels` capability,
/// without which the executor would refuse the modified labels on the way
/// out (label monotonicity is enforced under the write-token system).
async fn tainting_manager() -> Arc<PolicyEngine> {
    let mgr = PolicyEngine::default();
    mgr.register_factory("tagger", Box::new(TaintingPluginFactory));
    let yaml = "engine_settings:\n  dispatch: hooks\nplugins:\n  - name: tagger\n    \
                kind: tagger\n    capabilities: [append_labels, read_labels]\n";
    let cfg = praxis_policy_core::config::parse_config(yaml).expect("parse_config");
    mgr.load_config(cfg).expect("load_config");
    mgr.initialize().await.expect("initialize");
    Arc::new(mgr)
}

#[tokio::test]
async fn route_plugin_emitting_label_surfaces_taint_and_persists_to_session() {
    const YAML: &str = r#"
plugins:
  - name: tagger
    kind: tagger
    hooks: [cmf.tool_pre_invoke]
    capabilities: [append_labels, read_labels]
route:
  authorization:
    pre_invocation:
      - "run(tagger)"
"#;

    let mgr = tainting_manager().await;
    let cfg = compile_test_policy("classify", YAML).expect("compile_test_policy");
    let route = &Arc::new(cfg.route.clone());
    let cache = DispatchCache::new();
    let plan = cache.get_or_build(route, &cfg.plugins, &mgr).await;

    // Session id pinned via tier-0 (agent.session_id) plus a subject, so the
    // store key is the deterministic subject-bound hash the resolver derives.
    let (extensions, session_key) = session_ext_and_key("sess-taint-test", "alice");

    let session_store = Arc::new(MemorySessionStore::new());
    let invoker = Arc::new(
        CmfPluginInvoker::for_request(mgr, extensions, cmf_payload(), plan, session_store.clone())
            .await
            .expect("for_request"),
    );

    let mut bag = AttributeBag::new();
    let mut payload = empty_payload();
    let decision = evaluate_route(
        route,
        &mut bag,
        &mut payload,
        &(Arc::new(AllowPdp) as Arc<dyn praxis_policy_apl_core::PdpResolver>),
        &(invoker.clone() as Arc<dyn praxis_policy_apl_core::PluginInvoker>),
        &(Arc::new(NoopDelegationInvoker) as Arc<dyn praxis_policy_apl_core::DelegationInvoker>),
        &(Arc::new(NoopElicitationInvoker) as Arc<dyn praxis_policy_apl_core::ElicitationInvoker>),
    )
    .await;

    // Decision flows through allow (plugin's modify_extensions doesn't
    // halt the pipeline).
    assert_eq!(decision.decision, Decision::Allow);

    // The label-emit traveled the full path:
    //   plugin.handle → modify_extensions →
    //   PipelineResult.modified_extensions →
    //   CmfPluginInvoker.invoke (label diff) →
    //   PluginOutcome.taints →
    //   evaluate_steps_inner accumulator →
    //   StepsEvaluation.taints →
    //   evaluate_route → RouteDecision.taints
    assert_eq!(
        decision.taints.len(),
        1,
        "expected one taint event from tagger plugin"
    );
    let event = &decision.taints[0];
    assert_eq!(event.label, "PII");
    assert_eq!(event.scopes, vec![TaintScope::Session]);

    // SessionStore persistence — host calls persist_session after route
    // evaluation; new labels (vs the post-hydration snapshot) land in
    // the store under the request's session_id.
    invoker.persist_session().await.expect("persist_session");
    let stored = session_store
        .load_labels(&session_key)
        .await
        .expect("load_labels");
    assert_eq!(stored, vec!["PII".to_owned()]);
}

#[tokio::test]
async fn session_store_hydrates_labels_at_request_start() {
    // Pre-seed the session store with a label, then verify the invoker
    // hydrates it into extensions.security.labels at for_request time
    // (so the first plugin call sees the accumulated session state).
    // Subject-bound session key: pre-seed under the resolved key.
    let (extensions, session_key) = session_ext_and_key("sess-existing", "alice");
    let session_store = Arc::new(MemorySessionStore::new());
    session_store
        .append_labels(&session_key, &["PRIOR".to_owned()])
        .await
        .expect("append_labels");

    let mgr = tainting_manager().await;
    let yaml = r#"
plugins:
  - name: tagger
    kind: tagger
    hooks: [cmf.tool_pre_invoke]
    capabilities: [append_labels, read_labels]
route:
  authorization:
    pre_invocation:
      - "run(tagger)"
"#;
    let cfg = compile_test_policy("classify", yaml).expect("compile_test_policy");
    let route = &Arc::new(cfg.route.clone());
    let plan = DispatchCache::new()
        .get_or_build(route, &cfg.plugins, &mgr)
        .await;

    let invoker = Arc::new(
        CmfPluginInvoker::for_request(mgr, extensions, cmf_payload(), plan, session_store.clone())
            .await
            .expect("for_request"),
    );

    // Hydrated labels should be observable on the invoker's extensions.
    let snapshot = invoker.current_extensions().await;
    let security = snapshot
        .security
        .expect("hydration creates security extension");
    assert!(
        security.has_label("PRIOR"),
        "hydration should pull PRIOR from session store"
    );

    // Now drive a route — tagger adds PII. After persist, the store has
    // both PRIOR (from hydration) and PII (newly emitted).
    let mut bag = AttributeBag::new();
    let mut payload = empty_payload();
    let decision = evaluate_route(
        route,
        &mut bag,
        &mut payload,
        &(Arc::new(AllowPdp) as Arc<dyn praxis_policy_apl_core::PdpResolver>),
        &(invoker.clone() as Arc<dyn praxis_policy_apl_core::PluginInvoker>),
        &(Arc::new(NoopDelegationInvoker) as Arc<dyn praxis_policy_apl_core::DelegationInvoker>),
        &(Arc::new(NoopElicitationInvoker) as Arc<dyn praxis_policy_apl_core::ElicitationInvoker>),
    )
    .await;
    assert_eq!(decision.decision, Decision::Allow);

    // Only the NEW label (PII) shows up as a taint — PRIOR was already
    // present before the plugin ran, so it's not a fresh emission.
    assert_eq!(decision.taints.len(), 1);
    assert_eq!(decision.taints[0].label, "PII");

    invoker.persist_session().await.expect("persist_session");
    let mut stored = session_store
        .load_labels(&session_key)
        .await
        .expect("load_labels");
    stored.sort();
    assert_eq!(stored, vec!["PII".to_owned(), "PRIOR".to_owned()]);
}

/// Proof: an APL `taint(audit, session)` step lands the
/// label in `security.labels` (via `apply_session_taints`) AND the
/// `SessionStore` (via `persist_session`). No plugin is involved — the
/// taint comes from the YAML, not from any handler's `modify_extensions`.
/// This is the load-bearing end-to-end test for the
/// "policy with side-effects" pitch: writing `taint(...)` in YAML
/// actually causes the session to be permanently labelled.
#[tokio::test]
async fn apl_taint_step_lands_in_security_labels_and_persists() {
    const YAML: &str = r#"
route:
  authorization:
    pre_invocation:
      - "taint(audit, session)"
"#;

    let mgr = manager_with("noop", Box::new(AllowPluginFactory)).await;
    let cfg = compile_test_policy("classify", YAML).expect("compile_test_policy");
    let route = &Arc::new(cfg.route.clone());
    let plan = DispatchCache::new()
        .get_or_build(route, &cfg.plugins, &mgr)
        .await;

    let (extensions, session_key) = session_ext_and_key("sess-apl-taint", "alice");

    let session_store = Arc::new(MemorySessionStore::new());
    let invoker = Arc::new(
        CmfPluginInvoker::for_request(mgr, extensions, cmf_payload(), plan, session_store.clone())
            .await
            .expect("for_request"),
    );

    let mut bag = AttributeBag::new();
    let mut payload = empty_payload();
    let decision = evaluate_route(
        route,
        &mut bag,
        &mut payload,
        &(Arc::new(AllowPdp) as Arc<dyn praxis_policy_apl_core::PdpResolver>),
        &(invoker.clone() as Arc<dyn praxis_policy_apl_core::PluginInvoker>),
        &(Arc::new(NoopDelegationInvoker) as Arc<dyn praxis_policy_apl_core::DelegationInvoker>),
        &(Arc::new(NoopElicitationInvoker) as Arc<dyn praxis_policy_apl_core::ElicitationInvoker>),
    )
    .await;
    assert_eq!(decision.decision, Decision::Allow);

    // Evaluator surfaced the YAML taint into the decision.
    assert_eq!(
        decision.taints.len(),
        1,
        "expected one taint from `taint(...)` step"
    );
    assert_eq!(decision.taints[0].label, "audit");
    assert!(decision.taints[0].scopes.contains(&TaintScope::Session));

    // This is the new wiring: drain Session-scoped taints into
    // `security.labels` exactly as `AplRouteHandler::invoke` does.
    invoker.apply_session_taints(&decision.taints).await;

    let snapshot = invoker.current_extensions().await;
    let security = snapshot
        .security
        .as_ref()
        .expect("apply_session_taints should have created the security ext");
    assert!(
        security.has_label("audit"),
        "session-scoped taint should land in security.labels",
    );

    // And `persist_session` should pick up the label via the diff
    // against `initial_labels` (which was empty here).
    invoker.persist_session().await.expect("persist_session");
    let stored = session_store
        .load_labels(&session_key)
        .await
        .expect("load_labels");
    assert_eq!(stored, vec!["audit".to_owned()]);
}

// ---------------------------------------------------------------------
// Fail-closed semantics.
//
// A distributed SessionStore can fail. These tests use an erroring
// test-double to prove the request fails *closed* — a store error
// becomes a Deny, never a silent "no labels" Allow.
// ---------------------------------------------------------------------

/// Test-double store that fails load and/or append on demand.
struct ErrorSessionStore {
    fail_load: bool,
    fail_append: bool,
}

#[async_trait]
impl SessionStore for ErrorSessionStore {
    async fn load_labels(&self, _session_id: &str) -> Result<Vec<String>, SessionStoreError> {
        if self.fail_load {
            Err(SessionStoreError::Backend("simulated load failure".into()))
        } else {
            Ok(Vec::new())
        }
    }

    async fn append_labels(
        &self,
        _session_id: &str,
        _labels: &[String],
    ) -> Result<(), SessionStoreError> {
        if self.fail_append {
            Err(SessionStoreError::Backend(
                "simulated append failure".into(),
            ))
        } else {
            Ok(())
        }
    }
}

// Tagger route wired through `register_apl` so requests flow through the
// real `AplRouteHandler::invoke` path (where the fail-closed logic lives).
const TAGGER_ROUTE_YAML: &str = r#"
engine_settings:
  dispatch: policy
plugins:
  - name: tagger
    kind: tagger
    hooks: [cmf.tool_pre_invoke]
    capabilities: [append_labels, read_labels]
routes:
  - tool: get_weather
    authorization:
      pre_invocation:
        - "run(tagger)"
"#;

// Route matching keys on the request's `meta` (entity type + name), so a
// request must carry tool meta for the `tool: get_weather` handler to fire.
fn set_tool_meta(ext: &mut Extensions, tool: &str) {
    let mut meta = praxis_policy_core::extensions::MetaExtension::default();
    meta.entity_type = Some("tool".to_owned());
    meta.entity_name = Some(tool.to_owned());
    ext.meta = Some(Arc::new(meta));
}

async fn tagger_manager_with_store(store: Arc<dyn SessionStore>) -> Arc<PolicyEngine> {
    let mgr = Arc::new(PolicyEngine::default());
    mgr.register_factory("tagger", Box::new(TaintingPluginFactory));
    register_apl(
        &mgr,
        AplOptions {
            dispatch_cache: Arc::new(DispatchCache::new()),
            session_store: store,
            pdps: Vec::new(),
            pdp_factories: Vec::new(),
            session_store_factories: Vec::new(),
            base_capabilities: None,
        },
    );
    mgr.load_config_yaml(TAGGER_ROUTE_YAML)
        .expect("load_config_yaml");
    mgr.initialize().await.expect("initialize");
    mgr
}

/// The denial of a phase reaches the host's result, on both tool hooks.
#[tokio::test]
async fn a_condition_without_an_answer_denies_the_request() {
    for (hook, phase) in [
        ("cmf.tool_pre_invoke", "pre_invocation"),
        ("cmf.tool_post_invoke", "post_invocation"),
    ] {
        for step in [
            "\"subject.id > 10: deny\"",
            "{ when: \"subject.id > 10\", do: [allow] }",
        ] {
            let mgr = Arc::new(PolicyEngine::default());
            register_apl(&mgr, AplOptions::in_process());
            mgr.load_config_yaml(&format!(
                "
engine_settings:
  dispatch: policy
routes:
  - tool: get_weather
    authorization:
      {phase}:
        - {step}
"
            ))
            .expect("load_config_yaml");
            mgr.initialize().await.expect("initialize");
            let (mut ext, _key) = session_ext_and_key("sess", "alice");
            set_tool_meta(&mut ext, "get_weather");

            let (result, _bg) = mgr
                .invoke_named::<CmfHook>(hook, cmf_payload(), ext, None)
                .await;

            assert!(!result.continue_processing, "{phase}: {step}");
            let reason = result.violation.expect("a denial has a violation").reason;
            assert!(reason.contains("subject.id"), "{phase}: {step}: {reason}");
        }
    }
}

/// Without a field there is nothing to redact, so its condition is not needed.
#[tokio::test]
async fn an_absent_field_needs_no_answer_from_its_redact() {
    let mgr = Arc::new(PolicyEngine::default());
    register_apl(&mgr, AplOptions::in_process());
    mgr.load_config_yaml(
        "
engine_settings:
  dispatch: policy
routes:
  - tool: get_weather
    args:
      ssn: \"str | redact(subject.id > 10)\"
",
    )
    .expect("load_config_yaml");
    mgr.initialize().await.expect("initialize");

    for (name, goes_on) in [("city", true), ("ssn", false)] {
        let mut payload = cmf_payload();
        payload.message.content = vec![ContentPart::ToolCall {
            content: ToolCall {
                tool_call_id: "1".to_owned(),
                name: "get_weather".to_owned(),
                arguments: HashMap::from([(name.to_owned(), "a".into())]),
                namespace: None,
            },
        }];
        let (mut ext, _key) = session_ext_and_key("sess", "alice");
        set_tool_meta(&mut ext, "get_weather");

        let (result, _bg) = mgr
            .invoke_named::<CmfHook>("cmf.tool_pre_invoke", payload, ext, None)
            .await;

        assert_eq!(result.continue_processing, goes_on, "{name}");
    }
}

/// An allow hands the changed message to the host, and a denial must not become
/// one because there is such a message.
#[tokio::test]
async fn a_denial_stands_after_a_field_was_changed() {
    let secret = serde_json::json!({ "ssn": "123-45-6789" });
    let call: ToolCall = serde_json::from_value(serde_json::json!({
        "tool_call_id": "1", "name": "get_weather", "arguments": secret,
    }))
    .expect("a tool call");
    let answer: ToolResult = serde_json::from_value(serde_json::json!({
        "tool_call_id": "1", "tool_name": "get_weather", "content": secret,
    }))
    .expect("a tool result");
    let call = ContentPart::ToolCall { content: call };
    let answer = ContentPart::ToolResult { content: answer };
    for (hook, phase, field, content) in [
        ("cmf.tool_pre_invoke", "pre_invocation", "args", call),
        ("cmf.tool_post_invoke", "post_invocation", "result", answer),
    ] {
        for (step, allowed) in [
            ("allow", true),
            ("deny", false),
            ("\"subject.id > 10: deny\"", false),
            // No decision point is registered.
            (
                "cedar: { action: read, resource: { type: Repo, id: a } }",
                false,
            ),
        ] {
            let mgr = Arc::new(PolicyEngine::default());
            register_apl(&mgr, AplOptions::in_process());
            mgr.load_config_yaml(&format!(
                "
engine_settings:
  dispatch: policy
routes:
  - tool: get_weather
    authorization:
      {phase}:
        - sequential: [\"{field}.ssn | redact\"]
        - {step}
"
            ))
            .expect("load_config_yaml");
            mgr.initialize().await.expect("initialize");
            let (mut ext, _key) = session_ext_and_key("sess", "alice");
            set_tool_meta(&mut ext, "get_weather");
            let mut payload = cmf_payload();
            payload.message.content = vec![content.clone()];

            let (result, _bg) = mgr.invoke_named::<CmfHook>(hook, payload, ext, None).await;

            assert_eq!(result.continue_processing, allowed, "{phase}: {step}");
            if allowed {
                assert!(
                    result.modified_payload.is_some(),
                    "{phase}: the field changes"
                );
            }
        }
    }
}

/// The engine runs a policy as if it were one plugin, with a time limit of its
/// own that can end before the decision point's.
#[tokio::test(start_paused = true)]
async fn a_decision_point_that_never_ends_denies_the_request() {
    struct NeverEnds;
    #[async_trait]
    impl PdpResolver for NeverEnds {
        fn dialect(&self) -> PdpDialect {
            PdpDialect::Cedar
        }
        async fn evaluate(
            &self,
            _call: &PdpCall,
            _bag: &AttributeBag,
        ) -> Result<PdpDecision, PdpError> {
            std::future::pending().await
        }
    }
    for seconds in [1, 30, 60] {
        let mgr = Arc::new(PolicyEngine::default());
        let mut options = AplOptions::in_process();
        options.pdps = vec![Arc::new(NeverEnds)];
        register_apl(&mgr, options);
        mgr.load_config_yaml(&format!(
            "
engine_settings:
  dispatch: policy
  plugin_timeout: {seconds}
routes:
  - tool: get_weather
    authorization:
      pre_invocation:
        - cedar: {{ action: read, resource: {{ type: Repo, id: a }} }}
"
        ))
        .expect("load_config_yaml");
        mgr.initialize().await.expect("initialize");
        let (mut ext, _key) = session_ext_and_key("sess", "alice");
        set_tool_meta(&mut ext, "get_weather");

        let (result, _bg) = mgr
            .invoke_named::<CmfHook>("cmf.tool_pre_invoke", cmf_payload(), ext, None)
            .await;

        assert!(!result.continue_processing, "{seconds} seconds");
    }
}

/// Between the evaluator and a decision point stand the router and, if there is
/// one, the cache. Neither may make an answer of its own out of a failure.
#[tokio::test]
async fn a_decision_point_that_fails_denies_the_request() {
    struct Fails;
    #[async_trait]
    impl PdpResolver for Fails {
        fn dialect(&self) -> PdpDialect {
            PdpDialect::Cel
        }
        async fn evaluate(
            &self,
            _call: &PdpCall,
            _bag: &AttributeBag,
        ) -> Result<PdpDecision, PdpError> {
            Err(PdpError::Dispatch("down".to_owned()))
        }
        fn condition_variables(&self, _call: &PdpCall) -> Result<Vec<String>, String> {
            Ok(Vec::new())
        }
        async fn evaluate_condition(
            &self,
            _call: &PdpCall,
            _bag: &AttributeBag,
            _structured: &StructuredInput,
        ) -> Result<bool, PdpError> {
            Err(PdpError::Dispatch("down".to_owned()))
        }
    }
    let cache = DecisionCacheConfig::new(Duration::from_secs(60), NonZeroUsize::MIN)
        .expect("a cache configuration");
    let cached = CachedPdpResolver::wrap(Arc::new(Fails), cache, Weak::new());
    let resolvers: [Arc<dyn PdpResolver>; 2] = [Arc::new(Fails), cached];
    for (hook, phase) in [
        ("cmf.tool_pre_invoke", "pre_invocation"),
        ("cmf.tool_post_invoke", "post_invocation"),
    ] {
        // Neither body denies, so only the failure can.
        for (step, resolver) in [
            "cel: { expr: 'true', on_allow: [allow], on_deny: [allow] }",
            "{ when: { cel: 'true' }, do: [allow] }",
        ]
        .into_iter()
        .flat_map(|step| resolvers.iter().map(move |resolver| (step, resolver)))
        {
            let mgr = Arc::new(PolicyEngine::default());
            let mut options = AplOptions::in_process();
            options.pdps = vec![Arc::clone(resolver)];
            register_apl(&mgr, options);
            mgr.load_config_yaml(&format!(
                "
engine_settings:
  dispatch: policy
routes:
  - tool: get_weather
    authorization:
      {phase}:
        - {step}
"
            ))
            .expect("load_config_yaml");
            mgr.initialize().await.expect("initialize");
            let (mut ext, _key) = session_ext_and_key("sess", "alice");
            set_tool_meta(&mut ext, "get_weather");

            let (result, _bg) = mgr
                .invoke_named::<CmfHook>(hook, cmf_payload(), ext, None)
                .await;

            assert!(!result.continue_processing, "{phase}: {step}");
        }
    }
}

/// A load failure during hydration fails the request closed *before*
/// any decision, with the distinguished `session.load_failed` violation.
#[tokio::test]
async fn load_failure_fails_request_closed() {
    let store: Arc<dyn SessionStore> = Arc::new(ErrorSessionStore {
        fail_load: true,
        fail_append: false,
    });
    let mgr = tagger_manager_with_store(store).await;
    let (mut ext, _key) = session_ext_and_key("sess-load-fail", "alice");
    set_tool_meta(&mut ext, "get_weather");

    let (result, _bg) = mgr
        .invoke_named::<CmfHook>("cmf.tool_pre_invoke", cmf_payload(), ext, None)
        .await;

    assert!(
        !result.continue_processing,
        "a load failure must fail the request closed (Deny)"
    );
    assert_eq!(
        result.violation.as_ref().map(|v| v.code.as_str()),
        Some("session.load_failed"),
    );
}

/// An append failure after the (Allow) decision flips the request to
/// Deny with the distinguished `session.persist_failed` violation — the
/// accumulated taint is never silently dropped.
#[tokio::test]
async fn append_failure_fails_request_closed() {
    let store: Arc<dyn SessionStore> = Arc::new(ErrorSessionStore {
        fail_load: false,
        fail_append: true,
    });
    let mgr = tagger_manager_with_store(store).await;
    let (mut ext, _key) = session_ext_and_key("sess-append-fail", "alice");
    set_tool_meta(&mut ext, "get_weather");

    // The tagger emits a session-scoped label, so persist_session has a
    // new label to append — which the store rejects.
    let (result, _bg) = mgr
        .invoke_named::<CmfHook>("cmf.tool_pre_invoke", cmf_payload(), ext, None)
        .await;

    assert!(
        !result.continue_processing,
        "an append failure must flip the Allow decision to Deny"
    );
    assert_eq!(
        result.violation.as_ref().map(|v| v.code.as_str()),
        Some("session.persist_failed"),
    );
}

/// A full memory store refuses a new session's taint with the distinct
/// `session.capacity_exceeded` violation, never evicting an existing session
/// to make room; a session it already holds keeps working.
#[tokio::test]
async fn full_memory_store_denies_a_new_session_and_keeps_existing_ones() {
    let store = Arc::new(MemorySessionStore::with_capacity(1));
    let mgr = tagger_manager_with_store(Arc::clone(&store) as Arc<dyn SessionStore>).await;
    let call = |sid: &str| {
        let (mut ext, key) = session_ext_and_key(sid, "alice");
        set_tool_meta(&mut ext, "get_weather");
        let mgr = Arc::clone(&mgr);
        async move {
            let (result, _bg) = mgr
                .invoke_named::<CmfHook>("cmf.tool_pre_invoke", cmf_payload(), ext, None)
                .await;
            (result, key)
        }
    };

    let (first, first_key) = call("sess-first").await;
    assert!(first.continue_processing, "{:?}", first.violation);

    let (second, second_key) = call("sess-second").await;
    assert!(
        !second.continue_processing,
        "a new session past capacity is denied"
    );
    assert_eq!(
        second.violation.as_ref().map(|v| v.code.as_str()),
        Some("session.capacity_exceeded"),
    );

    let (again, _) = call("sess-first").await;
    assert!(again.continue_processing, "{:?}", again.violation);

    let snapshot = store.snapshot();
    assert!(
        snapshot.contains_key(&first_key),
        "the existing session is kept"
    );
    assert!(!snapshot.contains_key(&second_key));
}

/// `kind: memory` limits set in YAML apply: one subject past its quota is
/// refused a new session, while another subject and the first subject's
/// existing session keep working.
#[tokio::test]
async fn yaml_memory_limits_cap_sessions_per_subject() {
    const YAML: &str = r#"
engine_settings:
  dispatch: policy
global:
  session_store:
    kind: memory
    max_sessions: 3
    max_sessions_per_subject: 1
plugins:
  - name: tagger
    kind: tagger
    hooks: [cmf.tool_pre_invoke]
    capabilities: [append_labels, read_labels]
routes:
  - tool: get_weather
    authorization:
      pre_invocation:
        - "run(tagger)"
"#;
    let unused: Arc<dyn SessionStore> = Arc::new(MemorySessionStore::new());
    let mgr = tagger_manager_with_store_and_yaml(unused, YAML).await;
    let call = |sid: &str, subject: &str| {
        let (mut ext, _key) = session_ext_and_key(sid, subject);
        set_tool_meta(&mut ext, "get_weather");
        let mgr = Arc::clone(&mgr);
        async move {
            mgr.invoke_named::<CmfHook>("cmf.tool_pre_invoke", cmf_payload(), ext, None)
                .await
                .0
        }
    };

    let first = call("sess-1", "alice").await;
    assert!(first.continue_processing, "{:?}", first.violation);

    let second = call("sess-2", "alice").await;
    assert_eq!(
        second.violation.as_ref().map(|v| v.code.as_str()),
        Some("session.capacity_exceeded"),
        "alice is at her quota of one session",
    );

    let other = call("sess-1", "bob").await;
    assert!(
        other.continue_processing,
        "another subject still starts a session: {:?}",
        other.violation
    );

    let again = call("sess-1", "alice").await;
    assert!(
        again.continue_processing,
        "an existing session keeps working: {:?}",
        again.violation
    );
}

// Same tagger route as `TAGGER_ROUTE_YAML`, but with a route-level
// `response:` block — proves the fail-closed session-store denials
// (`session.load_failed` / `session.persist_failed`) decorate their
// violation with the route's custom denyWith too, not just an ordinary
// `Decision::Deny`.
const TAGGER_ROUTE_WITH_RESPONSE_YAML: &str = r#"
engine_settings:
  dispatch: policy
plugins:
  - name: tagger
    kind: tagger
    hooks: [cmf.tool_pre_invoke]
    capabilities: [append_labels, read_labels]
routes:
  - tool: get_weather
    authorization:
      pre_invocation:
        - "run(tagger)"
    response:
      status: 503
      body: "session unavailable"
"#;

async fn tagger_manager_with_store_and_yaml(
    store: Arc<dyn SessionStore>,
    yaml: &str,
) -> Arc<PolicyEngine> {
    let mgr = Arc::new(PolicyEngine::default());
    mgr.register_factory("tagger", Box::new(TaintingPluginFactory));
    register_apl(
        &mgr,
        AplOptions {
            dispatch_cache: Arc::new(DispatchCache::new()),
            session_store: store,
            pdps: Vec::new(),
            pdp_factories: Vec::new(),
            session_store_factories: Vec::new(),
            base_capabilities: None,
        },
    );
    mgr.load_config_yaml(yaml).expect("load_config_yaml");
    mgr.initialize().await.expect("initialize");
    mgr
}

#[tokio::test]
async fn load_failure_carries_route_response() {
    let store: Arc<dyn SessionStore> = Arc::new(ErrorSessionStore {
        fail_load: true,
        fail_append: false,
    });
    let mgr = tagger_manager_with_store_and_yaml(store, TAGGER_ROUTE_WITH_RESPONSE_YAML).await;
    let (mut ext, _key) = session_ext_and_key("sess-load-fail-resp", "alice");
    set_tool_meta(&mut ext, "get_weather");

    let (result, _bg) = mgr
        .invoke_named::<CmfHook>("cmf.tool_pre_invoke", cmf_payload(), ext, None)
        .await;

    assert!(!result.continue_processing);
    let violation = result
        .violation
        .expect("load failure must surface a violation");
    assert_eq!(violation.code, "session.load_failed");
    assert_eq!(
        violation
            .details
            .get(praxis_policy_apl_cmf::constants::DETAIL_HTTP_STATUS),
        Some(&serde_json::json!(503)),
        "load_failed denial must carry the route's custom response status"
    );
}

/// A `session.persist_failed` denial still carries the route's
/// custom `response:` (denyWith) on its `details` map.
#[tokio::test]
async fn persist_failure_carries_route_response() {
    let store: Arc<dyn SessionStore> = Arc::new(ErrorSessionStore {
        fail_load: false,
        fail_append: true,
    });
    let mgr = tagger_manager_with_store_and_yaml(store, TAGGER_ROUTE_WITH_RESPONSE_YAML).await;
    let (mut ext, _key) = session_ext_and_key("sess-append-fail-resp", "alice");
    set_tool_meta(&mut ext, "get_weather");

    let (result, _bg) = mgr
        .invoke_named::<CmfHook>("cmf.tool_pre_invoke", cmf_payload(), ext, None)
        .await;

    assert!(!result.continue_processing);
    let violation = result
        .violation
        .expect("append failure must flip to a Deny with a violation");
    assert_eq!(violation.code, "session.persist_failed");
    assert_eq!(
        violation
            .details
            .get(praxis_policy_apl_cmf::constants::DETAIL_HTTP_STATUS),
        Some(&serde_json::json!(503)),
        "persist_failed denial must carry the route's custom response status"
    );
}

/// When the policy already Denies AND the append
/// fails, the original policy violation is preserved (not overwritten by
/// `session.persist_failed`) — the request is already denied, so the
/// append failure surfaces only as the alarm.
#[tokio::test]
async fn deny_plus_append_failure_preserves_policy_violation() {
    const YAML: &str = r#"
engine_settings:
  dispatch: policy
plugins:
  - name: tagger
    kind: tagger
    hooks: [cmf.tool_pre_invoke]
    capabilities: [append_labels, read_labels]
  - name: scope-gate
    kind: scope-gate
    hooks: [cmf.tool_pre_invoke]
routes:
  - tool: get_weather
    authorization:
      pre_invocation:
        - "run(tagger)"
        - "run(scope-gate)"
"#;
    let store: Arc<dyn SessionStore> = Arc::new(ErrorSessionStore {
        fail_load: false,
        fail_append: true,
    });
    let mgr = Arc::new(PolicyEngine::default());
    mgr.register_factory("tagger", Box::new(TaintingPluginFactory));
    mgr.register_factory("scope-gate", Box::new(DenyPluginFactory));
    register_apl(
        &mgr,
        AplOptions {
            dispatch_cache: Arc::new(DispatchCache::new()),
            session_store: store,
            pdps: Vec::new(),
            pdp_factories: Vec::new(),
            session_store_factories: Vec::new(),
            base_capabilities: None,
        },
    );
    mgr.load_config_yaml(YAML).expect("load_config_yaml");
    mgr.initialize().await.expect("initialize");

    let (mut ext, _key) = session_ext_and_key("sess-deny-append", "alice");
    set_tool_meta(&mut ext, "get_weather");
    let (result, _bg) = mgr
        .invoke_named::<CmfHook>("cmf.tool_pre_invoke", cmf_payload(), ext, None)
        .await;

    assert!(
        !result.continue_processing,
        "policy denied → request blocked"
    );
    // The original policy violation is preserved; the append failure does
    // NOT overwrite it with session.persist_failed.
    assert_eq!(
        result.violation.as_ref().map(|v| v.code.as_str()),
        Some("policy.forbidden"),
        "Deny+append-err must keep the policy violation, not session.persist_failed"
    );
}

/// Sessionless/anonymous traffic carries no `session_id`, so it never
/// touches the store and is unaffected by a store outage.
#[tokio::test]
async fn sessionless_request_unaffected_by_store_failure() {
    let store: Arc<dyn SessionStore> = Arc::new(ErrorSessionStore {
        fail_load: true,
        fail_append: true,
    });
    let mgr = tagger_manager_with_store(store).await;

    // Tool meta so the route handler fires, but no session/subject — so
    // the request resolves to no session id and never touches the store.
    let mut ext = Extensions::default();
    set_tool_meta(&mut ext, "get_weather");
    let (result, _bg) = mgr
        .invoke_named::<CmfHook>("cmf.tool_pre_invoke", cmf_payload(), ext, None)
        .await;

    assert!(
        result.continue_processing,
        "sessionless traffic should not be denied by a store outage: {:?}",
        result.violation
    );
}

/// The labels that one request adds to the session decide the next one, also on
/// another replica and for every kind of session. Both labels must arrive,
/// whether they are saved together, one per phase, or by a denied request.
#[tokio::test]
async fn saved_labels_decide_the_next_request_on_another_replica() {
    const YAML: &str = r#"
engine_settings:
  dispatch: policy
routes:
  - tool: adds_nothing
  - tool: adds_before
    authorization:
      pre_invocation:
        - "taint(first, session)"
        - "taint(second, session)"
  - tool: adds_in_both_phases
    authorization:
      pre_invocation:
        - "taint(first, session)"
      post_invocation:
        - "taint(second, session)"
  - tool: adds_and_denies
    authorization:
      pre_invocation:
        - "taint(first, session)"
        - "taint(second, session)"
        - "deny('no', 'no')"
  - tool: send
    authorization:
      pre_invocation:
        - "security.labels contains 'first' & security.labels contains 'second': deny('tainted', 'tainted')"
"#;
    let sessions = [
        ("agent", session_ext_and_key("chosen", "alice").0),
        ("credential", credential_ext("alice", "chosen")),
        ("asserted", asserted_ext("alice", "chosen")),
        ("identity", identity_ext("alice")),
    ];
    for (source, session) in sessions {
        let call = |tool: &str| {
            let mut ext = session.clone();
            set_tool_meta(&mut ext, tool);
            ext
        };
        for (first, first_allowed, next_allowed) in [
            ("adds_nothing", true, true),
            ("adds_before", true, false),
            ("adds_in_both_phases", true, false),
            ("adds_and_denies", false, false),
        ] {
            let store: Arc<dyn SessionStore> = Arc::new(MemorySessionStore::new());
            let one = tagger_manager_with_store_and_yaml(Arc::clone(&store), YAML).await;
            let other = tagger_manager_with_store_and_yaml(store, YAML).await;

            let (request, _) = one
                .invoke_named::<CmfHook>("cmf.tool_pre_invoke", cmf_payload(), call(first), None)
                .await;
            assert_eq!(request.continue_processing, first_allowed, "{first}");
            if first_allowed {
                let (response, _) = one
                    .invoke_named::<CmfHook>(
                        "cmf.tool_post_invoke",
                        cmf_payload(),
                        call(first),
                        None,
                    )
                    .await;
                assert!(response.continue_processing, "{first}");
            }

            let (next, _) = other
                .invoke_named::<CmfHook>("cmf.tool_pre_invoke", cmf_payload(), call("send"), None)
                .await;
            assert_eq!(
                next.continue_processing, next_allowed,
                "{source} session, after {first}"
            );
        }
    }
}

// ---------------------------------------------------------------------
// Config-driven backend selection.
// ---------------------------------------------------------------------

/// Records every load/append so a test can prove which store was active.
#[derive(Default)]
struct RecordingSessionStore {
    loads: std::sync::Mutex<Vec<String>>,
    appends: std::sync::Mutex<Vec<(String, Vec<String>)>>,
}

#[async_trait]
impl SessionStore for RecordingSessionStore {
    async fn load_labels(&self, session_id: &str) -> Result<Vec<String>, SessionStoreError> {
        self.loads.lock().unwrap().push(session_id.to_owned());
        Ok(Vec::new())
    }
    async fn append_labels(
        &self,
        session_id: &str,
        labels: &[String],
    ) -> Result<(), SessionStoreError> {
        self.appends
            .lock()
            .unwrap()
            .push((session_id.to_owned(), labels.to_vec()));
        Ok(())
    }
}

/// Factory that hands back a specific recording store so the test can
/// inspect it after the config walk selected it.
struct RecordingFactory {
    store: Arc<RecordingSessionStore>,
}

impl praxis_policy_apl_runtime::SessionStoreFactory for RecordingFactory {
    fn kind(&self) -> &str {
        "recording-fake"
    }
    fn build(
        &self,
        _config: &serde_yaml::Value,
    ) -> Result<Arc<dyn SessionStore>, Box<dyn std::error::Error + Send + Sync>> {
        Ok(self.store.clone())
    }
}

/// A `global.session_store { kind: recording-fake }` block makes
/// the factory-built store the active one — the default `MemorySessionStore`
/// passed to `AplOptions` is overridden by config.
#[tokio::test]
async fn config_selects_session_store_via_factory() {
    const YAML: &str = r#"
engine_settings:
  dispatch: policy
plugins:
  - name: tagger
    kind: tagger
    hooks: [cmf.tool_pre_invoke]
    capabilities: [append_labels, read_labels]
global:
  session_store:
    kind: recording-fake
routes:
  - tool: get_weather
    authorization:
      pre_invocation:
        - "run(tagger)"
"#;

    let recording = Arc::new(RecordingSessionStore::default());
    let mgr = Arc::new(PolicyEngine::default());
    mgr.register_factory("tagger", Box::new(TaintingPluginFactory));
    register_apl(
        &mgr,
        AplOptions {
            dispatch_cache: Arc::new(DispatchCache::new()),
            // Default store that config should override:
            session_store: Arc::new(MemorySessionStore::new()),
            pdps: Vec::new(),
            pdp_factories: Vec::new(),
            session_store_factories: vec![Arc::new(RecordingFactory {
                store: Arc::clone(&recording),
            })],
            base_capabilities: None,
        },
    );
    mgr.load_config_yaml(YAML).expect("load_config_yaml");
    mgr.initialize().await.expect("initialize");

    let (mut ext, _key) = session_ext_and_key("sess-cfg", "alice");
    set_tool_meta(&mut ext, "get_weather");
    let (result, _bg) = mgr
        .invoke_named::<CmfHook>("cmf.tool_pre_invoke", cmf_payload(), ext, None)
        .await;
    assert!(result.continue_processing, "tagger route allows");

    // The config-selected recording store — NOT the default memory store —
    // received the hydration load and the taint append.
    assert!(
        !recording.loads.lock().unwrap().is_empty(),
        "config-selected store should receive the hydration load"
    );
    assert_eq!(
        recording.appends.lock().unwrap().len(),
        1,
        "config-selected store should receive the taint append"
    );
}

/// Unknown `kind` in a `session_store` block fails config load loudly.
#[tokio::test]
async fn unknown_session_store_kind_fails_config_load() {
    const YAML: &str = r#"
engine_settings:
  dispatch: policy
global:
  session_store:
    kind: nonexistent-backend
"#;
    let mgr = Arc::new(PolicyEngine::default());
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
    let err = mgr
        .load_config_yaml(YAML)
        .expect_err("unknown kind must fail load");
    assert!(
        format!("{err}").contains("nonexistent-backend"),
        "error should name the unresolved kind: {err}"
    );
}

// ---------------------------------------------------------------------
// The resolved session on the result.
//
// The route handler publishes `security.session` so audit sinks can join
// the records of one session. It carries an opaque id and the tier, never
// the store key.
// ---------------------------------------------------------------------

use praxis_policy_core::extensions::{ResolvedSession, SessionSource};

/// The session the pipeline finished with.
async fn resolved_session(mgr: &PolicyEngine, mut ext: Extensions) -> Option<ResolvedSession> {
    set_tool_meta(&mut ext, "get_weather");
    let (result, _bg) = mgr
        .invoke_named::<CmfHook>("cmf.tool_pre_invoke", cmf_payload(), ext, None)
        .await;
    assert!(result.continue_processing, "the tagger route allows");
    result
        .modified_extensions
        .and_then(|ext| ext.security.as_ref()?.session.clone())
}

/// A subject with an issuer-established session id (tier 1).
fn credential_ext(subject_id: &str, session_id: &str) -> Extensions {
    let mut subject = praxis_policy_core::extensions::SubjectExtension::default();
    subject.id = Some(subject_id.into());
    subject.session_id = Some(session_id.into());
    Extensions {
        security: Some(Arc::new(
            praxis_policy_core::extensions::SecurityExtension {
                subject: Some(subject),
                ..Default::default()
            },
        )),
        ..Default::default()
    }
}

/// A subject and an asserted session id, so the session is asserted (tier 2).
fn asserted_ext(subject_id: &str, asserted: &str) -> Extensions {
    let mut ext = identity_ext(subject_id);
    let mut agent = praxis_policy_core::extensions::AgentExtension::default();
    agent.asserted_session_id = Some(asserted.into());
    ext.agent = Some(Arc::new(agent));
    ext
}

/// A subject and nothing else, so the session is identity-derived (tier 3).
fn identity_ext(subject_id: &str) -> Extensions {
    let mut subject = praxis_policy_core::extensions::SubjectExtension::default();
    subject.id = Some(subject_id.into());
    Extensions {
        security: Some(Arc::new(
            praxis_policy_core::extensions::SecurityExtension {
                subject: Some(subject),
                ..Default::default()
            },
        )),
        ..Default::default()
    }
}

async fn memory_tagger() -> Arc<PolicyEngine> {
    tagger_manager_with_store(Arc::new(MemorySessionStore::new())).await
}

#[tokio::test]
async fn each_tier_publishes_its_source() {
    let mgr = memory_tagger().await;
    let (agent, _) = session_ext_and_key("conv-1", "alice");
    let cases = [
        (agent, SessionSource::Agent),
        (
            credential_ext("alice", "kc-login-1"),
            SessionSource::Credential,
        ),
        (asserted_ext("alice", "conv-2"), SessionSource::Asserted),
        (identity_ext("alice"), SessionSource::Identity),
    ];
    for (ext, want) in cases {
        let session = resolved_session(&mgr, ext)
            .await
            .unwrap_or_else(|| panic!("a {want:?} session is published"));
        assert_eq!(session.source, want);
    }
}

#[tokio::test]
async fn one_session_keeps_one_audit_id_and_another_gets_its_own() {
    let mgr = memory_tagger().await;
    let first = resolved_session(&mgr, credential_ext("alice", "login-1")).await;
    let again = resolved_session(&mgr, credential_ext("alice", "login-1")).await;
    let other = resolved_session(&mgr, credential_ext("alice", "login-2")).await;
    let (first, again, other) = (first.unwrap(), again.unwrap(), other.unwrap());
    assert_eq!(first.audit_id, again.audit_id, "one session, one id");
    assert_ne!(first.audit_id, other.audit_id, "a new login, a new id");
}

#[tokio::test]
async fn the_audit_id_is_not_the_store_key() {
    let mgr = memory_tagger().await;
    let (ext, key) = session_ext_and_key("conv-1", "alice");
    let session = resolved_session(&mgr, ext)
        .await
        .expect("session published");
    assert_ne!(session.audit_id, key, "the store key must not reach audit");
    assert!(
        !session.audit_id.contains(&key),
        "the store key must not be recoverable by substring"
    );
    assert_eq!(session.audit_id.len(), 64, "a full SHA-256 hex digest");
    assert!(session.audit_id.bytes().all(|b| b.is_ascii_hexdigit()));
}

#[tokio::test]
async fn a_denied_request_still_records_its_session() {
    const YAML: &str = r#"
engine_settings:
  dispatch: policy
plugins:
  - name: scope-gate
    kind: scope-gate
    hooks: [cmf.tool_pre_invoke]
routes:
  - tool: get_weather
    authorization:
      pre_invocation:
        - "run(scope-gate)"
"#;
    let mgr = Arc::new(PolicyEngine::default());
    mgr.register_factory("scope-gate", Box::new(DenyPluginFactory));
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
    mgr.load_config_yaml(YAML).expect("load_config_yaml");
    mgr.initialize().await.expect("initialize");

    for (mut ext, want) in [
        (
            credential_ext("alice", "login-1"),
            SessionSource::Credential,
        ),
        (asserted_ext("alice", "conv-1"), SessionSource::Asserted),
    ] {
        set_tool_meta(&mut ext, "get_weather");
        let (result, _bg) = mgr
            .invoke_named::<CmfHook>("cmf.tool_pre_invoke", cmf_payload(), ext, None)
            .await;
        assert!(!result.continue_processing, "the route denies");
        let session = result
            .modified_extensions
            .and_then(|ext| ext.security.as_ref()?.session.clone())
            .expect("a denial still carries the resolved session");
        assert_eq!(session.source, want);
    }
}

/// A route that refuses a session nothing verified.
const NO_ASSERTED_SESSION_YAML: &str = r#"
engine_settings:
  dispatch: policy
routes:
  - tool: get_weather
    authorization:
      pre_invocation:
        - 'require(session.source != "asserted")'
"#;

/// `session.source` names the resolved tier, so a route can refuse an
/// asserted session while every other tier, and no session at all, passes.
/// A credential session outranks an asserted id sent with it, so that request
/// is not refused.
#[tokio::test]
async fn a_route_can_refuse_an_asserted_session() {
    let mgr = tagger_manager_with_store_and_yaml(
        Arc::new(MemorySessionStore::new()),
        NO_ASSERTED_SESSION_YAML,
    )
    .await;
    let mut credential_and_asserted = asserted_ext("alice", "conv-1");
    credential_and_asserted.security = credential_ext("alice", "kc-login").security;
    let (agent, _) = session_ext_and_key("conv-1", "alice");
    let cases = [
        (agent, true),
        (credential_ext("alice", "kc-login"), true),
        (credential_and_asserted, true),
        (identity_ext("alice"), true),
        (Extensions::default(), true),
        (asserted_ext("alice", "conv-1"), false),
    ];
    for (i, (mut ext, allowed)) in cases.into_iter().enumerate() {
        set_tool_meta(&mut ext, "get_weather");
        let (result, _bg) = mgr
            .invoke_named::<CmfHook>("cmf.tool_pre_invoke", cmf_payload(), ext, None)
            .await;
        assert_eq!(result.continue_processing, allowed, "case {i}");
    }
}

#[tokio::test]
async fn a_host_supplied_session_does_not_survive_entry() {
    let mgr = memory_tagger().await;
    let forged = ResolvedSession {
        audit_id: "forged".to_owned(),
        source: SessionSource::Credential,
    };

    // Sessionless: nothing resolves, so nothing may be left standing.
    let mut sessionless = Extensions::default();
    sessionless.security = Some(Arc::new(
        praxis_policy_core::extensions::SecurityExtension {
            session: Some(forged.clone()),
            ..Default::default()
        },
    ));
    assert_eq!(resolved_session(&mgr, sessionless).await, None);

    // With a session, the resolved one replaces it.
    let mut ext = identity_ext("alice");
    let mut sec = (**ext.security.as_ref().unwrap()).clone();
    sec.session = Some(forged);
    ext.security = Some(Arc::new(sec));
    let session = resolved_session(&mgr, ext)
        .await
        .expect("session published");
    assert_eq!(session.source, SessionSource::Identity);
    assert_ne!(session.audit_id, "forged");
}

/// The route step's action and the session the pipeline finished with.
async fn step_and_session(
    mgr: &PolicyEngine,
    mut ext: Extensions,
) -> (
    praxis_policy_core::decision::PluginAction,
    Option<ResolvedSession>,
) {
    set_tool_meta(&mut ext, "get_weather");
    let (result, _bg) = mgr
        .invoke_named::<CmfHook>("cmf.tool_pre_invoke", cmf_payload(), ext, None)
        .await;
    let action = result
        .decision_log
        .steps()
        .iter()
        .find(|step| step.plugin_name.starts_with("apl::"))
        .expect("the route handler ran")
        .action
        .clone();
    let session = result
        .modified_extensions
        .and_then(|ext| ext.security.as_ref()?.session.clone());
    (action, session)
}

#[tokio::test]
async fn an_unchanged_authenticated_allow_is_recorded_allowed_and_keeps_its_session() {
    const YAML: &str = r#"
engine_settings:
  dispatch: policy
plugins:
  - name: scope-gate
    kind: scope-gate
    hooks: [cmf.tool_pre_invoke]
routes:
  - tool: get_weather
    authorization:
      pre_invocation:
        - "run(scope-gate)"
"#;
    let mgr = Arc::new(PolicyEngine::default());
    mgr.register_factory("scope-gate", Box::new(AllowPluginFactory));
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
    mgr.load_config_yaml(YAML).expect("load_config_yaml");
    mgr.initialize().await.expect("initialize");

    let (action, session) = step_and_session(&mgr, credential_ext("alice", "login-1")).await;
    assert_eq!(
        action,
        praxis_policy_core::decision::PluginAction::Allowed,
        "publishing the session does not mark an unchanged request modified"
    );
    assert_eq!(
        session.map(|s| s.source),
        Some(SessionSource::Credential),
        "the session still reaches audit"
    );
}

#[tokio::test]
async fn a_tainting_route_is_still_recorded_modified() {
    let mgr = memory_tagger().await;
    let (action, session) = step_and_session(&mgr, credential_ext("alice", "login-1")).await;
    assert_eq!(
        action,
        praxis_policy_core::decision::PluginAction::ModifiedExtensions,
        "a real taint is an extension change"
    );
    assert!(
        session.is_some(),
        "the session reaches audit beside the taint"
    );
}

/// The caller writes the list, so nothing it adds may hide what a rule denies.
#[tokio::test]
async fn a_list_that_contains_cannot_search_denies_the_request() {
    for (hook, phase, side) in [
        ("cmf.tool_pre_invoke", "pre_invocation", "args"),
        // The arguments still decide what may be done with the answer.
        ("cmf.tool_post_invoke", "post_invocation", "args"),
        ("cmf.tool_post_invoke", "post_invocation", "result"),
    ] {
        let mgr = Arc::new(PolicyEngine::default());
        register_apl(&mgr, AplOptions::in_process());
        mgr.load_config_yaml(&format!(
            "
engine_settings:
  dispatch: policy
routes:
  - tool: get_weather
    authorization:
      {phase}:
        - \"{side}.tags contains 'secret': deny\"
"
        ))
        .expect("load_config_yaml");
        mgr.initialize().await.expect("initialize");

        for (tags, goes_on) in [
            (serde_json::json!(["public"]), true),
            (serde_json::json!([]), true),
            // A text is not a list, and that is an answer.
            (serde_json::json!("secret"), true),
            (serde_json::json!(["secret"]), false),
            (serde_json::json!(["secret", null, 5]), false),
            (serde_json::json!(["secret", {}]), false),
            (serde_json::json!(["secret", []]), false),
            (serde_json::json!([{ "tag": "secret" }]), false),
            (serde_json::json!({ "tag": "secret" }), false),
            (serde_json::json!(null), false),
        ] {
            let mut payload = cmf_payload();
            payload.message.content = vec![if side == "args" {
                ContentPart::ToolCall {
                    content: ToolCall {
                        tool_call_id: "1".to_owned(),
                        name: "get_weather".to_owned(),
                        arguments: HashMap::from([("tags".to_owned(), tags.clone())]),
                        namespace: None,
                    },
                }
            } else {
                let content = serde_json::from_value(serde_json::json!({
                    "tool_call_id": "1", "tool_name": "get_weather", "content": { "tags": tags },
                }))
                .expect("a tool result");
                ContentPart::ToolResult { content }
            }];
            let (mut ext, _key) = session_ext_and_key("sess", "alice");
            set_tool_meta(&mut ext, "get_weather");

            let (result, _bg) = mgr.invoke_named::<CmfHook>(hook, payload, ext, None).await;

            assert_goes_on(&result, goes_on, &format!("{phase} {side}: {tags}"));
        }
    }
}

/// A tool may answer with a list or an object that has no field name to read.
#[tokio::test]
async fn a_whole_result_that_contains_cannot_search_denies_the_response() {
    let mgr = Arc::new(PolicyEngine::default());
    register_apl(&mgr, AplOptions::in_process());
    mgr.load_config_yaml(
        "
engine_settings:
  dispatch: policy
routes:
  - tool: get_weather
    authorization:
      post_invocation:
        - \"result contains 'secret': deny\"
",
    )
    .expect("load_config_yaml");
    mgr.initialize().await.expect("initialize");

    for (answer, goes_on) in [
        (serde_json::json!(["public"]), true),
        (serde_json::json!(["secret"]), false),
        (serde_json::json!(["secret", {}]), false),
        (serde_json::json!(["secret", []]), false),
        (serde_json::json!({ "items": ["secret"] }), false),
    ] {
        let content = serde_json::from_value(serde_json::json!({
            "tool_call_id": "1", "tool_name": "get_weather", "content": answer,
        }))
        .expect("a tool result");
        let mut payload = cmf_payload();
        payload.message.content = vec![ContentPart::ToolResult { content }];
        let (mut ext, _key) = session_ext_and_key("sess", "alice");
        set_tool_meta(&mut ext, "get_weather");

        let (result, _bg) = mgr
            .invoke_named::<CmfHook>("cmf.tool_post_invoke", payload, ext, None)
            .await;

        assert_eq!(result.continue_processing, goes_on, "{answer}");
    }
}

/// Each call ends in time, so only the limit of the whole policy can deny.
#[tokio::test(start_paused = true)]
async fn a_policy_that_outlasts_its_time_limit_denies_the_request() {
    struct AllowsAfter(Duration);
    #[async_trait]
    impl PdpResolver for AllowsAfter {
        fn dialect(&self) -> PdpDialect {
            PdpDialect::Cedar
        }
        async fn evaluate(
            &self,
            _call: &PdpCall,
            _bag: &AttributeBag,
        ) -> Result<PdpDecision, PdpError> {
            tokio::time::sleep(self.0).await;
            Ok(PdpDecision {
                cacheable: false,
                decision: Decision::Allow,
                diagnostics: Vec::new(),
            })
        }
    }
    for (setting, seconds_a_call, goes_on) in [
        ("", 10, true),
        ("", 20, false),
        ("plugin_timeout: 5", 4, false),
        ("plugin_timeout: 60", 20, true),
    ] {
        let mgr = Arc::new(PolicyEngine::default());
        let mut options = AplOptions::in_process();
        options.pdps = vec![Arc::new(AllowsAfter(Duration::from_secs(seconds_a_call)))];
        register_apl(&mgr, options);
        mgr.load_config_yaml(&format!(
            "
engine_settings:
  dispatch: policy
  {setting}
routes:
  - tool: get_weather
    authorization:
      pre_invocation:
        - cedar: {{ action: read, resource: {{ type: Repo, id: a }} }}
        - cedar: {{ action: read, resource: {{ type: Repo, id: b }} }}
"
        ))
        .expect("load_config_yaml");
        mgr.initialize().await.expect("initialize");
        let (mut ext, _key) = session_ext_and_key("sess", "alice");
        set_tool_meta(&mut ext, "get_weather");

        let (result, _bg) = mgr
            .invoke_named::<CmfHook>("cmf.tool_pre_invoke", cmf_payload(), ext, None)
            .await;

        assert_eq!(
            result.continue_processing, goes_on,
            "`{setting}`, {seconds_a_call} seconds a call"
        );
    }
}

/// The condition is the only thing here that asks a decision point, and it does
/// not hold, so the denial it guards would not run.
#[tokio::test]
async fn a_condition_for_a_decision_point_denies_input_nested_too_deeply() {
    struct NeverHolds;
    #[async_trait]
    impl PdpResolver for NeverHolds {
        fn dialect(&self) -> PdpDialect {
            PdpDialect::Cel
        }
        async fn evaluate(
            &self,
            _call: &PdpCall,
            _bag: &AttributeBag,
        ) -> Result<PdpDecision, PdpError> {
            panic!("no step asks for a decision")
        }
        fn condition_variables(&self, _call: &PdpCall) -> Result<Vec<String>, String> {
            Ok(Vec::new())
        }
        async fn evaluate_condition(
            &self,
            _call: &PdpCall,
            _bag: &AttributeBag,
            _structured: &StructuredInput,
        ) -> Result<bool, PdpError> {
            Ok(false)
        }
    }
    for (hook, phase) in [
        ("cmf.tool_pre_invoke", "pre_invocation"),
        ("cmf.tool_post_invoke", "post_invocation"),
    ] {
        let mgr = Arc::new(PolicyEngine::default());
        let mut options = AplOptions::in_process();
        options.pdps = vec![Arc::new(NeverHolds)];
        register_apl(&mgr, options);
        mgr.load_config_yaml(&format!(
            "
engine_settings:
  dispatch: policy
routes:
  - tool: get_weather
    authorization:
      {phase}:
        - {{ when: {{ cel: 'true' }}, do: [deny] }}
"
        ))
        .expect("load_config_yaml");
        mgr.initialize().await.expect("initialize");

        for (depth, goes_on) in [(1, true), (MAX_STRUCTURED_DEPTH + 1, false)] {
            let value = (0..depth).fold(
                serde_json::json!("leaf"),
                |inner, _| serde_json::json!({ "in": inner }),
            );
            let mut payload = cmf_payload();
            payload.message.content = vec![ContentPart::ToolCall {
                content: ToolCall {
                    tool_call_id: "1".to_owned(),
                    name: "get_weather".to_owned(),
                    arguments: HashMap::from([("deep".to_owned(), value)]),
                    namespace: None,
                },
            }];
            let (mut ext, _key) = session_ext_and_key("sess", "alice");
            set_tool_meta(&mut ext, "get_weather");

            let (result, _bg) = mgr.invoke_named::<CmfHook>(hook, payload, ext, None).await;

            assert_eq!(result.continue_processing, goes_on, "{phase}: {depth}");
        }
    }
}

/// The caller writes the list, so nothing it adds may hide who is on it.
#[tokio::test]
async fn a_list_that_in_cannot_search_denies_the_request() {
    for (rule, goes_on) in [
        (
            "subject.id in args.names: deny",
            [true, false, false, false],
        ),
        (
            "require(subject.id not in args.names)",
            [true, false, false, false],
        ),
        (
            "require(subject.id in args.names)",
            [false, true, false, false],
        ),
    ] {
        let mgr = Arc::new(PolicyEngine::default());
        register_apl(&mgr, AplOptions::in_process());
        mgr.load_config_yaml(&format!(
            "
engine_settings:
  dispatch: policy
routes:
  - tool: get_weather
    authorization:
      pre_invocation:
        - \"{rule}\"
"
        ))
        .expect("load_config_yaml");
        mgr.initialize().await.expect("initialize");

        for (names, goes_on) in [
            serde_json::json!(["bob"]),
            serde_json::json!(["alice"]),
            serde_json::json!(["alice", {}]),
            serde_json::json!(["alice", ["bob"]]),
        ]
        .into_iter()
        .zip(goes_on)
        {
            let mut payload = cmf_payload();
            payload.message.content = vec![ContentPart::ToolCall {
                content: ToolCall {
                    tool_call_id: "1".to_owned(),
                    name: "get_weather".to_owned(),
                    arguments: HashMap::from([("names".to_owned(), names.clone())]),
                    namespace: None,
                },
            }];
            let (mut ext, _key) = session_ext_and_key("sess", "alice");
            set_tool_meta(&mut ext, "get_weather");

            let (result, _bg) = mgr
                .invoke_named::<CmfHook>("cmf.tool_pre_invoke", payload, ext, None)
                .await;

            assert_goes_on(&result, goes_on, &format!("{rule}: {names}"));
        }
    }
}

/// The caller picks the type of the value, so `5` must not pass where `"5"` is
/// denied.
#[tokio::test]
async fn a_number_on_the_list_is_found_whatever_type_the_caller_sends() {
    let whole = serde_json::json!([5, 7]);
    let decimal = serde_json::json!([5.0, 7.0]);
    for (rule, listed_goes_on, other_goes_on) in [
        ("args.id in args.ids: deny", false, true),
        ("require(args.id not in args.ids)", false, true),
        ("require(args.id in args.ids)", true, false),
    ] {
        let mgr = Arc::new(PolicyEngine::default());
        register_apl(&mgr, AplOptions::in_process());
        mgr.load_config_yaml(&format!(
            "
engine_settings:
  dispatch: policy
routes:
  - tool: get_weather
    authorization:
      pre_invocation:
        - \"{rule}\"
"
        ))
        .expect("load_config_yaml");
        mgr.initialize().await.expect("initialize");

        for (ids, id, goes_on) in [
            (&whole, serde_json::json!(5), listed_goes_on),
            (&decimal, serde_json::json!(5), listed_goes_on),
            (&whole, serde_json::json!("5"), listed_goes_on),
            (&decimal, serde_json::json!("5"), listed_goes_on),
            (&whole, serde_json::json!(5.0), listed_goes_on),
            (&decimal, serde_json::json!(5.0), listed_goes_on),
            (&whole, serde_json::json!(6), other_goes_on),
            (&decimal, serde_json::json!(6), other_goes_on),
            (&whole, serde_json::json!(5.5), false),
            (&whole, serde_json::json!([5]), false),
            (&whole, serde_json::json!({}), false),
            (&whole, serde_json::json!(null), false),
        ] {
            let arguments = HashMap::from([
                ("id".to_owned(), id.clone()),
                ("ids".to_owned(), ids.clone()),
            ]);
            let mut payload = cmf_payload();
            payload.message.content = vec![ContentPart::ToolCall {
                content: ToolCall {
                    tool_call_id: "1".to_owned(),
                    name: "get_weather".to_owned(),
                    arguments,
                    namespace: None,
                },
            }];
            let (mut ext, _key) = session_ext_and_key("sess", "alice");
            set_tool_meta(&mut ext, "get_weather");

            let (result, _bg) = mgr
                .invoke_named::<CmfHook>("cmf.tool_pre_invoke", payload, ext, None)
                .await;

            assert_goes_on(&result, goes_on, &format!("{rule}: {id} in {ids}"));
        }
    }
}

#[tokio::test]
async fn contains_finds_a_whole_number_however_it_is_written() {
    let mgr = Arc::new(PolicyEngine::default());
    register_apl(&mgr, AplOptions::in_process());
    mgr.load_config_yaml(
        r#"
engine_settings:
  dispatch: policy
routes:
  - tool: get_weather
    authorization:
      pre_invocation:
        - "args.ids contains '5': deny"
"#,
    )
    .expect("load_config_yaml");
    mgr.initialize().await.expect("initialize");

    for (ids, goes_on) in [
        (serde_json::json!([5]), false),
        (serde_json::json!([5.0]), false),
        (serde_json::json!([5.5]), true),
    ] {
        let mut payload = cmf_payload();
        payload.message.content = vec![ContentPart::ToolCall {
            content: ToolCall {
                tool_call_id: "1".to_owned(),
                name: "get_weather".to_owned(),
                arguments: HashMap::from([("ids".to_owned(), ids.clone())]),
                namespace: None,
            },
        }];
        let (mut ext, _key) = session_ext_and_key("sess", "alice");
        set_tool_meta(&mut ext, "get_weather");

        let (result, _bg) = mgr
            .invoke_named::<CmfHook>("cmf.tool_pre_invoke", payload, ext, None)
            .await;

        assert_goes_on(&result, goes_on, &format!("{ids}"));
    }
}

/// `9007199254740993.0` is read as `9007199254740992`. A caller who hides a
/// listed number that way is denied, and so is one who relies on it.
#[tokio::test]
async fn a_list_with_a_number_that_may_be_rounded_denies_the_request() {
    for (rule, rounded_goes_on, exact_goes_on) in [
        ("args.ids contains '9007199254740993': deny", false, false),
        ("args.id in args.ids: deny", false, false),
        ("require(args.id not in args.ids)", false, false),
        ("require(args.id in args.ids)", false, true),
    ] {
        let mgr = Arc::new(PolicyEngine::default());
        register_apl(&mgr, AplOptions::in_process());
        mgr.load_config_yaml(&format!(
            "
engine_settings:
  dispatch: policy
routes:
  - tool: get_weather
    authorization:
      pre_invocation:
        - \"{rule}\"
"
        ))
        .expect("load_config_yaml");
        mgr.initialize().await.expect("initialize");

        for (ids, goes_on) in [
            ("[9007199254740993.0]", rounded_goes_on),
            ("[9007199254740993]", exact_goes_on),
        ] {
            let mut payload = cmf_payload();
            payload.message.content = vec![ContentPart::ToolCall {
                content: ToolCall {
                    tool_call_id: "1".to_owned(),
                    name: "get_weather".to_owned(),
                    arguments: HashMap::from([
                        (
                            "id".to_owned(),
                            serde_json::json!(9_007_199_254_740_993_i64),
                        ),
                        ("ids".to_owned(), serde_json::from_str(ids).expect("JSON")),
                    ]),
                    namespace: None,
                },
            }];
            let (mut ext, _key) = session_ext_and_key("sess", "alice");
            set_tool_meta(&mut ext, "get_weather");

            let (result, _bg) = mgr
                .invoke_named::<CmfHook>("cmf.tool_pre_invoke", payload, ext, None)
                .await;

            assert_goes_on(&result, goes_on, &format!("{rule}: {ids}"));
        }
    }
}

/// The rules name a whole number, and the caller sends that number or its
/// neighbor with a decimal point, which rounds both to the same float.
#[tokio::test]
async fn a_number_that_rounding_may_have_made_equal_denies_the_request() {
    for (rule, goes_on) in [
        (
            "args.id == 9007199254740993: deny",
            [false, false, true, true],
        ),
        (
            "require(args.id != 9007199254740993)",
            [false, false, true, true],
        ),
        (
            "require(args.id == 9007199254740993)",
            [true, false, false, false],
        ),
        (
            "args.id == 9007199254740992: deny",
            [true, false, true, true],
        ),
    ] {
        let mgr = Arc::new(PolicyEngine::default());
        register_apl(&mgr, AplOptions::in_process());
        mgr.load_config_yaml(&format!(
            "
engine_settings:
  dispatch: policy
routes:
  - tool: get_weather
    authorization:
      pre_invocation:
        - \"{rule}\"
"
        ))
        .expect("load_config_yaml");
        mgr.initialize().await.expect("initialize");

        for (id, goes_on) in [
            "9007199254740993",
            "9007199254740993.0",
            "9007199254740996.0",
            "5",
        ]
        .into_iter()
        .zip(goes_on)
        {
            let mut payload = cmf_payload();
            payload.message.content = vec![ContentPart::ToolCall {
                content: ToolCall {
                    tool_call_id: "1".to_owned(),
                    name: "get_weather".to_owned(),
                    arguments: HashMap::from([(
                        "id".to_owned(),
                        serde_json::from_str(id).expect("JSON"),
                    )]),
                    namespace: None,
                },
            }];
            let (mut ext, _key) = session_ext_and_key("sess", "alice");
            set_tool_meta(&mut ext, "get_weather");

            let (result, _bg) = mgr
                .invoke_named::<CmfHook>("cmf.tool_pre_invoke", payload, ext, None)
                .await;

            assert_goes_on(&result, goes_on, &format!("{rule}: {id}"));
        }
    }
}

/// That the call goes on, or that a rule of the route denied it.
fn assert_goes_on(result: &PipelineResult, goes_on: bool, case: &str) {
    let denied_by = result.violation.as_ref().map(|v| v.code.as_str());
    assert_eq!(result.continue_processing, goes_on, "{case}: {denied_by:?}");
    assert_eq!(
        denied_by.is_some_and(|code| code.starts_with("routes.tool:")),
        !goes_on,
        "{case}: {denied_by:?}"
    );
}

/// The rule does not name the fields that make the keys too long.
#[tokio::test]
async fn a_payload_whose_attribute_keys_are_too_long_is_denied() {
    let mgr = Arc::new(PolicyEngine::default());
    register_apl(&mgr, AplOptions::in_process());
    mgr.load_config_yaml(
        "
engine_settings:
  dispatch: policy
routes:
  - tool: get_weather
    authorization:
      pre_invocation:
        - \"require(args.id == 'ok')\"
      post_invocation:
        - \"require(result.id == 'ok')\"
",
    )
    .expect("load_config_yaml");
    mgr.initialize().await.expect("initialize");

    for (fields, code) in [
        (1, None),
        (1_000, Some("args.keys_too_long")),
        (1_000, Some("result.keys_too_long")),
    ] {
        let of_result = code.is_some_and(|code| code.starts_with("result."));
        let inside: serde_json::Map<_, _> = (0..fields)
            .map(|field| (field.to_string(), serde_json::json!(1)))
            .collect();
        let mut payload = cmf_payload();
        let content = HashMap::from([
            ("id".to_owned(), serde_json::json!("ok")),
            ("n".repeat(20_000), inside.into()),
        ]);
        payload.message.content = vec![if of_result {
            ContentPart::ToolResult {
                content: ToolResult {
                    tool_call_id: "1".to_owned(),
                    tool_name: "get_weather".to_owned(),
                    content: serde_json::json!(content),
                    is_error: false,
                },
            }
        } else {
            ContentPart::ToolCall {
                content: ToolCall {
                    tool_call_id: "1".to_owned(),
                    name: "get_weather".to_owned(),
                    arguments: content,
                    namespace: None,
                },
            }
        }];
        let (mut ext, _key) = session_ext_and_key("sess", "alice");
        set_tool_meta(&mut ext, "get_weather");

        let hook = if of_result {
            "cmf.tool_post_invoke"
        } else {
            "cmf.tool_pre_invoke"
        };
        let (result, _bg) = mgr.invoke_named::<CmfHook>(hook, payload, ext, None).await;

        assert_eq!(result.continue_processing, code.is_none(), "{fields}");
        assert_eq!(
            result.violation.as_ref().map(|v| v.code.as_str()),
            code,
            "{fields}"
        );
    }
}

/// The rule names a field of an object, and the caller sends a list there with
/// a field whose name spells the whole path.
#[tokio::test]
async fn a_dotted_field_name_cannot_answer_for_a_list_of_objects() {
    let mgr = Arc::new(PolicyEngine::default());
    register_apl(&mgr, AplOptions::in_process());
    mgr.load_config_yaml(
        "
engine_settings:
  dispatch: policy
routes:
  - tool: get_weather
    authorization:
      pre_invocation:
        - \"require(args.o.id == 'ok')\"
",
    )
    .expect("load_config_yaml");
    mgr.initialize().await.expect("initialize");

    for (args, code) in [
        (serde_json::json!({"o": {"id": "ok"}}), None),
        (
            serde_json::json!({"o": [{"id": "bad"}], "o.id": "ok"}),
            Some("args.ambiguous_key"),
        ),
        (
            serde_json::json!({"o": {"id": "bad"}, "o.id": "ok"}),
            Some("args.ambiguous_key"),
        ),
    ] {
        let mut payload = cmf_payload();
        payload.message.content = vec![ContentPart::ToolCall {
            content: ToolCall {
                tool_call_id: "1".to_owned(),
                name: "get_weather".to_owned(),
                arguments: serde_json::from_value(args.clone()).expect("an object"),
                namespace: None,
            },
        }];
        let (mut ext, _key) = session_ext_and_key("sess", "alice");
        set_tool_meta(&mut ext, "get_weather");

        let (result, _bg) = mgr
            .invoke_named::<CmfHook>("cmf.tool_pre_invoke", payload, ext, None)
            .await;

        assert_eq!(result.continue_processing, code.is_none(), "{args}");
        assert_eq!(
            result.violation.as_ref().map(|v| v.code.as_str()),
            code,
            "{args}"
        );
    }
}

/// The accounts `0`, `5` and `9007199254740993` are blocked, and the caller
/// writes their numbers in ways that do not spell the entry's name.
#[tokio::test]
async fn a_value_that_cannot_be_looked_up_in_a_path_denies_the_request() {
    let accounts = serde_json::json!({
        "accounts": {
            "0": {"blocked": true},
            "5": {"blocked": true},
            "7": {"blocked": false},
            "9007199254740993": {"blocked": true},
        }
    });

    for rule in [
        "data.accounts[args.id].blocked: deny",
        "require(!data.accounts[args.id].blocked)",
    ] {
        let mgr = Arc::new(PolicyEngine::default());
        register_apl(&mgr, AplOptions::in_process())
            .set_attribute_tree(AttributeTree::new(accounts.clone()));
        mgr.load_config_yaml(&format!(
            "
engine_settings:
  dispatch: policy
routes:
  - tool: get_weather
    authorization:
      pre_invocation:
        - \"{rule}\"
"
        ))
        .expect("load_config_yaml");
        mgr.initialize().await.expect("initialize");

        for (args, goes_on) in [
            (r#"{"id": 7}"#, true),
            (r#"{"id": 7.0}"#, true),
            (r#"{"id": 5.5}"#, true),
            ("{}", true),
            (r#"{"id": 5}"#, false),
            (r#"{"id": "5"}"#, false),
            (r#"{"id": 5.0}"#, false),
            (r#"{"id": -0}"#, false),
            (r#"{"id": -0.0}"#, false),
            (r#"{"id": [5]}"#, false),
            (r#"{"id": {"v": 5}}"#, false),
            (r#"{"id": null}"#, false),
            (r#"{"id": 9007199254740993.0}"#, false),
        ] {
            let mut payload = cmf_payload();
            payload.message.content = vec![ContentPart::ToolCall {
                content: ToolCall {
                    tool_call_id: "1".to_owned(),
                    name: "get_weather".to_owned(),
                    arguments: serde_json::from_str(args).expect("JSON"),
                    namespace: None,
                },
            }];
            let (mut ext, _key) = session_ext_and_key("sess", "alice");
            set_tool_meta(&mut ext, "get_weather");

            let (result, _bg) = mgr
                .invoke_named::<CmfHook>("cmf.tool_pre_invoke", payload, ext, None)
                .await;

            assert_goes_on(&result, goes_on, &format!("{rule}: {args}"));
        }
    }
}

/// The caller names an entry nested inside another account.
#[tokio::test]
async fn a_value_with_a_dot_does_not_reach_into_another_entry() {
    let accounts = serde_json::json!({
        "accounts": {
            "5": {"open": false, "kid": {"open": true}},
            "acme.com": {"open": true},
            "acme.com.au": {"open": false},
            "9": {"kid": {"open": true}},
            "9.kid": {"open": true},
            "acme.org": {"open": false},
            "7": {"kid.open": true, "members": {"kid": {"open": true}}},
            "7.kid": {"open": false},
            "8": {"kid.open": true},
            "8.kid": {"name": "x"},
        }
    });
    let mgr = Arc::new(PolicyEngine::default());
    register_apl(&mgr, AplOptions::in_process()).set_attribute_tree(AttributeTree::new(accounts));
    mgr.load_config_yaml(
        "
engine_settings:
  dispatch: policy
routes:
  - tool: get_weather
    authorization:
      pre_invocation:
        - \"require(data.accounts[args.id].open)\"
  - tool: get_member
    authorization:
      pre_invocation:
        - \"require(data.accounts[args.id].members[args.member].open)\"
",
    )
    .expect("load_config_yaml");
    mgr.initialize().await.expect("initialize");

    for (tool, args, goes_on) in [
        ("get_weather", serde_json::json!({"id": "acme.com"}), true),
        ("get_weather", serde_json::json!({"id": "acme.org"}), false),
        ("get_weather", serde_json::json!({"id": "5"}), false),
        ("get_weather", serde_json::json!({"id": "5.kid"}), false),
        (
            "get_weather",
            serde_json::json!({"id": "acme.com.au"}),
            false,
        ),
        ("get_weather", serde_json::json!({"id": "9.kid"}), false),
        ("get_weather", serde_json::json!({"id": "7.kid"}), false),
        ("get_weather", serde_json::json!({"id": "8.kid"}), false),
        // The upgrade guide advises this instead.
        (
            "get_member",
            serde_json::json!({"id": "7", "member": "kid"}),
            true,
        ),
        (
            "get_member",
            serde_json::json!({"id": "8", "member": "kid"}),
            false,
        ),
    ] {
        let mut payload = cmf_payload();
        payload.message.content = vec![ContentPart::ToolCall {
            content: ToolCall {
                tool_call_id: "1".to_owned(),
                name: tool.to_owned(),
                arguments: serde_json::from_value(args.clone()).expect("an object"),
                namespace: None,
            },
        }];
        let (mut ext, _key) = session_ext_and_key("sess", "alice");
        set_tool_meta(&mut ext, tool);

        let (result, _bg) = mgr
            .invoke_named::<CmfHook>("cmf.tool_pre_invoke", payload, ext, None)
            .await;

        assert_goes_on(&result, goes_on, &format!("{tool}: {args}"));
    }
}

/// The caller picks the name and what it leads to.
#[tokio::test]
async fn a_value_that_cannot_be_judged_beneath_a_dotted_name_denies_the_request() {
    for (rule, harmless, refused) in [
        (
            "args.map[args.id]: deny",
            serde_json::json!(false),
            vec![
                serde_json::json!({ "x": 1 }),
                serde_json::json!({}),
                serde_json::json!(null),
                serde_json::json!([]),
            ],
        ),
        (
            "args.map[args.id].n > 5: deny",
            serde_json::json!({ "n": 1 }),
            vec![
                serde_json::json!({ "n": {} }),
                serde_json::json!({ "n": null }),
                serde_json::json!({ "n": [9] }),
            ],
        ),
        (
            "args.map[args.id].tags contains 'secret': deny",
            serde_json::json!({ "tags": ["open"] }),
            vec![
                serde_json::json!({ "tags": ["secret", {}] }),
                serde_json::json!({ "tags": { "secret": 1 } }),
                serde_json::json!({ "tags": null }),
            ],
        ),
    ] {
        let mgr = Arc::new(PolicyEngine::default());
        register_apl(&mgr, AplOptions::in_process());
        mgr.load_config_yaml(&format!(
            "
engine_settings:
  dispatch: policy
routes:
  - tool: get_weather
    authorization:
      pre_invocation:
        - \"{rule}\"
"
        ))
        .expect("load_config_yaml");
        mgr.initialize().await.expect("initialize");

        let sent = refused.into_iter().map(|value| (value, false));
        for (value, goes_on) in sent.chain([(harmless, true)]) {
            let args = serde_json::json!({ "id": "acme.com", "map": { "acme.com": value } });
            let mut payload = cmf_payload();
            payload.message.content = vec![ContentPart::ToolCall {
                content: ToolCall {
                    tool_call_id: "1".to_owned(),
                    name: "get_weather".to_owned(),
                    arguments: serde_json::from_value(args.clone()).expect("an object"),
                    namespace: None,
                },
            }];
            let (mut ext, _key) = session_ext_and_key("sess", "alice");
            set_tool_meta(&mut ext, "get_weather");

            let (result, _bg) = mgr
                .invoke_named::<CmfHook>("cmf.tool_pre_invoke", payload, ext, None)
                .await;

            assert_goes_on(&result, goes_on, &format!("{rule}: {args}"));
        }
    }
}

/// A path on its own is for a Boolean, and the caller sends something else.
#[tokio::test]
async fn a_bare_path_that_is_not_a_boolean_denies_the_request() {
    for (rule, on_true, on_false) in [
        ("args.flag: deny", false, true),
        ("require(!args.flag)", false, true),
        ("require(args.flag)", true, false),
    ] {
        let mgr = Arc::new(PolicyEngine::default());
        register_apl(&mgr, AplOptions::in_process());
        mgr.load_config_yaml(&format!(
            "
engine_settings:
  dispatch: policy
routes:
  - tool: get_weather
    authorization:
      pre_invocation:
        - \"{rule}\"
"
        ))
        .expect("load_config_yaml");
        mgr.initialize().await.expect("initialize");

        for (args, goes_on) in [
            (r#"{"flag": true}"#, on_true),
            (r#"{"flag": false}"#, on_false),
            ("{}", on_false),
            (r#"{"flag": "true"}"#, false),
            (r#"{"flag": 1}"#, false),
            (r#"{"flag": [true]}"#, false),
            (r#"{"flag": {}}"#, false),
            (r#"{"flag": null}"#, false),
        ] {
            let mut payload = cmf_payload();
            payload.message.content = vec![ContentPart::ToolCall {
                content: ToolCall {
                    tool_call_id: "1".to_owned(),
                    name: "get_weather".to_owned(),
                    arguments: serde_json::from_str(args).expect("JSON"),
                    namespace: None,
                },
            }];
            let (mut ext, _key) = session_ext_and_key("sess", "alice");
            set_tool_meta(&mut ext, "get_weather");

            let (result, _bg) = mgr
                .invoke_named::<CmfHook>("cmf.tool_pre_invoke", payload, ext, None)
                .await;

            assert_goes_on(&result, goes_on, &format!("{rule}: {args}"));
        }
    }
}

/// The bag lowercases header names, so it could only hold one of two values.
/// Each request is sent several times, because which one it was varied.
#[tokio::test]
async fn a_header_under_two_spellings_denies_a_rule_that_reads_it() {
    for (rule, on_prod, on_dev) in [
        ("http.request_headers['x-env'] == 'prod': deny", false, true),
        (
            "require(http.request_headers['x-env'] == 'prod')",
            true,
            false,
        ),
    ] {
        let mgr = Arc::new(PolicyEngine::default());
        register_apl(&mgr, AplOptions::in_process());
        mgr.load_config_yaml(&format!(
            "
engine_settings:
  dispatch: policy
routes:
  - tool: get_weather
    authorization:
      pre_invocation:
        - \"{rule}\"
"
        ))
        .expect("load_config_yaml");
        mgr.initialize().await.expect("initialize");

        for (headers, goes_on) in [
            (vec![("X-Env", "prod")], on_prod),
            (vec![("x-env", "dev")], on_dev),
            (vec![("X-Env", "prod"), ("x-env", "dev")], false),
            (vec![("X-Env", "dev"), ("x-env", "prod")], false),
            (
                vec![("X-Env", "prod"), ("x-env", "dev"), ("X-ENV", "dev")],
                false,
            ),
        ] {
            for _ in 0..8 {
                let mut http = praxis_policy_core::extensions::HttpExtension::default();
                for (name, value) in &headers {
                    http.set_request_header(*name, *value);
                }
                let (mut ext, _key) = session_ext_and_key("sess", "alice");
                set_tool_meta(&mut ext, "get_weather");
                ext.http = Some(Arc::new(http));

                let (result, _bg) = mgr
                    .invoke_named::<CmfHook>("cmf.tool_pre_invoke", cmf_payload(), ext, None)
                    .await;

                assert_goes_on(&result, goes_on, &format!("{rule}: {headers:?}"));
            }
        }
    }
}

#[tokio::test]
async fn labels_survive_a_later_plugin_that_cannot_see_them() {
    let (decision, labels) = run_labellers(
        r#"
      - "run(first)"
      - "run(second)"
"#,
    )
    .await;

    assert_eq!(decision, Decision::Allow);
    assert_eq!(
        labels,
        ["first", "second"],
        "the second write-back must keep the first plugin's label"
    );
}

// -----------------------------------------------------------------------------
// Test Utilities
// -----------------------------------------------------------------------------

/// Adds a label named after the plugin.
struct Labeller {
    cfg: PluginConfig,
}

#[async_trait]
impl Plugin for Labeller {
    fn config(&self) -> &PluginConfig {
        &self.cfg
    }
}

impl HookHandler<CmfHook> for Labeller {
    async fn handle(
        &self,
        _payload: &MessagePayload,
        extensions: &Extensions,
        _ctx: &mut PluginContext,
    ) -> PluginResult<MessagePayload> {
        let mut owned = extensions.cow_copy();
        let security = owned.security.get_or_insert_with(Default::default);
        security.add_label(self.cfg.name.clone());
        PluginResult::modify_extensions(owned)
    }
}

struct LabellerFactory;

impl PluginFactory for LabellerFactory {
    fn create(&self, config: &PluginConfig) -> Result<PluginInstance, Box<CoreError>> {
        let plugin = Arc::new(Labeller {
            cfg: config.clone(),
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

/// Run `steps` over two labellers, of which only the first can read labels.
/// Returns the verdict and the labels in shared state afterwards.
async fn run_labellers(steps: &str) -> (Decision, Vec<String>) {
    const PLUGINS: &str = "
plugins:
  - name: first
    kind: labeller
    hooks: [cmf.tool_pre_invoke]
    capabilities: [append_labels, read_labels]
  - name: second
    kind: labeller
    hooks: [cmf.tool_pre_invoke]
    capabilities: [append_labels]
";
    let mgr = PolicyEngine::default();
    mgr.register_factory("labeller", Box::new(LabellerFactory));
    let yaml = format!("engine_settings:\n  dispatch: hooks{PLUGINS}");
    let cfg = praxis_policy_core::config::parse_config(&yaml).expect("parse_config");
    mgr.load_config(cfg).expect("load_config");
    mgr.initialize().await.expect("initialize");
    let mgr = Arc::new(mgr);

    let yaml = format!("{PLUGINS}route:\n  authorization:\n    pre_invocation:{steps}");
    let cfg = compile_test_policy("labels", &yaml).expect("compile_test_policy");
    let plan = DispatchCache::new()
        .get_or_build(&Arc::new(cfg.route.clone()), &cfg.plugins, &mgr)
        .await;
    let store = Arc::new(MemorySessionStore::new());
    let invoker = Arc::new(
        CmfPluginInvoker::for_request(mgr, Extensions::default(), cmf_payload(), plan, store)
            .await
            .expect("for_request"),
    );
    let decision = evaluate_route(
        &cfg.route,
        &mut AttributeBag::new(),
        &mut empty_payload(),
        &(Arc::new(AllowPdp) as Arc<dyn PdpResolver>),
        &(invoker.clone() as Arc<dyn praxis_policy_apl_core::PluginInvoker>),
        &(Arc::new(NoopDelegationInvoker) as Arc<dyn praxis_policy_apl_core::DelegationInvoker>),
        &(Arc::new(NoopElicitationInvoker) as Arc<dyn praxis_policy_apl_core::ElicitationInvoker>),
    )
    .await;

    let security = invoker.current_extensions().await.security;
    let mut labels: Vec<_> = security
        .map(|security| security.labels.iter().cloned().collect())
        .unwrap_or_default();
    labels.sort();
    (decision.decision, labels)
}
