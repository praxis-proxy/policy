// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

// A label that one route saves to a session must reach every later route in
// it, whatever each route and its plugins may read.

#![allow(
    missing_docs,
    clippy::expect_used,
    clippy::field_reassign_with_default,
    clippy::panic,
    clippy::tests_outside_test_module,
    reason = "test and example code"
)]

use std::collections::HashSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use async_trait::async_trait;

use praxis_policy_apl_runtime::{
    AplOptions, DispatchCache, MemorySessionStore, MemorySessionStoreFactory, SessionStore,
    SessionStoreError, register_apl,
};
use praxis_policy_core::cmf::enums::Role;
use praxis_policy_core::cmf::{CmfHook, Message, MessagePayload};
use praxis_policy_core::context::PluginContext;
use praxis_policy_core::engine::PolicyEngine;
use praxis_policy_core::error::PluginError as CoreError;
use praxis_policy_core::executor::PipelineResult;
use praxis_policy_core::extensions::{
    AgentExtension, Extensions, MetaExtension, SecurityExtension, SubjectExtension,
    WorkloadIdentity,
};
use praxis_policy_core::factory::{PluginFactory, PluginInstance};
use praxis_policy_core::hooks::adapter::TypedHandlerAdapter;
use praxis_policy_core::hooks::trait_def::{HookHandler, PluginResult};
use praxis_policy_core::plugin::{Plugin, PluginConfig};

// -----------------------------------------------------------------------------
// Constants
// -----------------------------------------------------------------------------

const POLICY: &str = r#"
engine_settings:
  dispatch: policy
plugins:
  - name: reader
    kind: reader
    hooks: [cmf.tool_pre_invoke]
    capabilities: [read_workload, read_agent, read_subject, read_claims]
  - name: labeler
    kind: reader
    hooks: [cmf.tool_pre_invoke]
    capabilities: [append_labels]
routes:
  - tool: save
    authorization:
      pre_invocation:
        - "taint(secret, session)"
  - tool: save_with_reader
    authorization:
      pre_invocation:
        - "run(reader)"
        - "taint(secret, session)"
  - tool: save_with_labeler
    authorization:
      pre_invocation:
        - "run(labeler)"
        - "taint(secret, session)"
  - tool: save_on_response
    authorization:
      pre_invocation:
        - "run(reader)"
      post_invocation:
        - "taint(secret, session)"
  - tool: send
    authorization:
      pre_invocation:
        - "security.labels contains 'secret': deny('tainted', 'tainted')"
  - tool: send_internal
    authorization:
      pre_invocation:
        - "security.labels contains 'internal': deny('tainted', 'tainted')"
  - tool: send_with_reader
    authorization:
      pre_invocation:
        - "run(reader)"
        - "security.labels contains 'secret': deny('tainted', 'tainted')"
  - tool: reads_workload
    authorization:
      pre_invocation:
        - "require(caller_workload.client_id == 'agent-007')"
  - tool: reads_workload_with_reader
    authorization:
      pre_invocation:
        - "run(reader)"
        - "require(caller_workload.client_id == 'agent-007')"
  - tool: reads_agent
    authorization:
      pre_invocation:
        - "require(agent.session_id == 's-1')"
  - tool: reads_agent_with_reader
    authorization:
      pre_invocation:
        - "run(reader)"
        - "require(agent.session_id == 's-1')"
"#;

const SAVE_POLICY: &str = r#"
engine_settings:
  dispatch: policy
routes:
  - tool: save
    authorization:
      pre_invocation:
        - "taint(secret, session)"
"#;

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[tokio::test]
async fn routes_that_read_different_identity_fields_share_a_session() {
    for session in [
        Session::Host,
        Session::Credential,
        Session::Asserted,
        Session::Identity,
    ] {
        for save in ["save", "save_with_reader"] {
            for send in ["send", "send_with_reader"] {
                let engine = engine(None).await;
                let saved = call(&engine, save, session).await;
                assert!(saved.continue_processing, "{save} must be allowed");

                let sent = call(&engine, send, session).await;
                assert!(
                    !sent.continue_processing,
                    "{send} must see the label that {save} saved ({session:?} session)"
                );
            }
        }
    }
}

#[tokio::test]
async fn a_response_belongs_to_the_session_of_its_request() {
    let configured = format!("{POLICY}global: {{ session_store: {{ kind: memory }} }}\n");
    for (policy, baseline) in [
        (POLICY, None),
        (POLICY, Some(&["read_labels"][..])),
        (&configured, None),
    ] {
        for session in [
            Session::Host,
            Session::Credential,
            Session::Asserted,
            Session::Identity,
        ] {
            let store = Arc::new(MemorySessionStore::new());
            let engine = engine_for(policy, baseline, store).await;
            let response = request("save_on_response", session);
            let saved = invoke(&engine, "cmf.tool_post_invoke", response).await;
            assert!(saved.continue_processing, "the response must be allowed");

            for send in ["send", "send_with_reader"] {
                let sent = call(&engine, send, session).await;
                assert!(
                    !sent.continue_processing,
                    "{send} must see the label that the response saved ({session:?} session)"
                );
            }
        }
    }
}

#[tokio::test]
async fn a_scope_does_not_split_a_session() {
    for session in [
        Session::Host,
        Session::Credential,
        Session::Asserted,
        Session::Identity,
    ] {
        let engine = engine(None).await;
        let mut scoped = request("save", session);
        let meta = scoped.meta.get_or_insert_default();
        Arc::make_mut(meta).scope = Some("hr".to_owned());
        let saved = call_with(&engine, scoped).await;
        assert!(
            saved.continue_processing,
            "the saving route must be allowed"
        );

        let sent = call(&engine, "send", session).await;
        assert!(
            !sent.continue_processing,
            "a request without the scope must see the saved label ({session:?} session)"
        );
    }
}

#[tokio::test]
async fn a_narrow_baseline_does_not_split_a_session() {
    for baseline in [vec!["read_labels"], vec!["read_labels", "read_subject"]] {
        for session in [
            Session::Host,
            Session::Credential,
            Session::Asserted,
            Session::Identity,
        ] {
            let engine = engine(Some(&baseline)).await;
            let saved = call(&engine, "save_with_reader", session).await;
            assert!(
                saved.continue_processing,
                "the saving route must be allowed"
            );

            let sent = call(&engine, "send", session).await;
            assert!(
                !sent.continue_processing,
                "a route limited to {baseline:?} must see the saved label ({session:?} session)"
            );
        }
    }
}

#[tokio::test]
async fn resolving_the_session_does_not_let_a_policy_read_the_identity() {
    let engine = engine(Some(&["read_labels", "read_subject"])).await;

    for (hides, shows, session) in [
        (
            "reads_workload",
            "reads_workload_with_reader",
            Session::Identity,
        ),
        ("reads_agent", "reads_agent_with_reader", Session::Host),
    ] {
        let hidden = call(&engine, hides, session).await;
        assert!(
            !hidden.continue_processing,
            "{hides}: this host withholds it, so the rule must not see it"
        );

        let shown = call(&engine, shows, session).await;
        assert!(
            shown.continue_processing,
            "{shows}: a plugin here may read it, so the rule sees it: {:?}",
            shown.violation
        );
    }
}

#[tokio::test]
async fn an_identity_hidden_from_a_route_stays_on_the_request() {
    let engine = engine(Some(&["read_labels"])).await;

    let result = call(&engine, "save_with_labeler", Session::Identity).await;

    let security = result
        .modified_extensions
        .and_then(|extensions| extensions.security)
        .expect("the saved label changes the request");
    assert!(security.has_label("secret"), "the label must be kept");
    assert_eq!(
        security.subject.as_ref().and_then(|s| s.id.as_deref()),
        Some("alice"),
        "hiding the subject from policy must not remove it from the request"
    );
    assert_eq!(
        security
            .caller_workload
            .as_ref()
            .and_then(|w| w.client_id.as_deref()),
        Some("agent-007"),
        "hiding the workload from policy must not remove it from the request"
    );
}

#[tokio::test]
async fn a_label_already_on_the_request_is_saved_when_the_policy_adds_it() {
    let engine = engine(None).await;

    let saved = call_with(&engine, labelled("save", "secret")).await;
    assert!(
        saved.continue_processing,
        "the saving route must be allowed"
    );

    let sent = call(&engine, "send", Session::Identity).await;
    assert!(
        !sent.continue_processing,
        "the policy added the label to the session, so a later request must see it"
    );
}

#[tokio::test]
async fn a_label_already_on_the_request_is_not_saved_unless_the_policy_adds_it() {
    let engine = engine(None).await;

    let seen = call_with(&engine, labelled("save", "internal")).await;
    assert!(seen.continue_processing, "the saving route must be allowed");

    let next = call(&engine, "send_internal", Session::Identity).await;
    assert!(
        next.continue_processing,
        "no policy added this label to the session: {:?}",
        next.violation
    );
}

#[tokio::test]
async fn a_label_the_session_already_holds_is_not_written_again() {
    let store = Arc::new(CountingStore::default());
    let engine = engine_with(None, store.clone()).await;

    for _ in 0..3 {
        let saved = call(&engine, "save", Session::Identity).await;
        assert!(
            saved.continue_processing,
            "the saving route must be allowed"
        );
    }

    assert_eq!(
        store.writes.load(Ordering::Relaxed),
        1,
        "only the first request adds the label to the session"
    );
}

#[tokio::test]
async fn a_reload_without_a_session_store_block_returns_to_the_host_store() {
    let host_store = Arc::new(CountingStore::default());
    let engine = Arc::new(PolicyEngine::default());
    let mut options = AplOptions::in_process();
    options.session_store = host_store.clone();
    register_apl(&engine, options);
    engine
        .load_config_yaml(&format!(
            "{SAVE_POLICY}global:\n  session_store:\n    kind: memory\n"
        ))
        .expect("the policy loads");
    call(&engine, "save", Session::Identity).await;
    assert_eq!(
        host_store.writes.load(Ordering::Relaxed),
        0,
        "the block selects a store of its own"
    );

    engine
        .load_config_yaml(SAVE_POLICY)
        .expect("the policy reloads");
    call(&engine, "save", Session::Identity).await;

    assert_eq!(
        host_store.writes.load(Ordering::Relaxed),
        1,
        "the policy in force selects no store"
    );
}

#[tokio::test]
async fn engines_given_one_memory_factory_share_sessions() {
    let factory = Arc::new(MemorySessionStoreFactory::default());
    let engine = || {
        let engine = Arc::new(PolicyEngine::default());
        engine.register_factory("reader", Box::new(ReaderFactory));
        let mut options = AplOptions::in_process();
        options.session_store_factories.push(factory.clone());
        register_apl(&engine, options);
        engine
            .load_config_yaml(&format!(
                "{POLICY}global:\n  session_store:\n    kind: memory\n"
            ))
            .expect("the policy loads");
        engine
    };
    let (first, second) = (engine(), engine());

    call(&first, "save", Session::Identity).await;

    let result = call(&second, "send", Session::Identity).await;
    assert!(
        !result.continue_processing,
        "the second engine must see the label"
    );
}

// -----------------------------------------------------------------------------
// Test Utilities
// -----------------------------------------------------------------------------

/// Where a test request's session id comes from.
#[derive(Clone, Copy, Debug)]
enum Session {
    Asserted,
    Credential,
    Host,
    Identity,
}

struct Reader(PluginConfig);

#[async_trait]
impl Plugin for Reader {
    fn config(&self) -> &PluginConfig {
        &self.0
    }
}

impl HookHandler<CmfHook> for Reader {
    async fn handle(
        &self,
        _payload: &MessagePayload,
        _extensions: &Extensions,
        _ctx: &mut PluginContext,
    ) -> PluginResult<MessagePayload> {
        PluginResult::allow()
    }
}

struct ReaderFactory;

impl PluginFactory for ReaderFactory {
    fn create(&self, config: &PluginConfig) -> Result<PluginInstance, Box<CoreError>> {
        let plugin = Arc::new(Reader(config.clone()));
        Ok(PluginInstance {
            plugin: plugin.clone(),
            handlers: vec![(
                "cmf.tool_pre_invoke",
                Arc::new(TypedHandlerAdapter::<CmfHook, _>::new(plugin)),
            )],
        })
    }
}

#[derive(Default)]
struct CountingStore {
    inner: MemorySessionStore,
    writes: AtomicUsize,
}

#[async_trait]
impl SessionStore for CountingStore {
    async fn load_labels(&self, session_id: &str) -> Result<Vec<String>, SessionStoreError> {
        self.inner.load_labels(session_id).await
    }

    async fn append_labels(
        &self,
        session_id: &str,
        labels: &[String],
    ) -> Result<(), SessionStoreError> {
        self.writes.fetch_add(1, Ordering::Relaxed);
        self.inner.append_labels(session_id, labels).await
    }
}

async fn engine(baseline: Option<&[&str]>) -> Arc<PolicyEngine> {
    engine_with(baseline, Arc::new(MemorySessionStore::new())).await
}

async fn engine_with(
    baseline: Option<&[&str]>,
    session_store: Arc<dyn SessionStore>,
) -> Arc<PolicyEngine> {
    engine_for(POLICY, baseline, session_store).await
}

async fn engine_for(
    policy: &str,
    baseline: Option<&[&str]>,
    session_store: Arc<dyn SessionStore>,
) -> Arc<PolicyEngine> {
    let engine = Arc::new(PolicyEngine::default());
    engine.register_factory("reader", Box::new(ReaderFactory));
    register_apl(
        &engine,
        AplOptions {
            dispatch_cache: Arc::new(DispatchCache::new()),
            session_store,
            pdps: Vec::new(),
            pdp_factories: Vec::new(),
            session_store_factories: Vec::new(),
            base_capabilities: baseline.map(|caps| {
                caps.iter()
                    .map(|cap| (*cap).to_owned())
                    .collect::<HashSet<_>>()
            }),
        },
    );
    engine.load_config_yaml(policy).expect("the policy loads");
    engine.initialize().await.expect("the engine starts");
    engine
}

async fn call(engine: &PolicyEngine, tool: &str, session: Session) -> PipelineResult {
    call_with(engine, request(tool, session)).await
}

async fn call_with(engine: &PolicyEngine, request: Extensions) -> PipelineResult {
    invoke(engine, "cmf.tool_pre_invoke", request).await
}

async fn invoke(engine: &PolicyEngine, hook: &str, request: Extensions) -> PipelineResult {
    let payload = MessagePayload {
        message: Message::text(Role::User, "hi"),
    };
    let (result, _background) = engine
        .invoke_named::<CmfHook>(hook, payload, request, None)
        .await;
    result
}

fn labelled(tool: &str, label: &str) -> Extensions {
    let mut request = request(tool, Session::Identity);
    let security = request.security.get_or_insert_default();
    Arc::make_mut(security).add_label(label);
    request
}

fn request(tool: &str, session: Session) -> Extensions {
    let mut agent = AgentExtension::default();
    let mut subject = SubjectExtension {
        id: Some("alice".to_owned()),
        ..Default::default()
    };
    match session {
        Session::Asserted => agent.asserted_session_id = Some("s-1".to_owned()),
        Session::Credential => subject.session_id = Some("s-1".to_owned()),
        Session::Host => agent.session_id = Some("s-1".to_owned()),
        Session::Identity => {},
    }
    let mut workload = WorkloadIdentity::default();
    workload.client_id = Some("agent-007".to_owned());
    let mut security = SecurityExtension::default();
    security.subject = Some(subject);
    security.caller_workload = Some(workload);
    let mut meta = MetaExtension::default();
    meta.entity_type = Some("tool".to_owned());
    meta.entity_name = Some(tool.to_owned());
    Extensions {
        agent: Some(Arc::new(agent)),
        meta: Some(Arc::new(meta)),
        security: Some(Arc::new(security)),
        ..Default::default()
    }
}
