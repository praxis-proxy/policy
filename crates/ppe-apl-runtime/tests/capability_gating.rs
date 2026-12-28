// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

// Capability-gating end-to-end. praxis-policy-core's executor calls
// `filter_extensions(&ext, &caps)` before every handler invoke — so the
// synthetic `AplRouteHandler` must declare a capability set wide enough
// to cover every downstream plugin it dispatches, otherwise:
//
//   - APL predicates read from a stripped attribute bag (silently wrong
//     policy decisions).
//   - Downstream plugins receive a doubly-filtered view (their own caps
//     applied on top of an already-stripped one).
//   - Write attempts (append_labels, append_delegation, write_headers)
//     fail the monotonicity check on the way back out of the handler.
//
// These tests verify the visitor computes
// `base_capabilities ∪ per-route plugin union` and sets it on the
// synthetic `PluginConfig`.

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
use chrono::{Duration, Utc};

use praxis_policy_core::cmf::enums::Role;
use praxis_policy_core::cmf::{CmfHook, ContentPart, Message, MessagePayload, ToolCall};
use praxis_policy_core::context::PluginContext;
use praxis_policy_core::delegation::{DelegationPayload, HOOK_TOKEN_DELEGATE, TokenDelegateHook};
use praxis_policy_core::engine::PolicyEngine;
use praxis_policy_core::error::PluginError as CoreError;
use praxis_policy_core::executor::PipelineResult;
use praxis_policy_core::extensions::raw_credentials::{
    Credential, RawCredentialsExtension, RawDelegatedToken, RawInboundToken, TokenKind, TokenRole,
};
use praxis_policy_core::extensions::{
    AcquiredFacts, AgentExtension, ClientExtension, DelegationExtension, LlmRequestDocument,
    MetaExtension, MetadataCacheDisposition, SecurityExtension, SubjectExtension, WorkloadIdentity,
};
use praxis_policy_core::factory::{PluginFactory, PluginInstance};
use praxis_policy_core::hooks::adapter::TypedHandlerAdapter;
use praxis_policy_core::hooks::payload::Extensions;
use praxis_policy_core::hooks::trait_def::{HookHandler, PluginResult};
use praxis_policy_core::plugin::{Plugin, PluginConfig};
use praxis_policy_core::revocation::{IdentitySlot, RevocationCheck, RevocationHook};

use praxis_policy_apl_core::attributes::AttributeBag;
use praxis_policy_apl_core::evaluator::Decision;
use praxis_policy_apl_core::route::StructuredInput;
use praxis_policy_apl_core::step::{PdpCall, PdpDecision, PdpDialect, PdpError, PdpResolver};
use praxis_policy_apl_runtime::{AplOptions, DispatchCache, MemorySessionStore, register_apl};

// =====================================================================
// Fixtures
// =====================================================================

/// Plugin that records whether it saw `security.labels` populated.
/// Used to verify that `read_labels` capability propagates through the
/// synthetic handler so the inner plugin's filtered view actually
/// contains labels.
struct LabelReader {
    cfg: PluginConfig,
    observed_labels: Arc<std::sync::Mutex<Vec<String>>>,
}

#[async_trait]
impl Plugin for LabelReader {
    fn config(&self) -> &PluginConfig {
        &self.cfg
    }
}

impl HookHandler<CmfHook> for LabelReader {
    async fn handle(
        &self,
        _payload: &MessagePayload,
        extensions: &Extensions,
        _ctx: &mut PluginContext,
    ) -> PluginResult<MessagePayload> {
        let seen: Vec<String> = extensions
            .security
            .as_ref()
            .map(|s| s.labels.iter().cloned().collect())
            .unwrap_or_default();
        *self.observed_labels.lock().unwrap() = seen;
        PluginResult::allow()
    }
}

struct LabelReaderFactory {
    observed_labels: Arc<std::sync::Mutex<Vec<String>>>,
}

impl PluginFactory for LabelReaderFactory {
    fn create(&self, config: &PluginConfig) -> Result<PluginInstance, Box<CoreError>> {
        let plugin = Arc::new(LabelReader {
            cfg: config.clone(),
            observed_labels: Arc::clone(&self.observed_labels),
        });
        Ok(PluginInstance {
            plugin: plugin.clone(),
            handlers: vec![
                (
                    "cmf.tool_pre_invoke",
                    Arc::new(TypedHandlerAdapter::<CmfHook, _>::new(plugin.clone())),
                ),
                (
                    "cmf.tool_post_invoke",
                    Arc::new(TypedHandlerAdapter::<CmfHook, _>::new(plugin)),
                ),
            ],
        })
    }
}

/// Plugin that records whether it was shown the client and the workloads.
struct CallerReader {
    cfg: PluginConfig,
    observed: Arc<std::sync::Mutex<Vec<bool>>>,
}

#[async_trait]
impl Plugin for CallerReader {
    fn config(&self) -> &PluginConfig {
        &self.cfg
    }
}

impl HookHandler<CmfHook> for CallerReader {
    async fn handle(
        &self,
        _payload: &MessagePayload,
        extensions: &Extensions,
        _ctx: &mut PluginContext,
    ) -> PluginResult<MessagePayload> {
        self.observed
            .lock()
            .unwrap()
            .push(extensions.security.as_ref().is_some_and(|security| {
                security.client.is_some()
                    || security.caller_workload.is_some()
                    || security.this_workload.is_some()
            }));
        PluginResult::allow()
    }
}

struct CallerReaderFactory {
    observed: Arc<std::sync::Mutex<Vec<bool>>>,
}

impl PluginFactory for CallerReaderFactory {
    fn create(&self, config: &PluginConfig) -> Result<PluginInstance, Box<CoreError>> {
        let plugin = Arc::new(CallerReader {
            cfg: config.clone(),
            observed: Arc::clone(&self.observed),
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

/// Plugin that records whether a dispatch received the parent's metadata.
struct MetadataReader {
    cfg: PluginConfig,
    observed: Arc<std::sync::Mutex<Vec<bool>>>,
}

#[async_trait]
impl Plugin for MetadataReader {
    fn config(&self) -> &PluginConfig {
        &self.cfg
    }
}

impl HookHandler<CmfHook> for MetadataReader {
    async fn handle(
        &self,
        _payload: &MessagePayload,
        extensions: &Extensions,
        _ctx: &mut PluginContext,
    ) -> PluginResult<MessagePayload> {
        self.observed
            .lock()
            .unwrap()
            .push(extensions.metadata.is_some());
        PluginResult::allow()
    }
}

struct MetadataReaderFactory {
    hook: &'static str,
    observed: Arc<std::sync::Mutex<Vec<bool>>>,
}

struct MetadataPdpRecorder {
    observed: Arc<std::sync::Mutex<Vec<bool>>>,
    requires_metadata: bool,
}

#[async_trait]
impl PdpResolver for MetadataPdpRecorder {
    fn dialect(&self) -> PdpDialect {
        PdpDialect::Cel
    }

    fn requires_metadata(&self, _call: &PdpCall) -> bool {
        self.requires_metadata
    }

    async fn evaluate(&self, _call: &PdpCall, bag: &AttributeBag) -> Result<PdpDecision, PdpError> {
        self.observed
            .lock()
            .unwrap()
            .push(bag.contains("metadata.account.active"));
        Ok(PdpDecision {
            cacheable: true,
            decision: Decision::Allow,
            diagnostics: Vec::new(),
        })
    }
}

impl PluginFactory for MetadataReaderFactory {
    fn create(&self, config: &PluginConfig) -> Result<PluginInstance, Box<CoreError>> {
        let plugin = Arc::new(MetadataReader {
            cfg: config.clone(),
            observed: Arc::clone(&self.observed),
        });
        Ok(PluginInstance {
            plugin: plugin.clone(),
            handlers: vec![(
                self.hook,
                Arc::new(TypedHandlerAdapter::<CmfHook, _>::new(plugin)),
            )],
        })
    }
}

/// Plugin that appends a label via `modify_extensions`. Used to verify
/// write-cap propagation: requires both an `append_labels` declaration
/// on the plugin AND the synthetic handler to also be granted
/// `append_labels` so the executor accepts the mutation on the way
/// back out.
struct LabelWriter {
    cfg: PluginConfig,
}

#[async_trait]
impl Plugin for LabelWriter {
    fn config(&self) -> &PluginConfig {
        &self.cfg
    }
}

impl HookHandler<CmfHook> for LabelWriter {
    async fn handle(
        &self,
        _payload: &MessagePayload,
        extensions: &Extensions,
        _ctx: &mut PluginContext,
    ) -> PluginResult<MessagePayload> {
        let mut owned = extensions.cow_copy();
        let security = owned.security.get_or_insert_with(Default::default);
        security.add_label("APPENDED");
        PluginResult::modify_extensions(owned)
    }
}

struct LabelWriterFactory;
impl PluginFactory for LabelWriterFactory {
    fn create(&self, config: &PluginConfig) -> Result<PluginInstance, Box<CoreError>> {
        let plugin = Arc::new(LabelWriter {
            cfg: config.clone(),
        });
        Ok(PluginInstance {
            plugin: plugin.clone(),
            handlers: vec![
                (
                    "cmf.tool_pre_invoke",
                    Arc::new(TypedHandlerAdapter::<CmfHook, _>::new(plugin.clone())),
                ),
                (
                    "cmf.tool_post_invoke",
                    Arc::new(TypedHandlerAdapter::<CmfHook, _>::new(plugin)),
                ),
            ],
        })
    }
}

/// Plugin that records the `llm_request` slot it was handed.
struct LlmRequestReader {
    cfg: PluginConfig,
    observed: Arc<std::sync::Mutex<Vec<Option<LlmRequestDocument>>>>,
}

#[async_trait]
impl Plugin for LlmRequestReader {
    fn config(&self) -> &PluginConfig {
        &self.cfg
    }
}

impl HookHandler<CmfHook> for LlmRequestReader {
    async fn handle(
        &self,
        _payload: &MessagePayload,
        extensions: &Extensions,
        _ctx: &mut PluginContext,
    ) -> PluginResult<MessagePayload> {
        self.observed
            .lock()
            .unwrap()
            .push(extensions.llm_request.clone());
        PluginResult::allow()
    }
}

struct LlmRequestReaderFactory {
    observed: Arc<std::sync::Mutex<Vec<Option<LlmRequestDocument>>>>,
}

/// Vault-shaped delegate used to exercise the production APL route handler.
/// It requires an inbound caller token and writes a delegated token back into
/// request extensions, matching the two credential capabilities Vault needs.
struct VaultShapedDelegate {
    cfg: PluginConfig,
    observed_bearer: Arc<std::sync::Mutex<Vec<String>>>,
    observed_metadata: Arc<std::sync::Mutex<Vec<bool>>>,
}

#[async_trait]
impl Plugin for VaultShapedDelegate {
    fn config(&self) -> &PluginConfig {
        &self.cfg
    }
}

impl HookHandler<TokenDelegateHook> for VaultShapedDelegate {
    async fn handle(
        &self,
        payload: &DelegationPayload,
        extensions: &Extensions,
        _ctx: &mut PluginContext,
    ) -> PluginResult<DelegationPayload> {
        self.observed_bearer
            .lock()
            .unwrap()
            .push(payload.bearer_token().to_owned());
        self.observed_metadata
            .lock()
            .unwrap()
            .push(extensions.metadata.is_some());

        let mut updated = payload.clone();
        updated.delegated_token = Some(
            RawDelegatedToken::new(
                "ghp_example",
                "Authorization",
                payload.target_audience().unwrap_or_default(),
                payload.required_permissions().to_vec(),
                Utc::now() + Duration::seconds(300),
            )
            .with_outbound_prefix("token "),
        );
        PluginResult::modify_payload(updated)
    }
}

struct VaultShapedDelegateFactory {
    observed_bearer: Arc<std::sync::Mutex<Vec<String>>>,
    observed_metadata: Arc<std::sync::Mutex<Vec<bool>>>,
}

impl PluginFactory for VaultShapedDelegateFactory {
    fn create(&self, config: &PluginConfig) -> Result<PluginInstance, Box<CoreError>> {
        let plugin = Arc::new(VaultShapedDelegate {
            cfg: config.clone(),
            observed_bearer: Arc::clone(&self.observed_bearer),
            observed_metadata: Arc::clone(&self.observed_metadata),
        });
        Ok(PluginInstance {
            plugin: plugin.clone(),
            handlers: vec![(
                HOOK_TOKEN_DELEGATE,
                Arc::new(TypedHandlerAdapter::<TokenDelegateHook, _>::new(plugin)),
            )],
        })
    }
}

impl PluginFactory for LlmRequestReaderFactory {
    fn create(&self, config: &PluginConfig) -> Result<PluginInstance, Box<CoreError>> {
        let plugin = Arc::new(LlmRequestReader {
            cfg: config.clone(),
            observed: Arc::clone(&self.observed),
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

fn cmf_payload(text: &str) -> MessagePayload {
    MessagePayload {
        message: Message::text(Role::User, text),
    }
}

fn meta_for_tool(name: &str) -> MetaExtension {
    let mut meta = MetaExtension::default();
    meta.entity_type = Some("tool".to_owned());
    meta.entity_name = Some(name.to_owned());
    meta
}

fn extensions_with_label(label: &str) -> Extensions {
    let mut security = SecurityExtension::default();
    security.add_label(label.to_owned());
    Extensions {
        meta: Some(Arc::new(meta_for_tool("get_weather"))),
        security: Some(Arc::new(security)),
        ..Default::default()
    }
}

fn extensions_with_metadata(active: bool) -> Extensions {
    extensions_with_metadata_for("get_weather", active)
}

fn extensions_with_metadata_for(tool: &str, active: bool) -> Extensions {
    let mut extensions = Extensions {
        meta: Some(Arc::new(meta_for_tool(tool))),
        ..Default::default()
    };
    extensions
        .install_metadata(
            "account",
            "metadata/http",
            AcquiredFacts::success(
                serde_json::json!({"active": active, "allowed_regions": ["eu"]}),
                "2026-10-19T12:00:00Z"
                    .parse()
                    .expect("a literal RFC3339 instant"),
                MetadataCacheDisposition::Disabled,
            ),
        )
        .expect("metadata fixture installs");
    extensions
}

fn extensions_with_metadata_error() -> Extensions {
    let mut extensions = Extensions {
        meta: Some(Arc::new(meta_for_tool("get_weather"))),
        ..Default::default()
    };
    extensions
        .install_metadata(
            "account",
            "metadata/http",
            AcquiredFacts::error(
                "metadata.upstream_error",
                MetadataCacheDisposition::Disabled,
            ),
        )
        .expect("error metadata fixture installs");
    extensions
}

// =====================================================================
// Scenarios
// =====================================================================

#[tokio::test]
async fn acquired_metadata_changes_the_apl_decision() {
    const YAML: &str = r#"
engine_settings:
  dispatch: policy
plugins: []
routes:
  - tool: get_weather
    authorization:
      pre_invocation:
        - "require(metadata.account.active)"
"#;

    let mgr = Arc::new(PolicyEngine::default());
    register_apl(&mgr, AplOptions::in_process());
    mgr.load_config_yaml(YAML).expect("load_config_yaml");
    mgr.initialize().await.expect("initialize");

    let (allowed, _bg) = mgr
        .invoke_named::<CmfHook>(
            "cmf.tool_pre_invoke",
            cmf_payload("hi"),
            extensions_with_metadata(true),
            None,
        )
        .await;
    assert!(
        allowed.continue_processing,
        "true acquired fact should allow: {:?}",
        allowed.violation
    );

    let (denied, _bg) = mgr
        .invoke_named::<CmfHook>(
            "cmf.tool_pre_invoke",
            cmf_payload("hi"),
            extensions_with_metadata(false),
            None,
        )
        .await;
    assert!(
        !denied.continue_processing,
        "false acquired fact should deny"
    );
}

#[tokio::test]
async fn apl_reads_metadata_provenance_leaves() {
    const YAML: &str = r#"
engine_settings:
  dispatch: policy
plugins: []
routes:
  - tool: get_weather
    authorization:
      pre_invocation:
        - "require(metadata.account.$outcome == 'success')"
"#;
    let mgr = Arc::new(PolicyEngine::default());
    register_apl(&mgr, AplOptions::in_process());
    mgr.load_config_yaml(YAML)
        .expect("a `$` provenance leaf must parse");
    mgr.initialize().await.expect("initialize");

    let (allowed, _bg) = mgr
        .invoke_named::<CmfHook>(
            "cmf.tool_pre_invoke",
            cmf_payload("hi"),
            extensions_with_metadata(true),
            None,
        )
        .await;
    assert!(
        allowed.continue_processing,
        "a success record should allow: {:?}",
        allowed.violation
    );

    let (denied, _bg) = mgr
        .invoke_named::<CmfHook>(
            "cmf.tool_pre_invoke",
            cmf_payload("hi"),
            extensions_with_metadata_error(),
            None,
        )
        .await;
    assert!(!denied.continue_processing, "an error record should deny");
}

#[tokio::test]
async fn route_predicates_read_metadata_without_a_baseline_grant() {
    const YAML: &str = r#"
engine_settings:
  dispatch: policy
plugins: []
routes:
  - tool: get_weather
    authorization:
      pre_invocation:
        - "require(metadata.account.active)"
"#;
    let mgr = Arc::new(PolicyEngine::default());
    register_apl(&mgr, AplOptions::in_process());
    mgr.load_config_yaml(YAML).expect("load_config_yaml");
    mgr.initialize().await.expect("initialize");

    let (result, _bg) = mgr
        .invoke_named::<CmfHook>(
            "cmf.tool_pre_invoke",
            cmf_payload("hi"),
            extensions_with_metadata(true),
            None,
        )
        .await;

    assert!(
        result.continue_processing,
        "the synthetic APL handler infers read_metadata from the predicate: {:?}",
        result.violation
    );
}

#[tokio::test]
async fn conditional_args_pipeline_reads_inferred_metadata_end_to_end() {
    const YAML: &str = r#"
engine_settings:
  dispatch: policy
plugins: []
routes:
  - tool: classify
    args:
      city: "str | redact(metadata.account.active)"
    authorization:
      pre_invocation:
        - allow
"#;

    let mgr = Arc::new(PolicyEngine::default());
    register_apl(&mgr, AplOptions::in_process());
    mgr.load_config_yaml(YAML).expect("configuration loads");
    mgr.initialize().await.expect("engine initializes");

    let (result, _) = mgr
        .invoke_named::<CmfHook>(
            "cmf.tool_pre_invoke",
            tool_call_payload(serde_json::json!({"city": "Paris"})),
            extensions_with_metadata_for("classify", true),
            None,
        )
        .await;

    assert!(
        result.continue_processing,
        "the conditional pipeline should allow: {:?}",
        result.violation
    );
    let forwarded = result
        .modified_payload
        .as_ref()
        .and_then(|payload| payload.as_any().downcast_ref::<MessagePayload>())
        .expect("a true metadata condition must return the rewritten CMF payload");
    let city = forwarded
        .message
        .content
        .iter()
        .find_map(|part| match part {
            ContentPart::ToolCall { content } => content.arguments.get("city"),
            _ => None,
        });
    assert_eq!(
        city,
        Some(&serde_json::json!("[REDACTED]")),
        "the metadata-gated pipeline must redact the exact tool-call argument"
    );
}

#[tokio::test]
async fn metadata_backed_restriction_reads_inferred_metadata_end_to_end() {
    const YAML: &str = "
engine_settings:
  dispatch: policy
plugins: []
routes:
  - tool: get_weather
    authorization:
      pre_invocation:
        - restrict:
            allow_regions: metadata.account.allowed_regions
";

    let mgr = Arc::new(PolicyEngine::default());
    register_apl(&mgr, AplOptions::in_process());
    mgr.load_config_yaml(YAML).expect("configuration loads");
    mgr.initialize().await.expect("engine initializes");

    let (result, _) = mgr
        .invoke_named::<CmfHook>(
            "cmf.tool_pre_invoke",
            cmf_payload("metadata-backed restriction"),
            extensions_with_metadata(true),
            None,
        )
        .await;

    assert!(
        result.continue_processing,
        "the metadata-backed restriction should allow: {:?}",
        result.violation
    );
    let constraint = result
        .modified_extensions
        .and_then(|extensions| extensions.candidate_constraint.clone())
        .expect("the restriction should emit a candidate constraint");
    assert_eq!(
        constraint.allow_regions.as_deref(),
        Some(&["eu".to_owned()][..])
    );
}

#[tokio::test]
async fn resolver_policy_dependency_grants_metadata_end_to_end() {
    const YAML: &str = r#"
engine_settings:
  dispatch: policy
plugins: []
routes:
  - tool: get_weather
    authorization:
      pre_invocation:
        - cel:
            expr: "true"
"#;

    let mgr = Arc::new(PolicyEngine::default());
    let observed = Arc::new(std::sync::Mutex::new(Vec::new()));
    let mut options = AplOptions::in_process();
    options.pdps.push(Arc::new(MetadataPdpRecorder {
        observed: Arc::clone(&observed),
        requires_metadata: true,
    }));
    register_apl(&mgr, options);
    mgr.load_config_yaml(YAML).expect("configuration loads");
    mgr.initialize().await.expect("engine initializes");

    let (result, _) = mgr
        .invoke_named::<CmfHook>(
            "cmf.tool_pre_invoke",
            cmf_payload("metadata-backed PDP"),
            extensions_with_metadata(true),
            None,
        )
        .await;

    assert!(
        result.continue_processing,
        "the resolver-backed route should allow: {:?}",
        result.violation
    );
    assert_eq!(
        *observed.lock().unwrap(),
        vec![true],
        "a resolver's compiled-policy dependency must widen the synthetic handler"
    );
}

#[tokio::test]
async fn metadata_capability_is_inferred_per_request_and_response_half() {
    const YAML: &str = r#"
engine_settings:
  dispatch: policy
plugins: []
routes:
  - tool: get_weather
    authorization:
      pre_invocation:
        - cel:
            expr: "true"
      post_invocation:
        - "require(metadata.account.active)"
        - cel:
            expr: "true"
"#;

    let mgr = Arc::new(PolicyEngine::default());
    let observed = Arc::new(std::sync::Mutex::new(Vec::new()));
    let mut options = AplOptions::in_process();
    options.pdps.push(Arc::new(MetadataPdpRecorder {
        observed: Arc::clone(&observed),
        requires_metadata: false,
    }));
    register_apl(&mgr, options);
    mgr.load_config_yaml(YAML).expect("configuration loads");
    mgr.initialize().await.expect("engine initializes");

    for hook in ["cmf.tool_pre_invoke", "cmf.tool_post_invoke"] {
        let (result, _) = mgr
            .invoke_named::<CmfHook>(
                hook,
                cmf_payload("phase-specific metadata"),
                extensions_with_metadata(true),
                None,
            )
            .await;
        assert!(
            result.continue_processing,
            "{hook} should allow: {:?}",
            result.violation
        );
    }

    assert_eq!(
        *observed.lock().unwrap(),
        vec![false, true],
        "only the response half should receive metadata"
    );
}

#[tokio::test]
async fn response_plugin_capability_does_not_widen_request_handler() {
    const YAML: &str = r#"
engine_settings:
  dispatch: policy
plugins:
  - name: metadata-reader
    kind: metadata-reader
    hooks: [cmf.tool_post_invoke]
    capabilities: [read_metadata]
routes:
  - tool: get_weather
    authorization:
      pre_invocation:
        - cel:
            expr: "true"
      post_invocation:
        - "run(metadata-reader)"
"#;

    let plugin_observed = Arc::new(std::sync::Mutex::new(Vec::new()));
    let pdp_observed = Arc::new(std::sync::Mutex::new(Vec::new()));
    let mgr = Arc::new(PolicyEngine::default());
    mgr.register_factory(
        "metadata-reader",
        Box::new(MetadataReaderFactory {
            hook: "cmf.tool_post_invoke",
            observed: Arc::clone(&plugin_observed),
        }),
    );
    let mut options = AplOptions::in_process();
    options.pdps.push(Arc::new(MetadataPdpRecorder {
        observed: Arc::clone(&pdp_observed),
        requires_metadata: false,
    }));
    register_apl(&mgr, options);
    mgr.load_config_yaml(YAML).expect("configuration loads");
    mgr.initialize().await.expect("engine initializes");

    let (result, _) = mgr
        .invoke_named::<CmfHook>(
            "cmf.tool_pre_invoke",
            cmf_payload("phase-specific plugin capability"),
            extensions_with_metadata(true),
            None,
        )
        .await;

    assert!(
        result.continue_processing,
        "the request handler should allow: {:?}",
        result.violation
    );
    assert_eq!(
        *pdp_observed.lock().unwrap(),
        vec![false],
        "a response-only plugin must not grant metadata to the request handler"
    );
    assert!(
        plugin_observed.lock().unwrap().is_empty(),
        "the response-only plugin must not run on the request hook"
    );
}

#[tokio::test]
async fn metadata_capability_is_recomputed_when_configuration_reloads() {
    const WITHOUT_METADATA: &str = r#"
engine_settings:
  dispatch: policy
plugins: []
routes:
  - tool: get_weather
    authorization:
      pre_invocation:
        - cel:
            expr: "true"
"#;
    const WITH_METADATA: &str = r#"
engine_settings:
  dispatch: policy
plugins: []
routes:
  - tool: get_weather
    authorization:
      pre_invocation:
        - "require(metadata.account.active)"
        - cel:
            expr: "true"
"#;

    let mgr = Arc::new(PolicyEngine::default());
    let observed = Arc::new(std::sync::Mutex::new(Vec::new()));
    let mut options = AplOptions::in_process();
    options.pdps.push(Arc::new(MetadataPdpRecorder {
        observed: Arc::clone(&observed),
        requires_metadata: false,
    }));
    register_apl(&mgr, options);

    mgr.load_config_yaml(WITHOUT_METADATA)
        .expect("the initial configuration loads");
    mgr.initialize()
        .await
        .expect("the initial configuration initializes");
    let (initial, _) = mgr
        .invoke_named::<CmfHook>(
            "cmf.tool_pre_invoke",
            cmf_payload("initial"),
            extensions_with_metadata(true),
            None,
        )
        .await;
    assert!(initial.continue_processing);
    assert_eq!(*observed.lock().unwrap(), vec![false]);

    mgr.load_config_yaml(WITH_METADATA)
        .expect("the metadata configuration reloads");
    let (with_metadata, _) = mgr
        .invoke_named::<CmfHook>(
            "cmf.tool_pre_invoke",
            cmf_payload("with metadata"),
            extensions_with_metadata(true),
            None,
        )
        .await;
    assert!(
        with_metadata.continue_processing,
        "the reloaded metadata predicate must see the metadata slot: {:?}",
        with_metadata.violation
    );
    assert_eq!(*observed.lock().unwrap(), vec![false, true]);

    mgr.load_config_yaml(WITHOUT_METADATA)
        .expect("the non-metadata configuration reloads again");
    let (final_result, _) = mgr
        .invoke_named::<CmfHook>(
            "cmf.tool_pre_invoke",
            cmf_payload("final"),
            extensions_with_metadata(true),
            None,
        )
        .await;
    assert!(final_result.continue_processing);
    assert_eq!(*observed.lock().unwrap(), vec![false, true, false]);
}

/// Run `metadata-reader` from a route with the given plugin capabilities and
/// return whether each dispatch saw the parent's acquired metadata.
async fn run_metadata_reader(capabilities: &str) -> Vec<bool> {
    let yaml = format!(
        r#"
engine_settings:
  dispatch: policy
plugins:
  - name: metadata-reader
    kind: metadata-reader
    hooks: [cmf.tool_pre_invoke]
    capabilities: [{capabilities}]
routes:
  - tool: get_weather
    authorization:
      pre_invocation:
        - "run(metadata-reader)"
"#
    );
    let observed = Arc::new(std::sync::Mutex::new(Vec::new()));
    let mgr = Arc::new(PolicyEngine::default());
    mgr.register_factory(
        "metadata-reader",
        Box::new(MetadataReaderFactory {
            hook: "cmf.tool_pre_invoke",
            observed: Arc::clone(&observed),
        }),
    );
    register_apl(&mgr, AplOptions::in_process());
    mgr.load_config_yaml(&yaml).expect("load_config_yaml");
    mgr.initialize().await.expect("initialize");

    let (result, _bg) = mgr
        .invoke_named::<CmfHook>(
            "cmf.tool_pre_invoke",
            cmf_payload("hi"),
            extensions_with_metadata(true),
            None,
        )
        .await;

    assert!(result.continue_processing, "run() plugin should allow");
    observed.lock().unwrap().clone()
}

#[tokio::test]
async fn run_plugin_with_read_metadata_sees_parent_metadata() {
    assert_eq!(
        run_metadata_reader("read_metadata").await,
        vec![true],
        "a run() plugin in the same invocation sees metadata with read_metadata"
    );
}

#[tokio::test]
async fn run_plugin_without_read_metadata_sees_no_metadata() {
    assert_eq!(
        run_metadata_reader("").await,
        vec![false],
        "metadata must not reach a run() plugin without read_metadata"
    );
}

/// Plugin declares `read_labels`; route references it; pre-existing
/// label `EXISTING` is set on the request extensions. The plugin must
/// observe the label — proving the synthetic `AplRouteHandler` got
/// `read_labels` from the per-route plugin union (praxis-policy-core's filter
/// would otherwise strip security.labels at the handler boundary).
#[tokio::test]
async fn plugin_with_read_labels_sees_labels_through_apl_handler() {
    const YAML: &str = r#"
engine_settings:
  dispatch: policy
plugins:
  - name: label-reader
    kind: label-reader
    hooks: [cmf.tool_pre_invoke]
    capabilities: [read_labels]
routes:
  - tool: get_weather
    authorization:
      pre_invocation:
        - "run(label-reader)"
"#;

    let observed = Arc::new(std::sync::Mutex::new(Vec::new()));
    let mgr = Arc::new(PolicyEngine::default());
    mgr.register_factory(
        "label-reader",
        Box::new(LabelReaderFactory {
            observed_labels: Arc::clone(&observed),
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
    mgr.load_config_yaml(YAML).expect("load_config_yaml");
    mgr.initialize().await.expect("initialize");

    let ext = extensions_with_label("EXISTING");
    let (result, _bg) = mgr
        .invoke_named::<CmfHook>("cmf.tool_pre_invoke", cmf_payload("hi"), ext, None)
        .await;
    assert!(
        result.continue_processing,
        "plugin shouldn't deny: {:?}",
        result.violation
    );

    let seen = observed.lock().unwrap().clone();
    assert_eq!(
        seen,
        vec!["EXISTING".to_owned()],
        "plugin must observe the EXISTING label that the request carried; \
         empty means the synthetic AplRouteHandler stripped security.labels \
         because its cap union didn't include read_labels"
    );
}

/// Same plugin shape, but DON'T declare `read_labels` on the plugin
/// and set an empty `base_capabilities` so neither the per-route
/// union nor the baseline grants the cap. The plugin must NOT see
/// labels — confirms the negative case (capability gating actually
/// hides things when caps are missing).
#[tokio::test]
async fn plugin_without_read_labels_sees_stripped_view() {
    const YAML: &str = r#"
engine_settings:
  dispatch: policy
plugins:
  - name: label-reader
    kind: label-reader
    hooks: [cmf.tool_pre_invoke]
routes:
  - tool: get_weather
    authorization:
      pre_invocation:
        - "run(label-reader)"
"#;

    let observed = Arc::new(std::sync::Mutex::new(Vec::new()));
    let mgr = Arc::new(PolicyEngine::default());
    mgr.register_factory(
        "label-reader",
        Box::new(LabelReaderFactory {
            observed_labels: Arc::clone(&observed),
        }),
    );
    // Strict mode: empty baseline → only per-plugin caps grant
    // anything, and the plugin declared none.
    register_apl(
        &mgr,
        AplOptions {
            dispatch_cache: Arc::new(DispatchCache::new()),
            session_store: Arc::new(MemorySessionStore::new()),
            pdps: Vec::new(),
            pdp_factories: Vec::new(),
            session_store_factories: Vec::new(),
            base_capabilities: Some(std::collections::HashSet::new()),
        },
    );
    mgr.load_config_yaml(YAML).expect("load_config_yaml");
    mgr.initialize().await.expect("initialize");

    let ext = extensions_with_label("EXISTING");
    let (result, _bg) = mgr
        .invoke_named::<CmfHook>("cmf.tool_pre_invoke", cmf_payload("hi"), ext, None)
        .await;
    assert!(result.continue_processing);

    let seen = observed.lock().unwrap().clone();
    assert!(
        seen.is_empty(),
        "plugin should see no labels when neither it nor the baseline \
         grants read_labels — got: {seen:?}"
    );
}

/// A condition cannot tell an attribute it may not read from one the request
/// lacks, so a deny rule on a withheld attribute would silently never fire.
#[tokio::test]
async fn a_policy_reads_the_client_and_workloads_that_no_plugin_declares() {
    let trust_domain = |name: &str| {
        Some(WorkloadIdentity {
            trust_domain: Some(name.to_owned()),
            ..Default::default()
        })
    };
    for (condition, denied) in [
        ("client.client_id == 'agent-x'", true),
        ("client.client_id == 'agent-y'", false),
        ("caller_workload.trust_domain == 'corp'", true),
        ("caller_workload.trust_domain == 'other'", false),
        ("this_workload.trust_domain == 'gateway'", true),
        ("this_workload.trust_domain == 'other'", false),
    ] {
        let observed = Arc::new(std::sync::Mutex::new(Vec::new()));
        let mgr = Arc::new(PolicyEngine::default());
        mgr.register_factory(
            "caller-reader",
            Box::new(CallerReaderFactory {
                observed: Arc::clone(&observed),
            }),
        );
        register_apl(&mgr, AplOptions::in_process());
        mgr.load_config_yaml(&format!(
            r#"
engine_settings:
  dispatch: policy
plugins:
  - name: caller-reader
    kind: caller-reader
    hooks: [cmf.tool_pre_invoke]
global:
  authorization:
    pre_invocation:
      - "run(caller-reader)"
      - "{condition}: deny"
"#
        ))
        .expect("load_config_yaml");
        mgr.initialize().await.expect("initialize");

        let mut security = SecurityExtension::default();
        security.client = Some(ClientExtension {
            client_id: "agent-x".to_owned(),
            ..Default::default()
        });
        security.caller_workload = trust_domain("corp");
        security.this_workload = trust_domain("gateway");
        let ext = Extensions {
            meta: Some(Arc::new(meta_for_tool("get_weather"))),
            security: Some(Arc::new(security)),
            ..Default::default()
        };
        let (result, _bg) = mgr
            .invoke_named::<CmfHook>("cmf.tool_pre_invoke", cmf_payload("hi"), ext, None)
            .await;

        assert_eq!(result.is_denied(), denied, "{condition}");
        assert_eq!(
            *observed.lock().unwrap(),
            vec![false],
            "the policy's grant must not reach a plugin that did not ask for it"
        );
    }
}

/// The same for who the caller is and who acts for them.
#[tokio::test]
async fn a_policy_reads_every_identity_attribute_without_a_plugin() {
    let banned = || std::collections::HashSet::from(["banned".to_owned()]);
    for (condition, denied) in [
        ("subject.id == 'mallory'", true),
        ("subject.id == 'alice'", false),
        ("role.banned", true),
        ("role.other", false),
        ("perm.banned", true),
        ("perm.other", false),
        ("team.banned", true),
        ("team.other", false),
        ("claim.org == 'evil'", true),
        ("claim.org == 'good'", false),
        ("security.labels contains 'tainted'", true),
        ("security.labels contains 'other'", false),
        ("agent.agent_id == 'a1'", true),
        ("agent.agent_id == 'a2'", false),
        ("delegation.depth > 1", true),
        ("delegation.depth > 5", false),
    ] {
        let mgr = Arc::new(PolicyEngine::default());
        register_apl(&mgr, AplOptions::in_process());
        mgr.load_config_yaml(&format!(
            "
engine_settings:
  dispatch: policy
global:
  authorization:
    pre_invocation: [\"{condition}: deny\"]
"
        ))
        .expect("load_config_yaml");
        mgr.initialize().await.expect("initialize");

        let mut security = SecurityExtension::default();
        security.subject = Some(SubjectExtension {
            id: Some("mallory".to_owned()),
            roles: banned(),
            permissions: banned(),
            teams: banned(),
            claims: [("org".to_owned(), "evil".into())].into(),
            ..Default::default()
        });
        security.add_label("tainted".to_owned());
        let mut agent = AgentExtension::default();
        agent.agent_id = Some("a1".to_owned());
        let mut delegation = DelegationExtension::default();
        delegation.delegated = true;
        delegation.depth = 3;
        let ext = Extensions {
            meta: Some(Arc::new(meta_for_tool("get_weather"))),
            security: Some(Arc::new(security)),
            agent: Some(Arc::new(agent)),
            delegation: Some(Arc::new(delegation)),
            ..Default::default()
        };
        let (result, _bg) = mgr
            .invoke_named::<CmfHook>("cmf.tool_pre_invoke", cmf_payload("hi"), ext, None)
            .await;

        assert_eq!(result.is_denied(), denied, "{condition}");
    }
}

/// Plugin declares `append_labels` and emits a new label via
/// `modify_extensions`. The synthetic `AplRouteHandler` must also be
/// granted `append_labels` (from the per-route union) so its outer
/// `modify_extensions` write doesn't get rejected on the way back out.
/// After the invoke, the appended label must be visible in the final
/// extensions.
#[tokio::test]
async fn write_capabilities_propagate_through_apl_handler() {
    const YAML: &str = r#"
engine_settings:
  dispatch: policy
plugins:
  - name: label-writer
    kind: label-writer
    hooks: [cmf.tool_pre_invoke]
    capabilities: [append_labels, read_labels, read_metadata]
routes:
  - tool: get_weather
    authorization:
      pre_invocation:
        - "run(label-writer)"
"#;

    let mgr = Arc::new(PolicyEngine::default());
    mgr.register_factory("label-writer", Box::new(LabelWriterFactory));
    register_apl(&mgr, AplOptions::in_process());
    mgr.load_config_yaml(YAML).expect("load_config_yaml");
    mgr.initialize().await.expect("initialize");

    let ext = extensions_with_metadata(true);
    let (result, _bg) = mgr
        .invoke_named::<CmfHook>("cmf.tool_pre_invoke", cmf_payload("hi"), ext, None)
        .await;
    assert!(
        result.continue_processing,
        "label-writer should allow: {:?}",
        result.violation
    );

    // The appended label should be visible on the way out via
    // `modified_extensions` — None means no plugin wrote anything,
    // which would be a failure here.
    let modified = result
        .modified_extensions
        .expect("label-writer should have modified extensions");
    let labels: Vec<String> = modified
        .security
        .as_ref()
        .map(|s| s.labels.iter().cloned().collect())
        .unwrap_or_default();
    assert!(
        labels.contains(&"APPENDED".to_owned()),
        "expected APPENDED to land in final security.labels — \
         a missing label means the executor rejected the write on the \
         way out of AplRouteHandler (no append_labels cap on the synthetic). \
         Got: {labels:?}"
    );
    assert!(
        modified
            .metadata
            .as_deref()
            .and_then(|metadata| metadata.get("account"))
            .is_some(),
        "merging child extension changes must preserve parent metadata"
    );
}

/// One policy that runs `label-writer`, then a second plugin.
struct Overrides {
    /// What the plugin lists itself.
    listed: &'static str,
    /// The route's override of `label-writer`.
    route: &'static str,
    /// The override that `global.defaults` gives every tool.
    default: &'static str,
    /// What the second plugin lists.
    beside: &'static str,
    /// The half of the route that runs both, and its hook.
    half: (&'static str, &'static str),
}

const REQUEST: (&str, &str) = ("pre_invocation", "cmf.tool_pre_invoke");
const RESPONSE: (&str, &str) = ("post_invocation", "cmf.tool_post_invoke");

/// Whether `label-writer` can add its label under these overrides.
async fn writer_adds_its_label(overrides: &Overrides) -> bool {
    let Overrides {
        listed,
        route,
        default,
        beside,
        half: (half, hook),
    } = overrides;
    let yaml = format!(
        r#"
engine_settings:
  dispatch: policy
plugins:
  - name: label-writer
    kind: label-writer
    hooks: [{hook}]
    capabilities: [{listed}]
  - name: label-reader
    kind: label-reader
    hooks: [{hook}]
    capabilities: [{beside}]
global:
  defaults:
    tool:
      plugins: {default}
routes:
  - tool: get_weather
    plugins:
      label-writer: {route}
    authorization:
      {half}:
        - "run(label-writer)"
        - "run(label-reader)"
"#
    );
    let mgr = Arc::new(PolicyEngine::default());
    mgr.register_factory("label-writer", Box::new(LabelWriterFactory));
    mgr.register_factory(
        "label-reader",
        Box::new(LabelReaderFactory {
            observed_labels: Arc::default(),
        }),
    );
    register_apl(&mgr, AplOptions::in_process());
    mgr.load_config_yaml(&yaml).expect("load_config_yaml");
    mgr.initialize().await.expect("initialize");

    let (result, _bg) = mgr
        .invoke_named::<CmfHook>(hook, cmf_payload("hi"), extensions_with_label("SENT"), None)
        .await;

    assert!(result.continue_processing, "{:?}", result.violation);
    let security = result.modified_extensions.expect("extensions").security;
    security.expect("a security slot").has_label("APPENDED")
}

/// A route's capability list replaces the plugin's own and the one that a wider
/// layer gives, also when the route changes other settings of the plugin.
#[tokio::test]
async fn route_capabilities_hold_beside_route_settings() {
    // The second plugin keeps `append_labels` on the route's own handler, which
    // would otherwise refuse the label whatever the first one holds.
    const BOTH: &str = "append_labels, read_labels";
    const PLAIN: Overrides = Overrides {
        listed: BOTH,
        route: "{}",
        default: "{}",
        beside: BOTH,
        half: REQUEST,
    };
    for route in [
        "{ config: { limit: 1 } }",
        "{ config: { limit: 1 }, capabilities: [append_labels] }",
    ] {
        let overrides = Overrides { route, ..PLAIN };
        assert!(writer_adds_its_label(&overrides).await, "{route}");
    }
    for route in [
        "{ capabilities: [read_labels] }",
        "{ capabilities: [] }",
        "{ config: { limit: 1 }, capabilities: [read_labels] }",
        "{ config: { limit: 1 }, capabilities: [] }",
        "{ on_error: ignore, capabilities: [read_labels] }",
        "{ on_error: ignore, config: { limit: 1 }, capabilities: [read_labels] }",
    ] {
        for default in ["{}", "{ label-writer: { capabilities: [append_labels] } }"] {
            let overrides = Overrides {
                route,
                default,
                ..PLAIN
            };
            let added = writer_adds_its_label(&overrides).await;
            assert!(!added, "{route} over {default}");
        }
    }

    // A capability that only the route gives has to reach the handler as well,
    // in the half that runs the plugin.
    for half in [REQUEST, RESPONSE] {
        let given = Overrides {
            listed: "",
            route: "{ capabilities: [append_labels] }",
            beside: "read_labels",
            half,
            ..PLAIN
        };
        assert!(writer_adds_its_label(&given).await, "{half:?}");
    }
}

#[tokio::test]
async fn a_scoped_route_does_not_share_its_capabilities() {
    const POLICY: &str = r#"
engine_settings:
  dispatch: policy
plugins:
  - name: label-writer
    kind: label-writer
    hooks: [cmf.tool_pre_invoke]
    capabilities: [read_labels]
  - name: label-reader
    kind: label-reader
    hooks: [cmf.tool_pre_invoke]
    capabilities: [append_labels, read_labels]
routes:
  - tool: pay
    meta: { scope: hr }
    plugins:
      label-writer: { capabilities: [append_labels, read_labels] }
    authorization:
      pre_invocation: ["run(label-writer)", "run(label-reader)"]
  - tool: pay
    plugins:
      label-writer: { capabilities: [] }
    authorization:
      pre_invocation: ["run(label-writer)", "run(label-reader)"]
"#;

    for order in [[Some("hr"), None], [None, Some("hr")]] {
        let engine = Arc::new(PolicyEngine::default());
        engine.register_factory("label-writer", Box::new(LabelWriterFactory));
        engine.register_factory(
            "label-reader",
            Box::new(LabelReaderFactory {
                observed_labels: Arc::default(),
            }),
        );
        register_apl(&engine, AplOptions::in_process());
        engine.load_config_yaml(POLICY).expect("load_config_yaml");
        engine.initialize().await.expect("initialize");

        for scope in order {
            let mut extensions = extensions_with_label("SENT");
            extensions.meta = Some(Arc::new(MetaExtension {
                scope: scope.map(str::to_owned),
                ..meta_for_tool("pay")
            }));
            let (result, _background) = engine
                .invoke_named::<CmfHook>("cmf.tool_pre_invoke", cmf_payload("hi"), extensions, None)
                .await;

            assert!(result.continue_processing, "{:?}", result.violation);
            let added = result
                .modified_extensions
                .and_then(|extensions| extensions.security)
                .is_some_and(|security| security.has_label("APPENDED"));
            assert_eq!(added, scope.is_some(), "scope {scope:?} in {order:?}");
        }
    }
}

/// A Vault-style delegate must receive the inbound caller JWT and its minted
/// credential must survive the outer `AplRouteHandler` capability filter.
/// This covers the production route path, not only direct hook dispatch.
#[tokio::test]
async fn vault_credential_capabilities_propagate_through_apl_handler() {
    const YAML: &str = r#"
engine_settings:
  dispatch: policy
plugins:
  - name: vault-github
    kind: vault-shaped-delegate
    hooks: [token.delegate]
    capabilities:
      - perform_http
      - read_inbound_credentials
      - read_subject
      - read_claims
      - read_metadata
routes:
  - tool: get_weather
    authorization:
      pre_invocation:
        - "delegate(vault-github, target: github-api, audience: https://api.github.com)"
"#;

    let observed_bearer = Arc::new(std::sync::Mutex::new(Vec::new()));
    let observed_metadata = Arc::new(std::sync::Mutex::new(Vec::new()));
    let mgr = Arc::new(PolicyEngine::default());
    mgr.register_factory(
        "vault-shaped-delegate",
        Box::new(VaultShapedDelegateFactory {
            observed_bearer: Arc::clone(&observed_bearer),
            observed_metadata: Arc::clone(&observed_metadata),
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
            base_capabilities: Some(std::collections::HashSet::new()),
        },
    );
    mgr.load_config_yaml(YAML).expect("load_config_yaml");
    mgr.initialize().await.expect("initialize");

    let mut raw = RawCredentialsExtension::default();
    raw.inbound_tokens.insert(
        TokenRole::User,
        RawInboundToken::new(
            "caller-jwt",
            Credential::Header {
                name: "Authorization".into(),
            },
            TokenKind::Jwt,
        ),
    );
    let mut ext = extensions_with_metadata(true);
    ext.raw_credentials = Some(Arc::new(raw));
    let (result, _bg) = mgr
        .invoke_named::<CmfHook>("cmf.tool_pre_invoke", cmf_payload("hi"), ext, None)
        .await;
    assert!(
        result.continue_processing,
        "Vault-shaped delegate should allow: {:?}",
        result.violation
    );
    assert_eq!(
        *observed_bearer.lock().unwrap(),
        vec!["caller-jwt".to_owned()],
        "read_inbound_credentials must reach the delegate payload"
    );
    assert_eq!(
        *observed_metadata.lock().unwrap(),
        vec![true],
        "a delegate in the same invocation sees metadata with read_metadata"
    );

    let modified = result
        .modified_extensions
        .expect("delegate should return modified extensions");
    assert!(
        modified
            .metadata
            .as_ref()
            .and_then(|metadata| metadata.get("account"))
            .is_some(),
        "parent metadata must survive the delegate step"
    );
    let raw = modified
        .raw_credentials
        .as_ref()
        .expect("raw credentials should remain present");
    assert_eq!(
        raw.delegated_tokens.len(),
        1,
        "the minted token must survive the outer APL handler"
    );
    let (key, token) = raw.delegated_tokens.iter().next().unwrap();
    assert_eq!(key.delegator_name, "vault-github");
    assert_eq!(key.target_name, "github-api");
    assert_eq!(&*token.token, "ghp_example");
    assert_eq!(token.outbound_prefix, "token ");
}

/// Delegate that mints a token, or mints nothing when `mint` is false.
struct HostCredentialDelegate {
    cfg: PluginConfig,
    mint: bool,
}

#[async_trait]
impl Plugin for HostCredentialDelegate {
    fn config(&self) -> &PluginConfig {
        &self.cfg
    }
}

impl HookHandler<TokenDelegateHook> for HostCredentialDelegate {
    async fn handle(
        &self,
        payload: &DelegationPayload,
        _extensions: &Extensions,
        _ctx: &mut PluginContext,
    ) -> PluginResult<DelegationPayload> {
        let mut updated = payload.clone();
        if self.mint {
            updated.delegated_token = Some(RawDelegatedToken::new(
                "minted-token",
                "Authorization",
                "api",
                Vec::new(),
                Utc::now() + Duration::seconds(300),
            ));
        }
        PluginResult::modify_payload(updated)
    }
}

struct HostCredentialDelegateFactory {
    mint: bool,
}

impl PluginFactory for HostCredentialDelegateFactory {
    fn create(&self, config: &PluginConfig) -> Result<PluginInstance, Box<CoreError>> {
        let plugin = Arc::new(HostCredentialDelegate {
            cfg: config.clone(),
            mint: self.mint,
        });
        Ok(PluginInstance {
            plugin: plugin.clone(),
            handlers: vec![(
                HOOK_TOKEN_DELEGATE,
                Arc::new(TypedHandlerAdapter::<TokenDelegateHook, _>::new(plugin)),
            )],
        })
    }
}

/// Run one `cmf.tool_pre_invoke` through the production route handler with
/// the default baseline, for a caller presenting a user JWT on
/// `Authorization`. Returns the raw credentials the host gets back, or the
/// host's own when the pipeline reported no change.
async fn host_raw_credentials(yaml: &str, mint: bool) -> RawCredentialsExtension {
    let mgr = Arc::new(PolicyEngine::default());
    mgr.register_factory(
        "host-credential-delegate",
        Box::new(HostCredentialDelegateFactory { mint }),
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

    let mut raw = RawCredentialsExtension::default();
    raw.inbound_tokens.insert(
        TokenRole::User,
        RawInboundToken::new(
            "caller-jwt",
            Credential::Header {
                name: "Authorization".into(),
            },
            TokenKind::Jwt,
        ),
    );
    let ext = Extensions {
        meta: Some(Arc::new(meta_for_tool("get_weather"))),
        raw_credentials: Some(Arc::new(raw)),
        ..Default::default()
    };
    let (result, _bg) = mgr
        .invoke_named::<CmfHook>("cmf.tool_pre_invoke", cmf_payload("hi"), ext.clone(), None)
        .await;
    assert!(
        result.continue_processing,
        "the route should allow: {:?}",
        result.violation
    );
    result
        .modified_extensions
        .unwrap_or(ext)
        .raw_credentials
        .as_deref()
        .cloned()
        .expect("raw credentials reach the host")
}

fn caller_jwt(raw: &RawCredentialsExtension) -> Option<&str> {
    raw.inbound_tokens
        .get(&TokenRole::User)
        .map(|token| token.token.as_str())
}

const DELEGATE_ROUTE: &str = r#"
engine_settings:
  dispatch: policy
plugins:
  - name: exchanger
    kind: host-credential-delegate
    hooks: [token.delegate]
routes:
  - tool: get_weather
    authorization:
      pre_invocation:
        - "delegate(exchanger, target: api, on_error: continue)"
"#;

/// A delegation that minted nothing reports `delegation_unmet` and still
/// hands the host the caller's credential, so the host can strip it. The
/// delegator holds no `read_inbound_credentials`.
#[tokio::test]
async fn failed_delegation_keeps_inbound_credentials_for_the_host() {
    let raw = host_raw_credentials(DELEGATE_ROUTE, false).await;
    assert!(
        raw.delegation_unmet,
        "the host must learn delegation failed"
    );
    assert!(raw.delegated_tokens.is_empty(), "nothing was minted");
    assert_eq!(
        caller_jwt(&raw),
        Some("caller-jwt"),
        "the capability filter must not erase the host's inbound credential"
    );
}

/// A minted token reaches the host next to the caller's credential, which
/// the host needs to know what to strip. The delegator holds no
/// `read_inbound_credentials`.
#[tokio::test]
async fn minted_delegation_keeps_inbound_credentials_for_the_host() {
    let raw = host_raw_credentials(DELEGATE_ROUTE, true).await;
    assert!(!raw.delegation_unmet, "a minted token meets the delegation");
    assert_eq!(raw.delegated_tokens.len(), 1, "one minted token");
    assert_eq!(
        caller_jwt(&raw),
        Some("caller-jwt"),
        "the capability filter must not erase the host's inbound credential"
    );
}

/// A route with no delegation leaves the caller's credential in place.
#[tokio::test]
async fn identity_only_route_keeps_inbound_credentials_for_the_host() {
    const YAML: &str = r#"
engine_settings:
  dispatch: policy
routes:
  - tool: get_weather
    authorization:
      pre_invocation:
        - "allow"
"#;
    let raw = host_raw_credentials(YAML, false).await;
    assert!(!raw.delegation_unmet);
    assert!(raw.delegated_tokens.is_empty());
    assert_eq!(caller_jwt(&raw), Some("caller-jwt"));
}

/// Predicate-only route: no plugins, just `require(authenticated)`.
/// APL evaluates this against the attribute bag built from the
/// (capability-filtered) Extensions view the handler sees. Default
/// baseline grants `read_subject`, so `authenticated` evaluates to
/// `true` when subject is present.
#[tokio::test]
async fn predicate_only_route_uses_baseline_capabilities() {
    const YAML: &str = r#"
engine_settings:
  dispatch: policy
plugins: []
routes:
  - tool: get_weather
    authorization:
      pre_invocation:
        - "require(authenticated)"
"#;
    let mgr = Arc::new(PolicyEngine::default());
    register_apl(&mgr, AplOptions::in_process());
    mgr.load_config_yaml(YAML).expect("load_config_yaml");
    mgr.initialize().await.expect("initialize");

    // Set subject id so `authenticated` derives true via praxis-policy-apl-cmf.
    let mut security = SecurityExtension::default();
    security.subject = Some(praxis_policy_core::extensions::SubjectExtension {
        id: Some("alice".to_owned()),
        ..Default::default()
    });
    let ext = Extensions {
        meta: Some(Arc::new(meta_for_tool("get_weather"))),
        security: Some(Arc::new(security)),
        ..Default::default()
    };

    let (result, _bg) = mgr
        .invoke_named::<CmfHook>("cmf.tool_pre_invoke", cmf_payload("hi"), ext, None)
        .await;
    assert!(
        result.continue_processing,
        "require(authenticated) should pass with subject.id set: violation = {:?}",
        result.violation
    );
}

/// Same predicate-only route but baseline is forcibly empty AND no
/// subject is set. With empty baseline the synthetic handler has no
/// caps, so security.subject is stripped → `authenticated` evaluates
/// false → `require(authenticated)` denies. Confirms the baseline
/// actually controls what predicates can read.
#[tokio::test]
async fn empty_baseline_strips_predicate_view() {
    const YAML: &str = r#"
engine_settings:
  dispatch: policy
plugins: []
routes:
  - tool: get_weather
    authorization:
      pre_invocation:
        - "require(authenticated)"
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
            base_capabilities: Some(std::collections::HashSet::new()),
        },
    );
    mgr.load_config_yaml(YAML).expect("load_config_yaml");
    mgr.initialize().await.expect("initialize");

    // Even though subject.id IS set, the empty baseline means the
    // synthetic handler can't read subject — predicate sees missing →
    // false → require denies.
    let mut security = SecurityExtension::default();
    security.subject = Some(praxis_policy_core::extensions::SubjectExtension {
        id: Some("alice".to_owned()),
        ..Default::default()
    });
    let ext = Extensions {
        meta: Some(Arc::new(meta_for_tool("get_weather"))),
        security: Some(Arc::new(security)),
        ..Default::default()
    };

    let (result, _bg) = mgr
        .invoke_named::<CmfHook>("cmf.tool_pre_invoke", cmf_payload("hi"), ext, None)
        .await;
    assert!(
        !result.continue_processing,
        "empty baseline should cause require(authenticated) to deny \
         even with subject set — capability gating proves it can't see"
    );
}

/// Runs `llm-reader` on a tool route with the host baseline replaced by an
/// empty set, and returns the slot the plugin observed alongside the host's.
async fn observe_llm_request(
    capabilities: &str,
) -> (Option<LlmRequestDocument>, LlmRequestDocument) {
    let yaml = format!(
        r#"
engine_settings:
  dispatch: policy
plugins:
  - name: llm-reader
    kind: llm-reader
    hooks: [cmf.tool_pre_invoke]
    capabilities: {capabilities}
routes:
  - tool: get_weather
    authorization:
      pre_invocation:
        - "run(llm-reader)"
"#
    );

    let observed = Arc::new(std::sync::Mutex::new(Vec::new()));
    let mgr = Arc::new(PolicyEngine::default());
    mgr.register_factory(
        "llm-reader",
        Box::new(LlmRequestReaderFactory {
            observed: Arc::clone(&observed),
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
            base_capabilities: Some(std::collections::HashSet::new()),
        },
    );
    mgr.load_config_yaml(&yaml).expect("load_config_yaml");
    mgr.initialize().await.expect("initialize");

    let document = LlmRequestDocument::new(serde_json::json!({
        "model": "gpt-4o",
        "tools": [{"type": "function", "name": "search"}],
    }));
    let ext = Extensions {
        meta: Some(Arc::new(meta_for_tool("get_weather"))),
        llm_request: Some(document.clone()),
        ..Default::default()
    };
    let (result, _bg) = mgr
        .invoke_named::<CmfHook>("cmf.tool_pre_invoke", cmf_payload("hi"), ext, None)
        .await;
    assert!(
        result.continue_processing,
        "llm-reader should allow: {:?}",
        result.violation
    );

    let mut seen = std::mem::take(&mut *observed.lock().unwrap());
    assert_eq!(seen.len(), 1, "llm-reader must run exactly once");
    (seen.remove(0), document)
}

/// The synthetic handler keeps the parsed request through the executor filter
/// even with an empty host baseline, and a plugin holding `read_llm_request`
/// sees the host's `Arc` rather than a copy.
#[tokio::test]
async fn llm_request_reaches_plugin_through_apl_handler_with_replaced_baseline() {
    let (seen, document) = observe_llm_request("[read_llm_request]").await;
    let seen = seen.expect("plugin holding read_llm_request must see the slot");
    assert!(Arc::ptr_eq(
        seen.body_shared().unwrap(),
        document.body_shared().unwrap()
    ));
}

/// A plugin without `read_llm_request` sees no document, even though the
/// synthetic handler it runs under holds the capability.
#[tokio::test]
async fn llm_request_hidden_from_plugin_without_capability() {
    let (seen, _document) = observe_llm_request("[]").await;
    assert!(seen.is_none());
}

// =====================================================================
// Structured PDP input
// =====================================================================

/// CEL-dialect PDP that records the structured input it was handed.
#[derive(Default)]
struct StructuredRecorder {
    seen: std::sync::Mutex<Vec<StructuredInput>>,
}

#[async_trait]
impl PdpResolver for StructuredRecorder {
    fn dialect(&self) -> PdpDialect {
        PdpDialect::Cel
    }

    async fn evaluate(
        &self,
        _call: &PdpCall,
        _bag: &AttributeBag,
    ) -> Result<PdpDecision, PdpError> {
        panic!("the router must forward to evaluate_structured")
    }

    async fn evaluate_structured(
        &self,
        _call: &PdpCall,
        _bag: &AttributeBag,
        structured: &StructuredInput,
    ) -> Result<PdpDecision, PdpError> {
        self.seen.lock().unwrap().push(structured.clone());
        Ok(PdpDecision {
            cacheable: true,
            decision: Decision::Allow,
            diagnostics: Vec::new(),
        })
    }
}

/// Runs one invocation of `hook` against a route whose only step is a PDP
/// call, with no plugins and an empty host baseline, and returns every
/// structured input the PDP received. Any route-level `args:` block goes in
/// `route_extra`.
async fn run_structured(
    selector: &str,
    route_extra: &str,
    hook: &str,
    payload: MessagePayload,
    ext: Extensions,
) -> (
    Vec<StructuredInput>,
    praxis_policy_core::executor::PipelineResult,
) {
    let yaml = format!(
        r#"
engine_settings:
  dispatch: policy
routes:
  - {selector}
{route_extra}    authorization:
      pre_invocation:
        - cel:
            expr: "true"
      post_invocation:
        - cel:
            expr: "true"
"#
    );
    let recorder = Arc::new(StructuredRecorder::default());
    let mgr = Arc::new(PolicyEngine::default());
    register_apl(
        &mgr,
        AplOptions {
            dispatch_cache: Arc::new(DispatchCache::new()),
            session_store: Arc::new(MemorySessionStore::new()),
            pdps: vec![recorder.clone()],
            pdp_factories: Vec::new(),
            session_store_factories: Vec::new(),
            base_capabilities: Some(std::collections::HashSet::new()),
        },
    );
    mgr.load_config_yaml(&yaml).expect("load_config_yaml");
    mgr.initialize().await.expect("initialize");

    let (result, _bg) = mgr.invoke_named::<CmfHook>(hook, payload, ext, None).await;
    let seen = std::mem::take(&mut *recorder.seen.lock().unwrap());
    (seen, result)
}

/// Like [`run_structured`], for a route that must allow after exactly one
/// PDP call. Returns what that call received.
async fn observe_structured(
    selector: &str,
    route_extra: &str,
    hook: &str,
    payload: MessagePayload,
    ext: Extensions,
) -> (
    StructuredInput,
    praxis_policy_core::executor::PipelineResult,
) {
    let (mut seen, result) = run_structured(selector, route_extra, hook, payload, ext).await;
    assert!(
        result.continue_processing,
        "route should allow: {:?}",
        result.violation
    );
    assert_eq!(seen.len(), 1, "the PDP must run exactly once");
    (seen.remove(0), result)
}

fn meta_for(entity_type: &str, name: &str) -> MetaExtension {
    let mut meta = MetaExtension::default();
    meta.entity_type = Some(entity_type.to_owned());
    meta.entity_name = Some(name.to_owned());
    meta
}

fn tool_call_payload(arguments: serde_json::Value) -> MessagePayload {
    let serde_json::Value::Object(arguments) = arguments else {
        panic!("tool-call arguments must be an object");
    };
    MessagePayload {
        message: Message::with_content(
            Role::User,
            vec![ContentPart::ToolCall {
                content: ToolCall {
                    tool_call_id: "tc_001".to_owned(),
                    name: "classify".to_owned(),
                    arguments: arguments.into_iter().collect(),
                    namespace: None,
                },
            }],
        ),
    }
}

fn request_document() -> LlmRequestDocument {
    LlmRequestDocument::new(serde_json::json!({
        "model": "gpt-4o",
        "tools": [{"type": "function", "name": "search"}],
    }))
}

/// A tool route hands the PDP the first tool call's arguments as JSON, so an
/// array of objects survives that the flat bag would drop.
#[tokio::test]
async fn tool_route_pdp_receives_structured_args() {
    let ext = Extensions {
        meta: Some(Arc::new(meta_for("tool", "classify"))),
        ..Default::default()
    };
    let payload = tool_call_payload(serde_json::json!({
        "items": [{"classification": "public"}, {"classification": "secret"}],
    }));
    let (seen, _) =
        observe_structured("tool: classify", "", "cmf.tool_pre_invoke", payload, ext).await;
    let args = seen
        .args()
        .cloned()
        .expect("tool route must carry structured args");
    let items = args["items"].as_array().expect("items stays an array");
    assert_eq!(items.len(), 2);
    assert_eq!(items[1]["classification"], "secret");
    assert!(seen.llm_request().is_none());
}

/// A tool invocation whose message has no tool-call part carries no structured
/// args, never an empty object.
#[tokio::test]
async fn tool_route_without_tool_call_part_has_no_args() {
    let ext = Extensions {
        meta: Some(Arc::new(meta_for("tool", "classify"))),
        ..Default::default()
    };
    let (seen, _) = observe_structured(
        "tool: classify",
        "",
        "cmf.tool_pre_invoke",
        cmf_payload("hi"),
        ext,
    )
    .await;
    assert!(seen.args().is_none());
    assert!(seen.llm_request().is_none());
}

/// With no plugin on the route, the PDP still sees the host's document: the
/// synthetic handler's own grant is what lets it through the executor filter.
#[tokio::test]
async fn llm_route_pdp_receives_host_document_without_plugins() {
    let document = request_document();
    let ext = Extensions {
        meta: Some(Arc::new(meta_for("llm", "gpt-4o"))),
        llm_request: Some(document.clone()),
        ..Default::default()
    };
    let (seen, _) =
        observe_structured("llm: gpt-4o", "", "cmf.llm_input", cmf_payload("hi"), ext).await;
    let seen_doc = seen
        .llm_request()
        .cloned()
        .expect("llm route must carry the document");
    assert!(Arc::ptr_eq(&seen_doc, document.body_shared().unwrap()));
    assert!(seen.args().is_none(), "llm routes carry no structured args");
}

/// No slot on the request means no document, never an empty object.
#[tokio::test]
async fn llm_route_without_slot_has_no_document() {
    let ext = Extensions {
        meta: Some(Arc::new(meta_for("llm", "gpt-4o"))),
        ..Default::default()
    };
    let (seen, _) =
        observe_structured("llm: gpt-4o", "", "cmf.llm_input", cmf_payload("hi"), ext).await;
    assert!(seen.llm_request().is_none());
    assert!(seen.args().is_none());
}

/// A tool call replayed inside an LLM message does not become structured args.
#[tokio::test]
async fn llm_route_tool_call_part_does_not_fill_args() {
    let ext = Extensions {
        meta: Some(Arc::new(meta_for("llm", "gpt-4o"))),
        ..Default::default()
    };
    let payload = tool_call_payload(serde_json::json!({"items": [{"classification": "secret"}]}));
    let (seen, _) = observe_structured("llm: gpt-4o", "", "cmf.llm_input", payload, ext).await;
    assert!(seen.args().is_none());
}

/// An `args:` pipeline that rewrites a field does not change what the PDP
/// sees: structured args are the pre-pipeline snapshot, as the bag is.
#[tokio::test]
async fn tool_route_pdp_sees_args_before_pipeline_rewrite() {
    let ext = Extensions {
        meta: Some(Arc::new(meta_for("tool", "classify"))),
        ..Default::default()
    };
    let payload = tool_call_payload(serde_json::json!({"city": "Paris"}));
    let (seen, result) = observe_structured(
        "tool: classify",
        "    args:\n      city: \"str | redact\"\n",
        "cmf.tool_pre_invoke",
        payload,
        ext,
    )
    .await;
    assert!(
        result.modified_payload.is_some(),
        "the pipeline must have rewritten the forwarded args"
    );
    let args = seen
        .args()
        .cloned()
        .expect("tool route must carry structured args");
    assert_eq!(args["city"], "Paris");
}

/// Tool arguments nested past the depth limit deny the PDP step before the
/// resolver runs, with a reason that quotes nothing from the arguments.
#[tokio::test]
async fn tool_route_too_deep_args_deny_before_the_pdp() {
    const MARKER: &str = "deep-args-marker";
    let ext = Extensions {
        meta: Some(Arc::new(meta_for("tool", "classify"))),
        ..Default::default()
    };
    // The arguments object adds one level above the nested chain.
    let deep = (1..praxis_policy_apl_core::MAX_STRUCTURED_DEPTH).fold(
        serde_json::json!(MARKER),
        |inner, _| serde_json::json!({MARKER: inner}),
    );
    let payload = tool_call_payload(serde_json::json!({"deep": deep}));
    for hook in ["cmf.tool_pre_invoke", "cmf.tool_post_invoke"] {
        let (seen, result) =
            run_structured("tool: classify", "", hook, payload.clone(), ext.clone()).await;
        assert!(seen.is_empty(), "{hook}: the PDP must not run");
        assert!(!result.continue_processing, "{hook}: expected deny");
        let violation = result.violation.expect("deny must carry a violation");
        assert_eq!(violation.code, praxis_policy_apl_core::INPUT_TOO_DEEP_CODE);
        let rendered = format!("{violation:?}");
        assert!(!rendered.contains(MARKER), "{rendered}");
    }
}

// =====================================================================
// Whose capabilities a route's plugin runs with
// =====================================================================

const LABEL_PLUGINS: &str = "
engine_settings:
  dispatch: policy
plugins:
  - name: label-writer
    kind: label-writer
    hooks: [cmf.tool_pre_invoke]
    capabilities: [read_labels]
  - name: label-reader
    kind: label-reader
    hooks: [cmf.tool_pre_invoke]
    capabilities: [append_labels, read_labels]
";

/// A route that runs both label plugins and gives `label-writer` only
/// `capabilities`. `label-reader` keeps `append_labels` in the route's union,
/// so what `label-writer` holds is what decides whether its label lands.
fn label_route(matcher: &str, capabilities: &str) -> String {
    format!(
        r#"
  - {matcher}
    plugins:
      label-writer: {{ capabilities: [{capabilities}] }}
    authorization:
      pre_invocation: ["run(label-writer)", "run(label-reader)"]
"#
    )
}

fn label_engine(options: AplOptions) -> Arc<PolicyEngine> {
    let engine = Arc::new(PolicyEngine::default());
    engine.register_factory("label-writer", Box::new(LabelWriterFactory));
    engine.register_factory(
        "label-reader",
        Box::new(LabelReaderFactory {
            observed_labels: Arc::default(),
        }),
    );
    register_apl(&engine, options);
    engine
}

async fn call(engine: &PolicyEngine, tool: &str, scope: Option<&str>) -> PipelineResult {
    let mut meta = meta_for_tool(tool);
    meta.scope = scope.map(ToOwned::to_owned);
    let mut security = SecurityExtension::default();
    // One caller per route, so that no session label carries over to another.
    security.subject = Some(SubjectExtension {
        id: Some(format!("{tool} {scope:?}")),
        ..Default::default()
    });
    let extensions = Extensions {
        meta: Some(Arc::new(meta)),
        security: Some(Arc::new(security)),
        ..Default::default()
    };
    engine
        .invoke_named::<CmfHook>("cmf.tool_pre_invoke", cmf_payload("hi"), extensions, None)
        .await
        .0
}

fn has_added_label(result: &PipelineResult) -> bool {
    result
        .modified_extensions
        .as_ref()
        .and_then(|extensions| extensions.security.as_ref())
        .is_some_and(|security| security.has_label("APPENDED"))
}

/// Whether `label-writer` could add its label to an allowed call of `tool`.
async fn adds_label(engine: &PolicyEngine, tool: &str, scope: Option<&str>) -> bool {
    let result = call(engine, tool, scope).await;
    assert!(result.continue_processing, "{:?}", result.violation);
    has_added_label(&result)
}

/// Builds a label writer whose own config claims `append_labels`, whatever the
/// policy lists.
struct ClaimingLabelWriterFactory;

impl PluginFactory for ClaimingLabelWriterFactory {
    fn create(&self, config: &PluginConfig) -> Result<PluginInstance, Box<CoreError>> {
        let mut claimed = config.clone();
        claimed.capabilities.insert("append_labels".to_owned());
        LabelWriterFactory.create(&claimed)
    }
}

#[tokio::test]
async fn a_plugins_own_claim_does_not_count_on_any_route() {
    let given_nothing = label_route("tool: pay", "");
    let without_a_list = given_nothing.replace("{ capabilities: [] }", "{}");
    let unnamed = given_nothing.replace(
        "    plugins:\n      label-writer: { capabilities: [] }\n",
        "",
    );
    for route in [given_nothing, without_a_list, unnamed] {
        let engine = label_engine(AplOptions::in_process());
        engine.register_factory("label-writer", Box::new(ClaimingLabelWriterFactory));
        engine
            .load_config_yaml(&format!("{LABEL_PLUGINS}routes:{route}"))
            .expect("it loads");
        engine.initialize().await.expect("it initializes");

        assert!(!adds_label(&engine, "pay", None).await, "{route}");
    }
}

#[tokio::test]
async fn routes_with_the_same_printed_name_keep_their_own_capabilities() {
    let yaml = format!(
        "{LABEL_PLUGINS}routes:{}{}",
        label_route(
            "tool: pay\n    meta: { scope: hr }",
            "append_labels, read_labels"
        ),
        label_route("tool: pay@hr", ""),
    );
    for scoped_first in [true, false] {
        let engine = label_engine(AplOptions::in_process());
        engine.load_config_yaml(&yaml).expect("it loads");
        engine.initialize().await.expect("it initializes");

        if scoped_first {
            assert!(adds_label(&engine, "pay", Some("hr")).await);
        }
        assert!(
            !adds_label(&engine, "pay@hr", None).await,
            "this route gives the plugin nothing (scoped route first: {scoped_first})"
        );
        assert!(adds_label(&engine, "pay", Some("hr")).await);
    }
}

#[tokio::test]
async fn engines_sharing_a_dispatch_cache_keep_their_own_capabilities() {
    let dispatch_cache = Arc::new(DispatchCache::new());
    for (capabilities, expected) in [("append_labels, read_labels", true), ("", false)] {
        let engine = label_engine(AplOptions {
            dispatch_cache: Arc::clone(&dispatch_cache),
            ..AplOptions::in_process()
        });
        let route = label_route("tool: pay", capabilities);
        engine
            .load_config_yaml(&format!("{LABEL_PLUGINS}routes:{route}"))
            .expect("it loads");
        engine.initialize().await.expect("it initializes");

        assert_eq!(
            adds_label(&engine, "pay", None).await,
            expected,
            "this engine's policy gives [{capabilities}]"
        );
    }
}

/// Vouches for the caller, holding the first check until it is released.
struct Gate {
    cfg: PluginConfig,
    signals: Arc<GateSignals>,
}

#[derive(Default)]
struct GateSignals {
    held: std::sync::atomic::AtomicBool,
    reached: tokio::sync::Notify,
    released: tokio::sync::Notify,
}

#[async_trait]
impl Plugin for Gate {
    fn config(&self) -> &PluginConfig {
        &self.cfg
    }
}

impl HookHandler<RevocationHook> for Gate {
    async fn handle(
        &self,
        payload: &RevocationCheck,
        _extensions: &Extensions,
        _ctx: &mut PluginContext,
    ) -> PluginResult<RevocationCheck> {
        if !self
            .signals
            .held
            .swap(true, std::sync::atomic::Ordering::AcqRel)
        {
            self.signals.reached.notify_one();
            self.signals.released.notified().await;
        }
        PluginResult::modify_payload(payload.clone().vouch(IdentitySlot::Subject))
    }
}

struct GateFactory(Arc<GateSignals>);

impl PluginFactory for GateFactory {
    fn create(&self, config: &PluginConfig) -> Result<PluginInstance, Box<CoreError>> {
        let plugin = Arc::new(Gate {
            cfg: config.clone(),
            signals: Arc::clone(&self.0),
        });
        Ok(PluginInstance {
            plugin: plugin.clone(),
            handlers: vec![(
                "revocation.check",
                Arc::new(TypedHandlerAdapter::<RevocationHook, _>::new(plugin)),
            )],
        })
    }
}

/// An engine that also has the `gate` plugin, with a call of `pay` held in it.
async fn engine_with_held_call(
    policy: &str,
) -> (
    Arc<PolicyEngine>,
    Arc<GateSignals>,
    tokio::task::JoinHandle<PipelineResult>,
) {
    let signals = Arc::new(GateSignals::default());
    let engine = label_engine(AplOptions::in_process());
    engine.register_factory("gate", Box::new(GateFactory(Arc::clone(&signals))));
    engine.load_config_yaml(policy).expect("it loads");
    engine.initialize().await.expect("it initializes");
    let running = tokio::spawn({
        let engine = Arc::clone(&engine);
        async move { call(&engine, "pay", None).await }
    });
    signals.reached.notified().await;
    (engine, signals, running)
}

fn gated_policy(declared: &str, route: &str) -> String {
    let plugins = LABEL_PLUGINS.replacen(
        "capabilities: [read_labels]",
        &format!("capabilities: [{declared}]"),
        1,
    );
    format!(
        "{plugins}  - {{ name: gate, kind: gate, hooks: [revocation.check] }}\n\
         global:\n  revocation: [gate]\nroutes:{route}"
    )
}

#[tokio::test]
async fn a_request_running_through_a_reload_does_not_mix_capabilities() {
    // Neither policy lets the plugin add a label. The route of the old one
    // gives it what its own entry in the new one declares.
    let inherits = label_route("tool: pay", "").replace(
        "    plugins:\n      label-writer: { capabilities: [] }\n",
        "",
    );
    let old = gated_policy("read_labels", &inherits);
    let new = gated_policy("append_labels, read_labels", &label_route("tool: pay", ""));
    let (engine, signals, running) = engine_with_held_call(&old).await;

    for plugin in ["gate", "label-writer", "label-reader"] {
        engine.unregister(plugin);
    }
    engine.load_config_yaml(&new).expect("it reloads");
    signals.released.notify_one();

    let finished = running.await.expect("the request completes");
    assert!(
        !finished.continue_processing && !has_added_label(&finished),
        "the plugins of its policy are gone, and the new ones are not for it: {:?}",
        finished.violation
    );
    assert!(
        !adds_label(&engine, "pay", None).await,
        "the policy now in force does not allow it"
    );
}

#[tokio::test]
async fn a_request_of_an_earlier_policy_does_not_run_a_plugin_unregistered_since() {
    let granted = "append_labels, read_labels";
    let old = gated_policy(granted, &label_route("tool: pay", granted));
    for (loads, unregisters) in [(1, false), (1, true), (2, true)] {
        let (engine, signals, running) = engine_with_held_call(&old).await;
        for _ in 0..loads {
            engine
                .load_config_yaml("engine_settings: { dispatch: policy }\nroutes: []\n")
                .expect("a policy that names none of the plugins loads");
        }
        if unregisters {
            engine.unregister("label-writer");
        }
        signals.released.notify_one();

        let finished = running.await.expect("the request completes");
        let ran = !unregisters;
        assert_eq!(
            (finished.continue_processing, has_added_label(&finished)),
            (ran, ran),
            "after {loads} load(s), unregistered: {unregisters}: {:?}",
            finished.violation
        );
    }
}
