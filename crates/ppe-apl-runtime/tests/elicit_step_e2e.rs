// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

// End-to-end test for the elicitation bridge.
//
// Verifies the full flow:
//   * praxis-policy-apl-runtime's `RouteDispatchPlan::build` resolves an elicitation
//     plugin's `elicit` entry into `plan.elicitation_entries` by name.
//   * `ElicitationPluginInvoker` builds an `ElicitationPayload` for each
//     of dispatch / check / validate (setting `ElicitationOp`),
//     dispatches via `invoke_entries::<ElicitationHook>(...)`, and maps
//     the returned payload back to praxis-policy-apl-core's `ElicitationDispatch` /
//     `ElicitationStatus` / `ElicitationValidation`.
//   * A handler deny surfaces as `ElicitationError`.

#![allow(
    missing_docs,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::print_stderr,
    clippy::print_stdout,
    clippy::unwrap_used,
    reason = "test and example code"
)]
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;

use praxis_policy_core::cmf::enums::Role;
use praxis_policy_core::cmf::{
    CmfHook, ContentPart, Message, MessagePayload, ToolCall, ToolResult,
};
use praxis_policy_core::context::PluginContext;
use praxis_policy_core::elicitation::{
    ElicitationHook, ElicitationOp, ElicitationOutcomeKind, ElicitationPayload,
    ElicitationStatusKind, HOOK_ELICIT,
};
use praxis_policy_core::engine::PolicyEngine;
use praxis_policy_core::error::{PluginError, PluginViolation};
use praxis_policy_core::extensions::{
    AcquiredFacts, HttpExtension, MetaExtension, MetadataCacheDisposition,
};
use praxis_policy_core::factory::{PluginFactory, PluginInstance};
use praxis_policy_core::hooks::adapter::TypedHandlerAdapter;
use praxis_policy_core::hooks::payload::Extensions;
use praxis_policy_core::hooks::trait_def::{HookHandler, PluginResult};
use praxis_policy_core::plugin::{OnError, Plugin, PluginConfig, PluginMode};

use praxis_policy_apl_core::{
    ElicitKind, ElicitStep, ElicitationError, ElicitationInvoker as _, ElicitationOutcome,
    ElicitationStatus, test_util::compile_test_policy,
};
use praxis_policy_apl_runtime::{
    AplOptions, ElicitationPluginInvoker, RouteDispatchPlan, register_apl,
};

use tokio::sync::Mutex as AsyncMutex;

// ---------------------------------------------------------------------
// Fake ElicitationHook plugin — records each operation it saw and
// produces a configurable response per operation.
// ---------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq)]
struct OpRecord {
    op: ElicitationOp,
    kind: String,
    from: String,
    elicitation_id: Option<String>,
    purpose: Option<String>,
    saw_metadata: bool,
}

struct FakeApprover {
    cfg: PluginConfig,
    ledger: Arc<Mutex<Vec<OpRecord>>>,
    /// What `check` reports.
    check_status: ElicitationStatusKind,
    check_outcome: Option<ElicitationOutcomeKind>,
    /// What `validate` reports.
    validate_valid: bool,
    /// When `Some`, the handler denies (any op) with this violation code.
    deny_code: Option<String>,
}

struct FakeApproverFactory {
    check_outcome: Option<ElicitationOutcomeKind>,
    ledger: Arc<Mutex<Vec<OpRecord>>>,
}

impl PluginFactory for FakeApproverFactory {
    fn create(&self, config: &PluginConfig) -> Result<PluginInstance, Box<PluginError>> {
        let plugin = Arc::new(FakeApprover {
            cfg: config.clone(),
            ledger: Arc::clone(&self.ledger),
            check_status: if self.check_outcome.is_some() {
                ElicitationStatusKind::Resolved
            } else {
                ElicitationStatusKind::Pending
            },
            check_outcome: self.check_outcome,
            validate_valid: true,
            deny_code: None,
        });
        Ok(PluginInstance {
            plugin: plugin.clone(),
            handlers: vec![(
                HOOK_ELICIT,
                Arc::new(TypedHandlerAdapter::<ElicitationHook, _>::new(plugin)),
            )],
        })
    }
}

#[async_trait]
impl Plugin for FakeApprover {
    fn config(&self) -> &PluginConfig {
        &self.cfg
    }
}

impl HookHandler<ElicitationHook> for FakeApprover {
    async fn handle(
        &self,
        payload: &ElicitationPayload,
        ext: &Extensions,
        _ctx: &mut PluginContext,
    ) -> PluginResult<ElicitationPayload> {
        self.ledger.lock().unwrap().push(OpRecord {
            op: payload.operation(),
            kind: payload.kind().to_owned(),
            from: payload.from().to_owned(),
            elicitation_id: payload.elicitation_id().map(str::to_owned),
            purpose: payload.purpose().map(str::to_owned),
            saw_metadata: ext.metadata.is_some(),
        });

        if let Some(code) = &self.deny_code {
            return PluginResult::deny(PluginViolation::new(
                code.clone(),
                "fake-approver denied".to_owned(),
            ));
        }

        let mut out = payload.clone();
        match payload.operation() {
            ElicitationOp::Dispatch => {
                out.id = Some("elic-abc".to_owned());
                out.status = Some(ElicitationStatusKind::Pending);
                out.approver = Some(payload.from().to_owned());
                out.intent_id = Some("intent-77".to_owned());
                out.expires_at = Some("2026-12-31T00:00:00Z".to_owned());
            },
            ElicitationOp::Check => {
                out.status = Some(self.check_status);
                out.outcome = self.check_outcome;
            },
            ElicitationOp::Validate => {
                out.valid = Some(self.validate_valid);
                out.approver = Some("alice@example.com".to_owned());
                out.intent_id = Some("intent-77".to_owned());
            },
        }
        PluginResult::modify_payload(out)
    }
}

fn approver_cfg(name: &str) -> PluginConfig {
    PluginConfig {
        name: name.to_owned(),
        kind: "test".to_owned(),
        description: None,
        author: None,
        version: None,
        hooks: vec![HOOK_ELICIT.to_owned()],
        mode: PluginMode::Sequential,
        priority: 10,
        on_error: OnError::Fail,
        capabilities: std::collections::HashSet::new(),
        tags: Vec::new(),
        conditions: Vec::new(),
        config: None,
    }
}

/// Build a engine with the plugin registered, compile the route YAML,
/// and build the dispatch plan for the named route.
async fn setup<P: HookHandler<ElicitationHook> + 'static>(
    plugin: Arc<P>,
    cfg: PluginConfig,
) -> (Arc<PolicyEngine>, Arc<RouteDispatchPlan>) {
    let mgr = Arc::new(PolicyEngine::default());
    mgr.register_handler::<ElicitationHook, _>(plugin, cfg)
        .expect("register elicitation plugin");
    mgr.initialize().await.expect("initialize");

    let yaml = r#"
plugins:
  - name: manager-approver
    kind: test
    hooks: [elicit]
route:
  authorization:
    pre_invocation:
      - "require_approval(manager-approver, from: claim.manager, channel: \"ciba\", scope: \"args.amount <= 25000\", purpose: \"Approve raise\")"
"#;
    let cfg = compile_test_policy("payroll_adjust", yaml).expect("compile route YAML");
    let route = &cfg.route;
    let plan = RouteDispatchPlan::build(route, &cfg.plugins, &mgr).await;
    (mgr, Arc::new(plan))
}

fn elicit_step() -> ElicitStep {
    ElicitStep {
        kind: ElicitKind::Approval,
        plugin_name: "manager-approver".to_owned(),
        channel: Some("ciba".to_owned()),
        from: "claim.manager".to_owned(),
        purpose: Some("Approve raise".to_owned()),
        scope: Some("args.amount <= 25000".to_owned()),
        timeout: None,
        config_override: None,
        on_error: None,
        source: "payroll_adjust.policy[0]".to_owned(),
    }
}

fn invoker(mgr: Arc<PolicyEngine>, plan: Arc<RouteDispatchPlan>) -> ElicitationPluginInvoker {
    ElicitationPluginInvoker::new(mgr, Arc::new(AsyncMutex::new(Extensions::default())), plan)
}

fn invoker_with_extensions(
    mgr: Arc<PolicyEngine>,
    plan: Arc<RouteDispatchPlan>,
    extensions: Extensions,
) -> ElicitationPluginInvoker {
    ElicitationPluginInvoker::new(mgr, Arc::new(AsyncMutex::new(extensions)), plan)
}

// ---------------------------------------------------------------------
// Scenarios
// ---------------------------------------------------------------------

#[tokio::test]
async fn dispatch_maps_payload_outputs_and_passes_resolved_from() {
    let ledger = Arc::new(Mutex::new(Vec::new()));
    let plugin = Arc::new(FakeApprover {
        cfg: approver_cfg("manager-approver"),
        ledger: Arc::clone(&ledger),
        check_status: ElicitationStatusKind::Pending,
        check_outcome: None,
        validate_valid: true,
        deny_code: None,
    });
    let (mgr, plan) = setup(Arc::clone(&plugin), approver_cfg("manager-approver")).await;
    let inv = invoker(mgr, plan);

    let d = inv
        .dispatch(&elicit_step(), "alice@example.com")
        .await
        .expect("dispatch ok");

    assert_eq!(d.id, "elic-abc");
    assert_eq!(d.approver.as_deref(), Some("alice@example.com"));
    assert_eq!(d.intent_id.as_deref(), Some("intent-77"));
    assert_eq!(d.expires_at.as_deref(), Some("2026-12-31T00:00:00Z"));

    // The plugin saw a Dispatch op with the resolved approver + inputs.
    let rec = ledger.lock().unwrap()[0].clone();
    assert_eq!(rec.op, ElicitationOp::Dispatch);
    assert_eq!(rec.kind, "approval");
    assert_eq!(rec.from, "alice@example.com");
    assert_eq!(rec.purpose.as_deref(), Some("Approve raise"));
    assert!(rec.elicitation_id.is_none());
}

#[tokio::test]
async fn metadata_recipient_reaches_elicitation_dispatch() {
    const YAML: &str = r#"
engine_settings:
  dispatch: policy
plugins:
  - name: manager-approver
    kind: fake-approver
    hooks: [elicit]
routes:
  - tool: payroll_adjust
    authorization:
      pre_invocation:
        - "require_approval(manager-approver, from: metadata.account.approver, channel: \"ciba\", purpose: \"Approve raise\")"
"#;

    let ledger = Arc::new(Mutex::new(Vec::new()));
    let mgr = Arc::new(PolicyEngine::default());
    mgr.register_factory(
        "fake-approver",
        Box::new(FakeApproverFactory {
            check_outcome: None,
            ledger: Arc::clone(&ledger),
        }),
    );
    let mut options = AplOptions::in_process();
    options.base_capabilities = Some(std::collections::HashSet::new());
    register_apl(&mgr, options);
    mgr.load_config_yaml(YAML).expect("configuration loads");
    mgr.initialize().await.expect("engine initializes");

    let meta = MetaExtension {
        entity_type: Some("tool".to_owned()),
        entity_name: Some("payroll_adjust".to_owned()),
        ..Default::default()
    };
    let mut extensions = Extensions {
        meta: Some(Arc::new(meta)),
        ..Default::default()
    };
    extensions
        .install_metadata(
            "account",
            "metadata/http",
            AcquiredFacts::success(
                serde_json::json!({"approver": "alice@example.com"}),
                "2026-10-19T12:00:00Z"
                    .parse()
                    .expect("a literal RFC3339 instant"),
                MetadataCacheDisposition::Disabled,
            ),
        )
        .expect("metadata fixture installs");

    let _ = mgr
        .invoke_named::<CmfHook>(
            "cmf.tool_pre_invoke",
            MessagePayload {
                message: Message::text(Role::User, "adjust payroll"),
            },
            extensions,
            None,
        )
        .await;

    let records = ledger.lock().unwrap();
    let dispatches: Vec<&OpRecord> = records
        .iter()
        .filter(|record| record.op == ElicitationOp::Dispatch)
        .collect();
    let record = dispatches
        .first()
        .expect("elicitation dispatch reaches the plugin");
    assert_eq!(dispatches.len(), 1, "only one initial dispatch should run");
    assert_eq!(record.op, ElicitationOp::Dispatch);
    assert_eq!(record.from, "alice@example.com");
    assert!(
        !record.saw_metadata,
        "recipient resolution must not expose metadata to the channel plugin"
    );
}

#[tokio::test]
async fn approval_scope_uses_metadata_without_a_baseline_grant() {
    let yaml = r#"
engine_settings:
  dispatch: policy
plugins:
  - name: manager-approver
    kind: fake-approver
    hooks: [elicit]
routes:
  - tool: payroll_adjust
    authorization:
      pre_invocation:
        - 'require_approval(manager-approver, from: "alice@example.com", scope: "!metadata.account.suspended")'
"#;
    let ledger = Arc::new(Mutex::new(Vec::new()));
    let mgr = Arc::new(PolicyEngine::default());
    mgr.register_factory(
        "fake-approver",
        Box::new(FakeApproverFactory {
            check_outcome: Some(ElicitationOutcomeKind::Approved),
            ledger: Arc::clone(&ledger),
        }),
    );
    let mut options = AplOptions::in_process();
    options.base_capabilities = Some(std::collections::HashSet::new());
    register_apl(&mgr, options);
    mgr.load_config_yaml(yaml).expect("configuration loads");
    mgr.initialize().await.expect("engine initializes");

    for suspended in [false, true] {
        let mut extensions = Extensions {
            meta: Some(Arc::new(MetaExtension {
                entity_type: Some("tool".to_owned()),
                entity_name: Some("payroll_adjust".to_owned()),
                ..Default::default()
            })),
            ..Default::default()
        };
        extensions
            .install_metadata(
                "account",
                "metadata/http",
                AcquiredFacts::success(
                    serde_json::json!({"suspended": suspended}),
                    "2026-10-19T12:00:00Z".parse().expect("RFC3339 fixture"),
                    MetadataCacheDisposition::Disabled,
                ),
            )
            .expect("metadata fixture installs");

        let (result, _background) = mgr
            .invoke_named::<CmfHook>(
                "cmf.tool_pre_invoke",
                MessagePayload {
                    message: Message::text(Role::User, "adjust payroll"),
                },
                extensions,
                None,
            )
            .await;

        assert_eq!(
            result.continue_processing, !suspended,
            "approval must honor the live account suspension: {:?}",
            result.violation
        );
        if suspended {
            let violation = result.violation.expect("scope denial has a violation");
            assert!(
                format!("{violation:?}").contains("scope not satisfied"),
                "the scope predicate must deny a suspended account"
            );
        }
    }
    assert!(
        ledger
            .lock()
            .unwrap()
            .iter()
            .all(|record| !record.saw_metadata),
        "scope access must not grant metadata to the approval channel"
    );
}

/// The evaluator reports a phase that waits as an allow with a marker, so only
/// the route handler keeps the request from going on.
#[tokio::test]
async fn a_request_goes_on_only_once_its_approval_is_granted() {
    const APPROVAL: &str = "require_approval(manager-approver, from: \"alice@example.com\"";
    let argument = HashMap::from([("ssn".to_owned(), "123-45-6789".into())]);
    let call = ContentPart::ToolCall {
        content: ToolCall {
            tool_call_id: "1".to_owned(),
            name: "payroll_adjust".to_owned(),
            arguments: argument,
            namespace: None,
        },
    };
    let answer = ContentPart::ToolResult {
        content: ToolResult {
            tool_call_id: "1".to_owned(),
            tool_name: "payroll_adjust".to_owned(),
            content: serde_json::json!({ "ssn": "123-45-6789" }),
            is_error: false,
        },
    };
    for (hook, phase, field, content) in [
        ("cmf.tool_pre_invoke", "pre_invocation", "args", call),
        ("cmf.tool_post_invoke", "post_invocation", "result", answer),
    ] {
        for step in [
            format!("'{APPROVAL})'"),
            format!("'{APPROVAL}, on_error: continue)'"),
            format!("{{ when: \"!subject.missing\", do: ['{APPROVAL})'] }}"),
            // The host also gets the changed field, which must not count as a yes.
            format!("{{ sequential: ['{field}.ssn | redact', '{APPROVAL})'] }}"),
        ] {
            for outcome in [
                None,
                Some(ElicitationOutcomeKind::Denied),
                Some(ElicitationOutcomeKind::Approved),
            ] {
                let mgr = Arc::new(PolicyEngine::default());
                mgr.register_factory(
                    "fake-approver",
                    Box::new(FakeApproverFactory {
                        check_outcome: outcome,
                        ledger: Arc::default(),
                    }),
                );
                register_apl(&mgr, AplOptions::in_process());
                mgr.load_config_yaml(&format!(
                    "
engine_settings:
  dispatch: policy
plugins:
  - name: manager-approver
    kind: fake-approver
    hooks: [elicit]
routes:
  - tool: payroll_adjust
    authorization:
      {phase}:
        - {step}
"
                ))
                .expect("configuration loads");
                mgr.initialize().await.expect("engine initializes");
                let extensions = Extensions {
                    meta: Some(Arc::new(MetaExtension {
                        entity_type: Some("tool".to_owned()),
                        entity_name: Some("payroll_adjust".to_owned()),
                        ..Default::default()
                    })),
                    ..Default::default()
                };

                let mut message = Message::text(Role::User, "adjust payroll");
                message.content = vec![content.clone()];
                let (result, _background) = mgr
                    .invoke_named::<CmfHook>(hook, MessagePayload { message }, extensions, None)
                    .await;

                let approved = outcome == Some(ElicitationOutcomeKind::Approved);
                assert_eq!(
                    result.continue_processing, approved,
                    "{phase}: {step}: {outcome:?}"
                );
                // The agent retries on this code, so a refusal must not carry it.
                let waits = result
                    .violation
                    .is_some_and(|violation| violation.code == "elicitation.pending");
                assert_eq!(waits, outcome.is_none(), "{phase}: {step}: {outcome:?}");
            }
        }
    }
}

#[tokio::test]
async fn elicitation_dispatch_with_read_metadata_sees_parent_metadata() {
    assert!(
        elicitation_saw_metadata(true).await,
        "an elicitation plugin in the same invocation sees metadata with read_metadata"
    );
}

#[tokio::test]
async fn elicitation_dispatch_without_read_metadata_sees_no_metadata() {
    assert!(
        !elicitation_saw_metadata(false).await,
        "metadata must not reach an elicitation plugin without read_metadata"
    );
}

/// Dispatch one elicitation with parent metadata installed and report
/// whether the plugin's filtered view carried it.
async fn elicitation_saw_metadata(read_metadata: bool) -> bool {
    let ledger = Arc::new(Mutex::new(Vec::new()));
    let mut plugin_cfg = approver_cfg("manager-approver");
    if read_metadata {
        plugin_cfg.capabilities.insert("read_metadata".to_owned());
    }
    let plugin = Arc::new(FakeApprover {
        cfg: plugin_cfg.clone(),
        ledger: Arc::clone(&ledger),
        check_status: ElicitationStatusKind::Pending,
        check_outcome: None,
        validate_valid: true,
        deny_code: None,
    });
    let (mgr, plan) = setup(plugin, plugin_cfg).await;
    let mut extensions = Extensions::default();
    extensions
        .install_metadata(
            "account",
            "metadata/http",
            praxis_policy_core::extensions::AcquiredFacts::success(
                serde_json::json!({"active": true}),
                "2026-10-19T12:00:00Z"
                    .parse()
                    .expect("a literal RFC3339 instant"),
                praxis_policy_core::extensions::MetadataCacheDisposition::Disabled,
            ),
        )
        .expect("parent metadata installs");
    let inv = invoker_with_extensions(mgr, plan, extensions);

    inv.dispatch(&elicit_step(), "alice@example.com")
        .await
        .expect("dispatch succeeds");

    ledger.lock().unwrap()[0].saw_metadata
}

/// The load cannot check a plugin that the application registers after it.
#[tokio::test]
async fn an_approver_registered_after_the_load_is_not_asked_if_its_answer_can_be_dropped() {
    const YAML: &str = r#"
engine_settings:
  dispatch: policy
routes:
  - tool: payroll_adjust
    authorization:
      pre_invocation:
        - 'require_approval(manager-approver, from: "alice@example.com", on_error: continue)'
"#;
    for (mode, asked, code) in [
        (PluginMode::Sequential, true, "elicitation.pending"),
        (PluginMode::Transform, false, "elicitation.invalid"),
        (PluginMode::Audit, false, "elicitation.invalid"),
        (PluginMode::Concurrent, false, "elicitation.invalid"),
        (PluginMode::FireAndForget, false, "elicitation.invalid"),
    ] {
        let ledger = Arc::new(Mutex::new(Vec::new()));
        let cfg = PluginConfig {
            mode,
            ..approver_cfg("manager-approver")
        };
        let plugin = Arc::new(FakeApprover {
            cfg: cfg.clone(),
            ledger: Arc::clone(&ledger),
            check_status: ElicitationStatusKind::Pending,
            check_outcome: None,
            validate_valid: true,
            deny_code: None,
        });
        let mgr = Arc::new(PolicyEngine::default());
        register_apl(&mgr, AplOptions::in_process());
        mgr.load_config_yaml(YAML).expect("configuration loads");
        mgr.register_handler::<ElicitationHook, _>(plugin, cfg)
            .expect("register elicitation plugin");
        mgr.initialize().await.expect("engine initializes");

        let extensions = Extensions {
            meta: Some(Arc::new(MetaExtension {
                entity_type: Some("tool".to_owned()),
                entity_name: Some("payroll_adjust".to_owned()),
                ..Default::default()
            })),
            ..Default::default()
        };
        let payload = MessagePayload {
            message: Message::text(Role::User, "adjust payroll"),
        };
        let (result, _background) = mgr
            .invoke_named::<CmfHook>("cmf.tool_pre_invoke", payload, extensions, None)
            .await;

        assert!(!result.continue_processing, "mode {mode}");
        let violation = result.violation.expect("a denial has a violation");
        assert_eq!(violation.code, code, "mode {mode}");
        assert_eq!(!ledger.lock().unwrap().is_empty(), asked, "mode {mode}");
    }
}

#[tokio::test]
async fn check_maps_pending_and_resolved() {
    // Pending.
    let plugin = Arc::new(FakeApprover {
        cfg: approver_cfg("manager-approver"),
        ledger: Arc::new(Mutex::new(Vec::new())),
        check_status: ElicitationStatusKind::Pending,
        check_outcome: None,
        validate_valid: true,
        deny_code: None,
    });
    let (mgr, plan) = setup(Arc::clone(&plugin), approver_cfg("manager-approver")).await;
    let inv = invoker(mgr, plan);
    let s = inv
        .check(&elicit_step(), "elic-abc", "alice@example.com")
        .await
        .expect("check ok");
    assert_eq!(s, ElicitationStatus::Pending);

    // Resolved + approved.
    let plugin = Arc::new(FakeApprover {
        cfg: approver_cfg("manager-approver"),
        ledger: Arc::new(Mutex::new(Vec::new())),
        check_status: ElicitationStatusKind::Resolved,
        check_outcome: Some(ElicitationOutcomeKind::Approved),
        validate_valid: true,
        deny_code: None,
    });
    let (mgr, plan) = setup(Arc::clone(&plugin), approver_cfg("manager-approver")).await;
    let inv = invoker(mgr, plan);
    let s = inv
        .check(&elicit_step(), "elic-abc", "alice@example.com")
        .await
        .expect("check ok");
    assert_eq!(
        s,
        ElicitationStatus::Resolved {
            outcome: ElicitationOutcome::Approved
        }
    );
}

#[tokio::test]
async fn check_resolved_without_outcome_defaults_denied() {
    // Fail-safe: Resolved with no outcome must not read as approved.
    let plugin = Arc::new(FakeApprover {
        cfg: approver_cfg("manager-approver"),
        ledger: Arc::new(Mutex::new(Vec::new())),
        check_status: ElicitationStatusKind::Resolved,
        check_outcome: None,
        validate_valid: true,
        deny_code: None,
    });
    let (mgr, plan) = setup(Arc::clone(&plugin), approver_cfg("manager-approver")).await;
    let inv = invoker(mgr, plan);
    let s = inv
        .check(&elicit_step(), "elic-abc", "alice@example.com")
        .await
        .expect("check ok");
    assert_eq!(
        s,
        ElicitationStatus::Resolved {
            outcome: ElicitationOutcome::Denied
        }
    );
}

#[tokio::test]
async fn validate_maps_verdict_and_facts() {
    let plugin = Arc::new(FakeApprover {
        cfg: approver_cfg("manager-approver"),
        ledger: Arc::new(Mutex::new(Vec::new())),
        check_status: ElicitationStatusKind::Resolved,
        check_outcome: Some(ElicitationOutcomeKind::Approved),
        validate_valid: true,
        deny_code: None,
    });
    let ledger = Arc::clone(&plugin.ledger);
    let (mgr, plan) = setup(Arc::clone(&plugin), approver_cfg("manager-approver")).await;
    let inv = invoker(mgr, plan);
    let v = inv
        .validate(&elicit_step(), "elic-abc", "alice@example.com")
        .await
        .expect("validate ok");
    assert!(v.valid);
    assert_eq!(v.approver.as_deref(), Some("alice@example.com"));
    assert_eq!(v.intent_id.as_deref(), Some("intent-77"));
    // The live approver reaches the channel, so it can refuse a mismatch.
    assert_eq!(ledger.lock().unwrap()[0].from, "alice@example.com");
}

#[tokio::test]
async fn handler_deny_surfaces_as_error() {
    let plugin = Arc::new(FakeApprover {
        cfg: approver_cfg("manager-approver"),
        ledger: Arc::new(Mutex::new(Vec::new())),
        check_status: ElicitationStatusKind::Pending,
        check_outcome: None,
        validate_valid: false,
        deny_code: Some("channel.unavailable".to_owned()),
    });
    let (mgr, plan) = setup(Arc::clone(&plugin), approver_cfg("manager-approver")).await;
    let inv = invoker(mgr, plan);
    let err = inv
        .dispatch(&elicit_step(), "alice@example.com")
        .await
        .expect_err("handler denied");
    let msg = format!("{err}");
    assert!(msg.contains("channel.unavailable"), "got: {msg}");
}

/// Allows every operation without a word about the approval.
struct SilentApprover(PluginConfig);

#[async_trait]
impl Plugin for SilentApprover {
    fn config(&self) -> &PluginConfig {
        &self.0
    }
}

impl HookHandler<ElicitationHook> for SilentApprover {
    async fn handle(
        &self,
        _payload: &ElicitationPayload,
        _ext: &Extensions,
        _ctx: &mut PluginContext,
    ) -> PluginResult<ElicitationPayload> {
        PluginResult::allow()
    }
}

#[tokio::test]
async fn an_answer_that_says_nothing_is_no_approval() {
    let cfg = || approver_cfg("manager-approver");
    let (mgr, plan) = setup(Arc::new(SilentApprover(cfg())), cfg()).await;
    let invoker = invoker(mgr, plan);
    let from = "alice@example.com";
    let status = invoker.check(&elicit_step(), "id", from).await;
    assert_eq!(status.expect("an answer"), ElicitationStatus::Pending);
    let validation = invoker.validate(&elicit_step(), "id", from).await;
    assert!(!validation.expect("an answer").valid);
}

/// The evaluator denies on `Rejected` whatever the step's `on_error` says, and
/// follows it on the other errors.
#[tokio::test]
async fn a_failed_check_is_rejected_unless_the_channel_was_not_reached() {
    for (code, rejected) in [
        ("policy.unsure", true),
        ("elicitation.op_rejected", true),
        ("elicitation.bad_response", true),
        ("elicitation.no_transport", false),
        ("elicitation.egress_denied", false),
        ("elicitation.op_timeout", false),
        ("elicitation.op_unreachable", false),
    ] {
        let cfg = || approver_cfg("manager-approver");
        let plugin = Arc::new(FakeApprover {
            cfg: cfg(),
            ledger: Arc::default(),
            check_status: ElicitationStatusKind::Pending,
            check_outcome: None,
            validate_valid: true,
            deny_code: Some(code.to_owned()),
        });
        let (mgr, plan) = setup(plugin, cfg()).await;
        let invoker = invoker(mgr, plan);
        let from = "alice@example.com";
        let errors = [
            invoker
                .check(&elicit_step(), "id", from)
                .await
                .expect_err("the check fails"),
            invoker
                .validate(&elicit_step(), "id", from)
                .await
                .expect_err("the validation fails"),
        ];
        for error in errors {
            let is_rejected = matches!(error, ElicitationError::Rejected { .. });
            assert_eq!(is_rejected, rejected, "{error}");
        }
    }
}

/// The evaluator denies on `StoreUnavailable` whatever the step's `on_error`
/// says, also when the request for approval is only being sent.
#[tokio::test]
async fn lost_approval_state_is_told_apart_at_every_operation() {
    let cfg = || approver_cfg("manager-approver");
    let plugin = Arc::new(FakeApprover {
        cfg: cfg(),
        ledger: Arc::default(),
        check_status: ElicitationStatusKind::Pending,
        check_outcome: None,
        validate_valid: true,
        deny_code: Some("elicitation.store_unavailable".to_owned()),
    });
    let (mgr, plan) = setup(plugin, cfg()).await;
    let invoker = invoker(mgr, plan);
    let (step, from) = (elicit_step(), "alice@example.com");
    for (operation, error) in [
        ("dispatch", invoker.dispatch(&step, from).await.err()),
        ("check", invoker.check(&step, "id", from).await.err()),
        ("validate", invoker.validate(&step, "id", from).await.err()),
    ] {
        assert!(
            matches!(error, Some(ElicitationError::StoreUnavailable { .. })),
            "{operation}: {error:?}"
        );
    }
}

#[tokio::test]
async fn a_plugin_that_the_plan_does_not_have_is_rejected() {
    // `Rejected` halts whatever the step's `on_error` says.
    let plugin = Arc::new(FakeApprover {
        cfg: approver_cfg("manager-approver"),
        ledger: Arc::new(Mutex::new(Vec::new())),
        check_status: ElicitationStatusKind::Pending,
        check_outcome: None,
        validate_valid: true,
        deny_code: None,
    });
    let (mgr, plan) = setup(Arc::clone(&plugin), approver_cfg("manager-approver")).await;
    let inv = invoker(mgr, plan);

    let mut step = elicit_step();
    step.plugin_name = "nonexistent".to_owned();
    let err = inv
        .dispatch(&step, "alice@example.com")
        .await
        .expect_err("unregistered");
    assert!(matches!(
        err,
        praxis_policy_apl_core::ElicitationError::Rejected { code, .. }
            if code == "elicitation.invalid"
    ));
}

/// Between `unregister` and the next registration, and also if there was none.
#[tokio::test]
async fn an_approver_that_is_not_registered_denies_the_calls_that_need_it() {
    const YAML: &str = r#"
engine_settings:
  dispatch: policy
routes:
  - tool: payroll_adjust
    authorization:
      pre_invocation:
        - 'require_approval(manager-approver, from: "alice@example.com", on_error: continue)'
"#;
    // What the host registers before and after the load, and the answer.
    for (before, after, code) in [
        (
            Some(PluginMode::Sequential),
            None,
            Some("elicitation.invalid"),
        ),
        (None, None, Some("elicitation.invalid")),
        (
            Some(PluginMode::Sequential),
            Some(PluginMode::Sequential),
            Some("elicitation.pending"),
        ),
        (
            Some(PluginMode::Sequential),
            Some(PluginMode::Disabled),
            None,
        ),
    ] {
        let mgr = Arc::new(PolicyEngine::default());
        let register = |mode| {
            let cfg = PluginConfig {
                mode,
                ..approver_cfg("manager-approver")
            };
            let plugin = FakeApprover {
                cfg: cfg.clone(),
                ledger: Arc::new(Mutex::new(Vec::new())),
                check_status: ElicitationStatusKind::Pending,
                check_outcome: None,
                validate_valid: true,
                deny_code: None,
            };
            mgr.register_handler::<ElicitationHook, _>(Arc::new(plugin), cfg)
                .expect("register elicitation plugin");
        };
        before.map(register);
        register_apl(&mgr, AplOptions::in_process());
        mgr.load_config_yaml(YAML).expect("configuration loads");
        mgr.initialize().await.expect("engine initializes");
        mgr.unregister("manager-approver");
        after.map(register);

        let extensions = Extensions {
            meta: Some(Arc::new(MetaExtension {
                entity_type: Some("tool".to_owned()),
                entity_name: Some("payroll_adjust".to_owned()),
                ..Default::default()
            })),
            ..Default::default()
        };
        let payload = MessagePayload {
            message: Message::text(Role::User, "adjust payroll"),
        };
        let (result, _background) = mgr
            .invoke_named::<CmfHook>("cmf.tool_pre_invoke", payload, extensions, None)
            .await;
        let answer = result.violation.map(|violation| violation.code);
        assert_eq!(answer.as_deref(), code, "{before:?}, then {after:?}");
    }
}

/// An approver that fails each time it is asked.
struct BrokenApprover(PluginConfig);

#[async_trait]
impl Plugin for BrokenApprover {
    fn config(&self) -> &PluginConfig {
        &self.0
    }
}

impl HookHandler<ElicitationHook> for BrokenApprover {
    async fn handle(
        &self,
        _payload: &ElicitationPayload,
        _ext: &Extensions,
        _ctx: &mut PluginContext,
    ) -> PluginResult<ElicitationPayload> {
        panic!("the approval state is lost")
    }
}

/// Neither of the two ids is taken for the approval, and no new one is asked for.
#[tokio::test]
async fn an_id_under_two_spellings_denies() {
    const YAML: &str = r#"
engine_settings:
  dispatch: policy
routes:
  - tool: payroll_adjust
    authorization:
      pre_invocation:
        - 'require_approval(manager-approver, from: "alice@example.com", on_error: continue)'
"#;
    let ledger = Arc::new(Mutex::new(Vec::new()));
    let cfg = approver_cfg("manager-approver");
    let plugin = FakeApprover {
        cfg: cfg.clone(),
        ledger: Arc::clone(&ledger),
        check_status: ElicitationStatusKind::Resolved,
        check_outcome: Some(ElicitationOutcomeKind::Approved),
        validate_valid: true,
        deny_code: None,
    };
    let mgr = Arc::new(PolicyEngine::default());
    mgr.register_handler::<ElicitationHook, _>(Arc::new(plugin), cfg)
        .expect("register elicitation plugin");
    register_apl(&mgr, AplOptions::in_process());
    mgr.load_config_yaml(YAML).expect("configuration loads");
    mgr.initialize().await.expect("engine initializes");

    for (names, code) in [
        (&["X-Policy-Elicitation-Id"][..], None),
        (
            &["X-Policy-Elicitation-Id", "x-policy-elicitation-id"],
            Some("elicitation.invalid"),
        ),
    ] {
        ledger.lock().unwrap().clear();
        let headers = names
            .iter()
            .map(|name| ((*name).to_owned(), "elic-1".to_owned()));
        let http = HttpExtension {
            request_headers: headers.collect(),
            ..Default::default()
        };
        let extensions = Extensions {
            meta: Some(Arc::new(MetaExtension {
                entity_type: Some("tool".to_owned()),
                entity_name: Some("payroll_adjust".to_owned()),
                ..Default::default()
            })),
            http: Some(Arc::new(http)),
            ..Default::default()
        };
        let payload = MessagePayload {
            message: Message::text(Role::User, "adjust payroll"),
        };
        let (result, _background) = mgr
            .invoke_named::<CmfHook>("cmf.tool_pre_invoke", payload, extensions, None)
            .await;

        let answer = result.violation.map(|violation| violation.code);
        assert_eq!(answer.as_deref(), code, "{names:?}");
        let asked = ledger.lock().unwrap().len();
        assert_eq!(asked == 0, code.is_some(), "{names:?}: asked {asked} times");
    }
}

/// The step's `on_error: continue` covers the request that met the error, not
/// every later one.
#[tokio::test]
async fn an_approver_turned_off_by_an_error_denies_the_calls_that_need_it() {
    const YAML: &str = r#"
engine_settings:
  dispatch: policy
routes:
  - tool: payroll_adjust
    authorization:
      pre_invocation:
        - 'require_approval(manager-approver, from: "alice@example.com", on_error: continue)'
"#;
    let cfg = PluginConfig {
        on_error: OnError::Disable,
        ..approver_cfg("manager-approver")
    };
    let mgr = Arc::new(PolicyEngine::default());
    mgr.register_handler::<ElicitationHook, _>(Arc::new(BrokenApprover(cfg.clone())), cfg)
        .expect("register elicitation plugin");
    register_apl(&mgr, AplOptions::in_process());
    mgr.load_config_yaml(YAML).expect("configuration loads");
    mgr.initialize().await.expect("engine initializes");

    let mut answers = Vec::new();
    for _ in 0..2 {
        let extensions = Extensions {
            meta: Some(Arc::new(MetaExtension {
                entity_type: Some("tool".to_owned()),
                entity_name: Some("payroll_adjust".to_owned()),
                ..Default::default()
            })),
            ..Default::default()
        };
        let payload = MessagePayload {
            message: Message::text(Role::User, "adjust payroll"),
        };
        let (result, _background) = mgr
            .invoke_named::<CmfHook>("cmf.tool_pre_invoke", payload, extensions, None)
            .await;
        answers.push(result.violation.map(|violation| violation.code));
    }

    assert_eq!(answers, [None, Some("elicitation.invalid".to_owned())]);
}

/// The approver is turned off after the step looked at it, but before it is asked.
#[tokio::test]
async fn an_approver_turned_off_meanwhile_denies_too() {
    let cfg = PluginConfig {
        on_error: OnError::Disable,
        ..approver_cfg("manager-approver")
    };
    let plugin = Arc::new(FakeApprover {
        cfg: cfg.clone(),
        ledger: Arc::new(Mutex::new(Vec::new())),
        check_status: ElicitationStatusKind::Pending,
        check_outcome: None,
        validate_valid: true,
        deny_code: None,
    });
    let (mgr, plan) = setup(plugin, cfg).await;
    let extensions = Arc::new(AsyncMutex::new(Extensions::default()));
    let invoker = ElicitationPluginInvoker::new(Arc::clone(&mgr), Arc::clone(&extensions), plan);

    // The step waits here for the extensions.
    let held = extensions.lock().await;
    let step = elicit_step();
    let mut asked = std::pin::pin!(invoker.dispatch(&step, "alice@example.com"));
    let soon = std::time::Duration::from_millis(1);
    tokio::time::timeout(soon, &mut asked)
        .await
        .expect_err("the step waits");
    mgr.get_plugin("manager-approver")
        .expect("registered")
        .disable();
    drop(held);

    let error = asked.await.expect_err("nobody was asked");
    assert_eq!(error.code(), Some("elicitation.invalid"), "{error}");
}
