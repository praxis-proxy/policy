// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

// End-to-end integration: a unified-config YAML that
//
//   1. declares a `cel` PDP under `global.pdp[]`,
//   2. attaches a `cel:(expr: "...")` policy step to a route,
//
// must flow a real decision from the praxis-policy-core dispatcher through
// `AplConfigVisitor` → `PdpFactory` → `CelResolver` → the `cel`
// interpreter → back into the route handler's allow/deny split.
//
// This proves the *wiring* end-to-end. The crate's unit tests cover the
// bag→activation mapping and the resolver in isolation; what's special
// here is that the resolver was never instantiated in Rust by the test —
// the visitor built it from YAML at `load_config_yaml` time because the
// host registered `CelPdpFactory` via `AplOptions.pdp_factories`. If this
// passes, an operator who drops a `cel` block into their config gets the
// same behavior without writing any glue.

#![allow(
    missing_docs,
    clippy::needless_raw_string_hashes,
    clippy::needless_raw_strings,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::print_stderr,
    clippy::print_stdout,
    clippy::unwrap_used,
    reason = "test and example code"
)]
use std::collections::HashSet;
use std::sync::Arc;

use praxis_policy_core::cmf::enums::Role;
use praxis_policy_core::cmf::{CmfHook, ContentPart, Message, MessagePayload, ToolCall};
use praxis_policy_core::engine::PolicyEngine;
use praxis_policy_core::executor::PipelineResult;
use praxis_policy_core::extensions::{
    AcquiredFacts, HttpExtension, LlmRequestDocument, MetaExtension, MetadataCacheDisposition,
    SecurityExtension, SubjectExtension, SubjectType,
};
use praxis_policy_core::hooks::payload::Extensions;

use praxis_policy_apl_runtime::{AplOptions, DispatchCache, MemorySessionStore, register_apl};
use praxis_policy_builtins::pdps::cel::CelPdpFactory;

// The config the visitor walks. A `cel:` step whose expression reads the
// common attribute vocabulary (`subject.id`, `role.*`) the cmf BagBuilder
// lifts from the SecurityExtension. `has(role.reader)` guards the optional
// role namespace so a principal with no roles evaluates to a clean `false`
// (Deny) rather than an undeclared-variable error.
const YAML: &str = r#"
engine_settings:
  dispatch: policy
global:
  pdp:
    - kind: cel
routes:
  - tool: get_document
    authorization:
      pre_invocation:
        - cel:
            expr: |
              subject.id == "alice" && has(role.reader) && role.reader
  - tool: check_admin
    authorization:
      pre_invocation:
        - cel:
            expr: has(role.admin) && role.admin
"#;

pub(super) fn meta_for_tool(name: &str) -> MetaExtension {
    MetaExtension {
        entity_type: Some("tool".to_owned()),
        entity_name: Some(name.to_owned()),
        ..Default::default()
    }
}

fn security_with_roles(id: &str, roles: &[&str]) -> SecurityExtension {
    SecurityExtension {
        subject: Some(SubjectExtension {
            id: Some(id.to_owned()),
            subject_type: Some(SubjectType::User),
            roles: roles
                .iter()
                .map(std::string::ToString::to_string)
                .collect::<HashSet<_>>(),
            ..Default::default()
        }),
        ..Default::default()
    }
}

async fn build_manager() -> Arc<PolicyEngine> {
    build_manager_with_yaml(YAML)
        .await
        .expect("load_config_yaml")
}

/// Build a engine from arbitrary YAML; returns the load error so
/// negative tests can inspect it. Mirrors `build_manager` but lets
/// tests swap the config text under test.
async fn build_manager_with_yaml(
    yaml: &str,
) -> Result<Arc<PolicyEngine>, Box<dyn std::error::Error + Send + Sync>> {
    let mgr = Arc::new(PolicyEngine::default());
    register_apl(
        &mgr,
        AplOptions {
            dispatch_cache: Arc::new(DispatchCache::new()),
            session_store: Arc::new(MemorySessionStore::new()),
            pdps: Vec::new(),
            // The factory is the load-bearing wiring under test: the visitor
            // sees `kind: cel` in YAML and finds this factory by key.
            pdp_factories: vec![Arc::new(CelPdpFactory::new())],
            session_store_factories: Vec::new(),
            base_capabilities: None,
        },
    );
    mgr.load_config_yaml(yaml)
        .map_err(|e| -> Box<dyn std::error::Error + Send + Sync> { format!("{e}").into() })?;
    mgr.initialize()
        .await
        .map_err(|e| -> Box<dyn std::error::Error + Send + Sync> { format!("{e}").into() })?;
    Ok(mgr)
}

pub(super) fn payload() -> MessagePayload {
    MessagePayload {
        message: Message::text(Role::User, "fetch doc-42"),
    }
}

#[tokio::test]
async fn absolute_metadata_reference_overrides_fallback_with_acquired_facts() {
    let yaml = r#"
engine_settings:
  dispatch: policy
global:
  pdp:
    - kind: cel
routes:
  - tool: get_document
    authorization:
      pre_invocation:
        - cel:
            expr: "!.metadata.account.suspended"
            metadata:
              account:
                suspended: false
"#;
    let mgr = Arc::new(PolicyEngine::default());
    let mut options = AplOptions::in_process();
    options.base_capabilities = Some(HashSet::new());
    options.pdp_factories = vec![Arc::new(CelPdpFactory::new())];
    register_apl(&mgr, options);
    mgr.load_config_yaml(yaml).expect("configuration loads");
    mgr.initialize().await.expect("engine initializes");

    for suspended in [false, true] {
        let mut ext = Extensions {
            meta: Some(Arc::new(meta_for_tool("get_document"))),
            ..Default::default()
        };
        ext.install_metadata(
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
            .invoke_named::<CmfHook>("cmf.tool_pre_invoke", payload(), ext, None)
            .await;

        assert_eq!(
            result.continue_processing, !suspended,
            "acquired suspension must win over the CEL fallback: {:?}",
            result.violation
        );
        if suspended {
            let violation = denied_violation(&result);
            assert!(
                violation.contains("CEL expression evaluated to false"),
                "{violation}"
            );
        }
    }
}

/// `alice` with `role.reader=true` satisfies the CEL predicate → Allow.
/// End-to-end: visitor built the resolver from YAML, route handler
/// dispatched the `cel:` step into it, CEL returned `true`, pipeline
/// continues.
#[tokio::test]
async fn config_declared_cel_pdp_allows_matching_subject() {
    let mgr = build_manager().await;
    let ext = Extensions {
        meta: Some(Arc::new(meta_for_tool("get_document"))),
        security: Some(Arc::new(security_with_roles("alice", &["reader"]))),
        ..Default::default()
    };

    let (result, _bg) = mgr
        .invoke_named::<CmfHook>("cmf.tool_pre_invoke", payload(), ext, None)
        .await;

    assert!(
        result.continue_processing,
        "alice+reader should satisfy the CEL predicate; got violation = {:?}",
        result.violation
    );
}

/// `eve` is not `alice` → the CEL predicate is `false` → Deny halts the
/// pipeline. (Short-circuit `&&` means the missing `role` namespace is
/// never touched.)
#[tokio::test]
async fn config_declared_cel_pdp_denies_non_matching_subject() {
    let mgr = build_manager().await;
    let ext = Extensions {
        meta: Some(Arc::new(meta_for_tool("get_document"))),
        security: Some(Arc::new(security_with_roles("eve", &["reader"]))),
        ..Default::default()
    };

    let (result, _bg) = mgr
        .invoke_named::<CmfHook>("cmf.tool_pre_invoke", payload(), ext, None)
        .await;

    assert!(
        !result.continue_processing,
        "eve should fail the subject.id check and be denied",
    );
    assert!(
        result.violation.is_some(),
        "deny path must surface a violation",
    );
}

/// A dotted role is an atomic membership name, not a nested CEL namespace.
/// The CMF bridge keeps it in `subject.roles` but must not emit
/// `role.admin.readonly`, which CEL would interpret as `role.admin` existing.
#[tokio::test]
async fn config_declared_cel_pdp_rejects_dotted_role_as_atomic_alias() {
    let mgr = build_manager().await;
    let ext = Extensions {
        meta: Some(Arc::new(meta_for_tool("check_admin"))),
        security: Some(Arc::new(security_with_roles("alice", &["admin.readonly"]))),
        ..Default::default()
    };

    let (result, _bg) = mgr
        .invoke_named::<CmfHook>("cmf.tool_pre_invoke", payload(), ext, None)
        .await;

    assert!(
        !result.continue_processing,
        "admin.readonly must not satisfy the role.admin CEL alias guard",
    );
    assert!(
        result.violation.is_some(),
        "deny path must surface a violation"
    );
}

/// A malformed CEL PDP config (`on_error: maybe`) must be rejected at
/// `load_config_yaml` rather than discovered on first request. The
/// visitor → `CelPdpFactory::build` → `CelResolver::from_config` chain
/// surfaces `BuildError::ConfigShape` as a `praxis_policy_core::PluginError`,
/// which bubbles out of load.
#[tokio::test]
async fn malformed_on_error_is_rejected_at_load() {
    const BAD_YAML: &str = r#"
engine_settings:
  dispatch: policy
global:
  pdp:
    - kind: cel
      on_error: maybe
routes:
  - tool: get_document
    authorization:
      pre_invocation:
        - cel:
            expr: |
              subject.id == "alice"
"#;
    let err = match build_manager_with_yaml(BAD_YAML).await {
        Ok(_) => panic!("malformed on_error must fail load_config_yaml"),
        Err(e) => e,
    };
    let msg = format!("{err}");
    assert!(
        msg.contains("on_error") && msg.contains("maybe"),
        "load error should name the bad field and value; got: {msg}",
    );
}

/// `on_error: allow` at the config level flips an eval error (here, an
/// undeclared-variable reference) to Allow end-to-end. Pins the
/// fail-open knob travels from YAML → factory → resolver → router →
/// route-handler decision the same way as the unit-level resolver test.
#[tokio::test]
async fn on_error_allow_yaml_flips_eval_error_to_allow_end_to_end() {
    const ALLOW_YAML: &str = r#"
engine_settings:
  dispatch: policy
global:
  pdp:
    - kind: cel
      on_error: allow
routes:
  - tool: get_document
    authorization:
      pre_invocation:
        - cel:
            expr: |
              nonexistent.field == "value"
"#;
    let mgr = build_manager_with_yaml(ALLOW_YAML)
        .await
        .expect("on_error: allow config must load cleanly");

    let ext = Extensions {
        meta: Some(Arc::new(meta_for_tool("get_document"))),
        security: Some(Arc::new(security_with_roles("alice", &["reader"]))),
        ..Default::default()
    };

    let (result, _bg) = mgr
        .invoke_named::<CmfHook>("cmf.tool_pre_invoke", payload(), ext, None)
        .await;

    assert!(
        result.continue_processing,
        "eval error under on_error=allow must surface as Allow; got violation = {:?}",
        result.violation,
    );
}

/// A `cel:` step with no `expr` (the author wrote reactions but forgot
/// the predicate) is an author bug that the parser accepts opaquely —
/// the resolver only learns of it at request time. It must surface as a
/// clean Deny ("PDP error") that halts the pipeline, never a panic.
/// Complements the unit-level `missing_expr_is_dispatch_error` by
/// proving the error travels through the real dispatcher.
#[tokio::test]
async fn missing_expr_at_request_time_denies_without_panicking() {
    const NO_EXPR_YAML: &str = r#"
engine_settings:
  dispatch: policy
global:
  pdp:
    - kind: cel
routes:
  - tool: get_document
    authorization:
      pre_invocation:
        - cel:
            on_deny:
              - deny
"#;
    let mgr = build_manager_with_yaml(NO_EXPR_YAML)
        .await
        .expect("a cel step without expr is accepted at parse/load time");

    let ext = Extensions {
        meta: Some(Arc::new(meta_for_tool("get_document"))),
        security: Some(Arc::new(security_with_roles("alice", &["reader"]))),
        ..Default::default()
    };

    let (result, _bg) = mgr
        .invoke_named::<CmfHook>("cmf.tool_pre_invoke", payload(), ext, None)
        .await;

    assert!(
        !result.continue_processing,
        "a missing-expr cel step must halt the pipeline, not allow through",
    );
    assert!(
        result.violation.is_some(),
        "missing-expr dispatch error must surface as a violation",
    );
}

/// A `cel:` predicate that reads the `meta` namespace
/// (`meta.entity_name`) proves the cmf `BagBuilder` lifts `MetaExtension`
/// into the bag and the activation exposes it to CEL — the other
/// integration cases only exercise `subject.*` / `role.*` from the
/// `SecurityExtension`. Gates the tool by name end-to-end.
#[tokio::test]
async fn cel_reads_meta_entity_name_from_bag() {
    const META_YAML: &str = r#"
engine_settings:
  dispatch: policy
global:
  pdp:
    - kind: cel
routes:
  - tool: get_document
    authorization:
      pre_invocation:
        - cel:
            expr: |
              meta.entity_name == "get_document"
"#;
    let mgr = build_manager_with_yaml(META_YAML)
        .await
        .expect("load_config_yaml");

    // Matching tool name → predicate true → Allow.
    let allow_ext = Extensions {
        meta: Some(Arc::new(meta_for_tool("get_document"))),
        security: Some(Arc::new(security_with_roles("alice", &["reader"]))),
        ..Default::default()
    };
    let (allow, _bg) = mgr
        .invoke_named::<CmfHook>("cmf.tool_pre_invoke", payload(), allow_ext, None)
        .await;
    assert!(
        allow.continue_processing,
        "meta.entity_name == \"get_document\" must reach CEL and allow; got violation = {:?}",
        allow.violation,
    );
}

// Structured input: the request document on `llm:` routes and native `args` on
// `tool:` routes.

/// A unique string that must never reach a deny reason or diagnostic.
const MARKER: &str = "SECRET-MARKER";

/// One route whose policy is `steps`, each already indented as a list item.
fn route_yaml(selector: &str, steps: &str) -> String {
    format!(
        "
engine_settings:
  dispatch: policy
global:
  pdp:
    - kind: cel
routes:
  - {selector}
    authorization:
      pre_invocation:
{steps}
"
    )
}

/// A single `cel:` step with `expr` and optional extra args.
fn cel_step(expr: &str, extra: &str) -> String {
    format!("        - cel:\n            expr: '{expr}'\n{extra}")
}

fn llm_ext(document: Option<serde_json::Value>) -> Extensions {
    Extensions {
        meta: Some(Arc::new(MetaExtension {
            entity_type: Some("llm".to_owned()),
            entity_name: Some("gpt-4o".to_owned()),
            ..Default::default()
        })),
        security: Some(Arc::new(security_with_roles("alice", &[]))),
        llm_request: document.map(LlmRequestDocument::new),
        ..Default::default()
    }
}

async fn run_llm(steps: &str, document: Option<serde_json::Value>) -> PipelineResult {
    let mgr = build_manager_with_yaml(&route_yaml("llm: gpt-4o", steps))
        .await
        .expect("load_config_yaml");
    let payload = MessagePayload {
        message: Message::text(Role::User, format!("prompt {MARKER}")),
    };
    let (result, _bg) = mgr
        .invoke_named::<CmfHook>("cmf.llm_input", payload, llm_ext(document), None)
        .await;
    result
}

async fn run_tool(steps: &str, arguments: serde_json::Value) -> PipelineResult {
    run_tool_in(&route_yaml("tool: classify", steps), arguments).await
}

/// Call `classify` as `alice` under the config `yaml`.
async fn run_tool_in(yaml: &str, arguments: serde_json::Value) -> PipelineResult {
    let mgr = build_manager_with_yaml(yaml)
        .await
        .expect("load_config_yaml");
    let serde_json::Value::Object(arguments) = arguments else {
        panic!("tool-call arguments must be an object");
    };
    let payload = MessagePayload {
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
    };
    let ext = Extensions {
        meta: Some(Arc::new(meta_for_tool("classify"))),
        security: Some(Arc::new(security_with_roles("alice", &[]))),
        ..Default::default()
    };
    let (result, _bg) = mgr
        .invoke_named::<CmfHook>("cmf.tool_pre_invoke", payload, ext, None)
        .await;
    result
}

fn assert_allowed(result: &PipelineResult) {
    assert!(
        result.continue_processing,
        "expected allow; got violation = {:?}",
        result.violation
    );
}

/// Asserts a deny and returns its violation rendered for leak checks.
fn denied_violation(result: &PipelineResult) -> String {
    assert!(!result.continue_processing, "expected deny");
    let violation = result
        .violation
        .as_ref()
        .expect("deny must carry a violation");
    format!("{violation:?}")
}

fn tool(name: &str) -> serde_json::Value {
    serde_json::json!({"type": "function", "function": {"name": name}})
}

const FORBIDDEN_TOOL: &str =
    r#"!llm.request.tools.exists(t, has(t.function) && t.function.name == "transfer_funds")"#;

#[tokio::test]
async fn llm_request_forbidden_tool_in_second_position_denies() {
    let document = serde_json::json!({
        "model": "gpt-4o",
        "tools": [tool("search"), tool("transfer_funds")],
    });
    let result = run_llm(&cel_step(FORBIDDEN_TOOL, ""), Some(document)).await;
    let violation = denied_violation(&result);
    assert!(
        violation.contains("CEL expression evaluated to false"),
        "{violation}"
    );
}

#[tokio::test]
async fn llm_request_with_only_permitted_tools_allows() {
    let document = serde_json::json!({
        "model": "gpt-4o",
        "tools": [tool("search"), {"type": "web_search_20250305"}],
    });
    let result = run_llm(&cel_step(FORBIDDEN_TOOL, ""), Some(document)).await;
    assert_allowed(&result);
}

/// An allowlist of tool types, passed as an extra `cel:` argument.
#[tokio::test]
async fn llm_request_tool_type_allowlist() {
    let expr = "llm.request.tools.all(t, allowed.exists(p, t.type.matches(p)))";
    let document = serde_json::json!({
        "tools": [{"type": "web_search_20250305"}, {"type": "function", "function": {}}],
    });
    let without = cel_step(expr, "            allowed: ['^function$']\n");
    let violation = denied_violation(&run_llm(&without, Some(document.clone())).await);
    assert!(
        violation.contains("CEL expression evaluated to false"),
        "{violation}"
    );

    let with = cel_step(
        expr,
        "            allowed: ['^function$', '^web_search_[0-9]+$']\n",
    );
    assert_allowed(&run_llm(&with, Some(document)).await);
}

/// With no document, a rule over `llm.request` denies under the default
/// `on_error`. A `has()` guard handles a field missing from a document.
#[tokio::test]
async fn absent_document_denies_and_absent_field_is_guarded() {
    let expr = "size(llm.request.tools) == 0";
    denied_violation(&run_llm(&cel_step(expr, ""), None).await);

    let guarded = "!has(llm.request.tools) || size(llm.request.tools) == 0";
    let document = serde_json::json!({"model": "gpt-4o"});
    assert_allowed(&run_llm(&cel_step(guarded, ""), Some(document)).await);
}

/// Items are native maps, and an APL predicate on the flattened bag still
/// runs on the same route.
#[tokio::test]
async fn tool_args_list_of_objects_with_apl_predicate() {
    let steps = format!(
        "        - 'require(args.region == \"eu\")'\n{}",
        cel_step(
            r#"!args.items.exists(i, has(i.classification) && i.classification == "secret")"#,
            ""
        )
    );
    let items = serde_json::json!([{"name": "a"}, {"classification": "secret"}]);
    let violation = denied_violation(
        &run_tool(&steps, serde_json::json!({"region": "eu", "items": items})).await,
    );
    assert!(
        violation.contains("CEL expression evaluated to false"),
        "{violation}"
    );

    let public = serde_json::json!([{"name": "a"}, {"classification": "public"}]);
    assert_allowed(
        &run_tool(
            &steps,
            serde_json::json!({"region": "eu", "items": public.clone()}),
        )
        .await,
    );
    let violation = denied_violation(
        &run_tool(&steps, serde_json::json!({"region": "us", "items": public})).await,
    );
    assert!(
        !violation.contains("CEL expression"),
        "the APL predicate must deny before the CEL step: {violation}"
    );
}

/// Structured `args` keeps JSON types, order, duplicates, and explicit nulls.
#[tokio::test]
async fn tool_args_arrive_as_native_values() {
    let expr = "size(args.dupes) == 2 && args.nothing == null && args.empty == {} \
                && args.one == 1 && 13 in args.ids && !(\"13\" in args.ids) \
                && has(args.note)";
    let result = run_tool(
        &cel_step(expr, ""),
        serde_json::json!({
            "dupes": [1, 1],
            "nothing": null,
            "empty": {},
            "one": 1,
            "ids": [13],
            "note": null,
        }),
    )
    .await;
    assert_allowed(&result);
}

/// Reasons and diagnostics name no payload value or client-chosen key, for a
/// false result, a non-bool result, and a type error.
#[tokio::test]
async fn deny_paths_omit_payload_values() {
    const CAUSES: [&str; 3] = [
        "CEL expression evaluated to false",
        "CEL expression must return bool, got list(1)",
        "CEL eval error: unsupported binary operator `add` on string and int",
    ];
    let document = serde_json::json!({
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": MARKER}],
        "hidden_key": MARKER,
    });
    let llm_exprs = [
        "llm.request.model == \"other\"",
        "llm.request.messages",
        "llm.request.messages[0].content + 1 == 2",
    ];
    for (expr, cause) in llm_exprs.into_iter().zip(CAUSES) {
        let violation =
            denied_violation(&run_llm(&cel_step(expr, ""), Some(document.clone())).await);
        assert!(violation.contains(cause), "{expr}: {violation}");
        assert!(!violation.contains(MARKER), "{expr}: {violation}");
        assert!(!violation.contains("hidden_key"), "{expr}: {violation}");
    }

    let args = serde_json::json!({"hidden_key": MARKER, "items": [MARKER]});
    let tool_exprs = [
        "size(args.items) == 0",
        "args.items",
        "args.items[0] + 1 == 2",
    ];
    for (expr, cause) in tool_exprs.into_iter().zip(CAUSES) {
        let violation = denied_violation(&run_tool(&cel_step(expr, ""), args.clone()).await);
        assert!(violation.contains(cause), "{expr}: {violation}");
        assert!(!violation.contains(MARKER), "{expr}: {violation}");
        assert!(!violation.contains("hidden_key"), "{expr}: {violation}");
    }
}

/// A `when: { cel }` rule whose `do:` denies when `amount` is over `limit`.
fn cel_when_deny(condition: &str) -> String {
    format!(
        "        - when: {{ cel: '{condition}' }}\n          do: [\"deny('over the limit', \
         'payroll.limit')\"]\n"
    )
}

/// A CEL condition reads what a `cel:` step reads, identity and native `args`
/// included, and its `do:` runs only when it holds.
#[tokio::test]
async fn a_cel_condition_gates_its_do_list() {
    let steps = cel_when_deny("subject.id == \"alice\" && args.amount > 100");

    assert_allowed(&run_tool(&steps, serde_json::json!({"amount": 50})).await);
    let violation = denied_violation(&run_tool(&steps, serde_json::json!({"amount": 500})).await);
    assert!(violation.contains("payroll.limit"), "{violation}");
}

/// `on_error: allow` would otherwise skip or run the `do:` list on a condition
/// that was never decided.
#[tokio::test]
async fn a_cel_condition_error_denies_whatever_on_error_says() {
    let yaml = route_yaml("tool: classify", &cel_when_deny("args.missing > 100")).replace(
        "    - kind: cel\n",
        "    - kind: cel\n      on_error: allow\n",
    );
    assert!(yaml.contains("on_error: allow"), "{yaml}");

    let violation =
        denied_violation(&run_tool_in(&yaml, serde_json::json!({"amount": MARKER})).await);
    assert!(
        violation.contains("`cel` condition could not be evaluated"),
        "{violation}"
    );
    assert!(!violation.contains(MARKER), "{violation}");
}

#[tokio::test]
async fn an_invalid_cel_condition_fails_the_load() {
    let compile = build_manager_with_yaml(&route_yaml(
        "tool: classify",
        &cel_when_deny("args.amount >"),
    ))
    .await
    .err()
    .expect("a condition that does not compile");
    assert!(
        compile.to_string().contains("CEL compile error"),
        "{compile}"
    );

    let no_pdp = route_yaml("tool: classify", &cel_when_deny("true"))
        .replace("global:\n  pdp:\n    - kind: cel\n", "");
    let missing = build_manager_with_yaml(&no_pdp)
        .await
        .err()
        .expect("no decision point evaluates the condition");
    assert!(
        missing
            .to_string()
            .contains("add `- kind: cel` under `global.pdp`"),
        "{missing}"
    );
}

/// The rule denies on a header, and the request carries it under two spellings.
/// Which value a policy saw varied, so each request is sent several times.
#[tokio::test]
async fn a_header_under_two_spellings_denies_the_step() {
    let mgr = build_manager_with_yaml(&route_yaml(
        "llm: gpt-4o",
        &cel_step(
            r#"!("x-env" in http.request_headers) || http.request_headers["x-env"] != "prod""#,
            "",
        ),
    ))
    .await
    .expect("load_config_yaml");
    for (headers, code) in [
        (&[("X-Env", "dev")][..], None),
        (
            &[("X-Env", "dev"), ("x-env", "prod")][..],
            Some("pdp.ambiguous_attribute"),
        ),
        (
            &[("X-Other", "a"), ("x-other", "a")][..],
            Some("pdp.ambiguous_attribute"),
        ),
    ] {
        for _ in 0..8 {
            let mut http = HttpExtension::default();
            for (name, value) in headers {
                http.set_request_header(*name, *value);
            }
            let payload = MessagePayload {
                message: Message::text(Role::User, "prompt"),
            };
            let ext = Extensions {
                http: Some(Arc::new(http)),
                ..llm_ext(None)
            };
            let (result, _bg) = mgr
                .invoke_named::<CmfHook>("cmf.llm_input", payload, ext, None)
                .await;
            assert_eq!(
                result.violation.as_ref().map(|v| v.code.as_str()),
                code,
                "{headers:?}"
            );
            assert_eq!(result.continue_processing, code.is_none(), "{headers:?}");
        }
    }
}
