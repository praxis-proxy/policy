// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! A `match:` entry addresses one content part. Other parts stay as they were.

#![allow(missing_docs, clippy::expect_used, reason = "test code")]

use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use praxis_policy_apl_core::attributes::AttributeBag;
use praxis_policy_apl_core::evaluator::Decision;
use praxis_policy_apl_core::route::StructuredInput;
use praxis_policy_apl_core::step::{PdpCall, PdpDecision, PdpDialect, PdpError, PdpResolver};
use praxis_policy_apl_runtime::{AplOptions, DispatchCache, MemorySessionStore, register_apl};
use praxis_policy_core::cmf::enums::{ResourceType, Role};
use praxis_policy_core::cmf::{
    CmfHook, ContentPart, Message, MessagePayload, Resource, ResourceReference, ToolCall,
    ToolResult,
};
use praxis_policy_core::context::PluginContext;
use praxis_policy_core::engine::PolicyEngine;
use praxis_policy_core::error::{PluginError as CoreError, PluginViolation};
use praxis_policy_core::executor::PipelineResult;
use praxis_policy_core::extensions::{LlmRequestDocument, MetaExtension};
use praxis_policy_core::factory::{PluginFactory, PluginInstance};
use praxis_policy_core::hooks::adapter::TypedHandlerAdapter;
use praxis_policy_core::hooks::payload::Extensions;
use praxis_policy_core::hooks::trait_def::{HookHandler, PluginResult};
use praxis_policy_core::plugin::{Plugin, PluginConfig};
use serde_json::{Value, json};

async fn load(yaml: &str) -> Arc<PolicyEngine> {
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
    mgr.load_config_yaml(yaml).expect("load");
    mgr.initialize().await.expect("initialize");
    mgr
}

async fn load_engine(
    yaml: &str,
    pdps: Vec<Arc<dyn PdpResolver>>,
    factory: Option<(&'static str, Box<dyn PluginFactory>)>,
    empty_baseline: bool,
) -> Arc<PolicyEngine> {
    let mgr = Arc::new(PolicyEngine::default());
    if let Some((kind, factory)) = factory {
        mgr.register_factory(kind, factory);
    }
    register_apl(
        &mgr,
        AplOptions {
            dispatch_cache: Arc::new(DispatchCache::new()),
            session_store: Arc::new(MemorySessionStore::new()),
            pdps,
            pdp_factories: Vec::new(),
            session_store_factories: Vec::new(),
            base_capabilities: empty_baseline.then(std::collections::HashSet::new),
        },
    );
    mgr.load_config_yaml(yaml).expect("load");
    mgr.initialize().await.expect("initialize");
    mgr
}

fn meta(entity_type: &str, entity_name: &str) -> Extensions {
    Extensions {
        meta: Some(Arc::new(MetaExtension {
            entity_type: Some(entity_type.to_owned()),
            entity_name: Some(entity_name.to_owned()),
            ..Default::default()
        })),
        ..Default::default()
    }
}

fn tool_call(id: &str, name: &str, salary: i64) -> ContentPart {
    ContentPart::ToolCall {
        content: ToolCall {
            tool_call_id: id.to_owned(),
            name: name.to_owned(),
            arguments: [("salary".to_owned(), json!(salary))].into(),
            namespace: None,
        },
    }
}

fn tool_call_fields(id: &str, name: &str, fields: &[(&str, Value)]) -> ContentPart {
    ContentPart::ToolCall {
        content: ToolCall {
            tool_call_id: id.to_owned(),
            name: name.to_owned(),
            arguments: fields
                .iter()
                .map(|(key, value)| ((*key).to_owned(), value.clone()))
                .collect(),
            namespace: None,
        },
    }
}

fn tool_result(body: Value) -> ContentPart {
    ContentPart::ToolResult {
        content: ToolResult {
            tool_call_id: "tc_record".to_owned(),
            tool_name: "get_record".to_owned(),
            content: body,
            is_error: false,
        },
    }
}

fn message(role: Role, parts: Vec<ContentPart>) -> MessagePayload {
    MessagePayload {
        message: Message::with_content(role, parts),
    }
}

fn forwarded(result: &PipelineResult) -> &MessagePayload {
    result
        .modified_payload
        .as_ref()
        .expect("the pipeline carries the payload")
        .as_any()
        .downcast_ref::<MessagePayload>()
        .expect("cmf hooks carry MessagePayload")
}

fn salary_of<'a>(payload: &'a MessagePayload, tool: &str) -> Option<&'a Value> {
    argument_of(payload, tool, "salary")
}

fn argument_of<'a>(payload: &'a MessagePayload, tool: &str, field: &str) -> Option<&'a Value> {
    payload.message.content.iter().find_map(|part| match part {
        ContentPart::ToolCall { content } if content.name == tool => content.arguments.get(field),
        _ => None,
    })
}

fn text_of(payload: &MessagePayload, thinking: bool) -> Option<&str> {
    payload.message.content.iter().find_map(|part| match part {
        ContentPart::Text { text } if !thinking => Some(text.as_str()),
        ContentPart::Thinking { text } if thinking => Some(text.as_str()),
        _ => None,
    })
}

fn resource_ref(id: &str, uri: &str, name: &str, selector: &str) -> ContentPart {
    ContentPart::ResourceRef {
        content: ResourceReference {
            resource_request_id: id.to_owned(),
            uri: uri.to_owned(),
            name: Some(name.to_owned()),
            resource_type: ResourceType::Uri,
            range_start: None,
            range_end: None,
            selector: Some(selector.to_owned()),
        },
    }
}

fn resource_body(uri: &str, body: &str) -> ContentPart {
    ContentPart::Resource {
        content: Resource {
            resource_request_id: "rr_body".to_owned(),
            uri: uri.to_owned(),
            content: Some(body.to_owned()),
            mime_type: Some("text/plain".to_owned()),
            resource_type: ResourceType::Uri,
            ..Resource::default()
        },
    }
}

fn selector_of<'a>(payload: &'a MessagePayload, name: &str) -> Option<&'a str> {
    payload.message.content.iter().find_map(|part| match part {
        ContentPart::ResourceRef { content } if content.name.as_deref() == Some(name) => {
            content.selector.as_deref()
        },
        _ => None,
    })
}

fn result_field<'a>(payload: &'a MessagePayload, field: &str) -> Option<&'a Value> {
    payload.message.content.iter().find_map(|part| match part {
        ContentPart::ToolResult { content } => content.content.get(field),
        _ => None,
    })
}

#[tokio::test]
async fn a_match_redacts_one_tool_call_and_leaves_the_other() {
    let mgr = load(
        r#"
engine_settings:
  dispatch: policy
routes:
  - llm: "*"
    match:
      - kind: tool_call
        name: get_comp*
        authorization:
          post_invocation:
            - when: "!role.hr"
              do: "args.salary | redact"
"#,
    )
    .await;

    let payload = message(
        Role::Assistant,
        vec![
            tool_call("tc_dir", "get_directory", 1),
            tool_call("tc_pay", "get_compensation", 2),
        ],
    );
    let (result, _bg) = mgr
        .invoke_named::<CmfHook>("cmf.llm_output", payload, meta("llm", "chat"), None)
        .await;

    assert!(result.continue_processing, "{:?}", result.violation);
    let out = forwarded(&result);
    assert_eq!(
        salary_of(out, "get_directory"),
        Some(&json!(1)),
        "salary_of(out, \"get_directory\") should match"
    );
    assert_eq!(
        salary_of(out, "get_compensation"),
        Some(&json!("[REDACTED]")),
        "salary_of(out, \"get_compensation\") should match"
    );
}

#[tokio::test]
async fn a_text_match_leaves_the_thinking_part() {
    let mgr = load(
        r#"
engine_settings:
  dispatch: policy
routes:
  - llm: "*"
    match:
      - kind: text
        result:
          text: redact
"#,
    )
    .await;

    let payload = message(
        Role::Assistant,
        vec![
            ContentPart::Thinking {
                text: "secret thought".to_owned(),
            },
            ContentPart::Text {
                text: "secret answer".to_owned(),
            },
        ],
    );
    let (result, _bg) = mgr
        .invoke_named::<CmfHook>("cmf.llm_output", payload, meta("llm", "chat"), None)
        .await;

    assert!(result.continue_processing, "{:?}", result.violation);
    let out = forwarded(&result);
    assert_eq!(
        text_of(out, true),
        Some("secret thought"),
        "text_of(out, true) should match"
    );
    assert_eq!(
        text_of(out, false),
        Some("[REDACTED]"),
        "text_of(out, false) should match"
    );
}

#[tokio::test]
async fn a_match_sees_the_route_redaction() {
    let mgr = load(
        "
engine_settings:
  dispatch: policy
routes:
  - tool: get_record
    result:
      ssn: redact
    match:
      - kind: tool_result
        result:
          name: redact
",
    )
    .await;

    let payload = message(
        Role::Tool,
        vec![tool_result(json!({"ssn": "123-45-6789", "name": "Ada"}))],
    );
    let (result, _bg) = mgr
        .invoke_named::<CmfHook>(
            "cmf.tool_post_invoke",
            payload,
            meta("tool", "get_record"),
            None,
        )
        .await;

    assert!(result.continue_processing, "{:?}", result.violation);
    let out = forwarded(&result);
    assert_eq!(
        result_field(out, "ssn"),
        Some(&json!("[REDACTED]")),
        "result_field(out, \"ssn\") should match"
    );
    assert_eq!(
        result_field(out, "name"),
        Some(&json!("[REDACTED]")),
        "result_field(out, \"name\") should match"
    );
}

#[tokio::test]
async fn a_match_deny_runs_before_route_authorization() {
    let mgr = load(
        r#"
engine_settings:
  dispatch: policy
routes:
  - tool: get_record
    authorization:
      post_invocation:
        - when: "!role.hr"
          do: "result.ssn | redact"
    match:
      - kind: tool_result
        authorization:
          post_invocation:
            - deny
"#,
    )
    .await;

    let payload = message(
        Role::Tool,
        vec![tool_result(json!({"ssn": "123-45-6789", "name": "Ada"}))],
    );
    let (result, _bg) = mgr
        .invoke_named::<CmfHook>(
            "cmf.tool_post_invoke",
            payload,
            meta("tool", "get_record"),
            None,
        )
        .await;

    assert!(!result.continue_processing, "the message is denied");
    if let Some(out) = result
        .modified_payload
        .as_ref()
        .and_then(|payload| payload.as_any().downcast_ref::<MessagePayload>())
    {
        assert_eq!(
            result_field(out, "ssn"),
            Some(&json!("123-45-6789")),
            "result_field(out, \"ssn\") should match"
        );
    }
}

#[tokio::test]
async fn a_route_without_match_still_redacts_args() {
    let mgr = load(
        "
engine_settings:
  dispatch: policy
routes:
  - tool: get_weather
    args:
      city: redact
",
    )
    .await;

    let payload = message(
        Role::User,
        vec![ContentPart::ToolCall {
            content: ToolCall {
                tool_call_id: "tc_001".to_owned(),
                name: "get_weather".to_owned(),
                arguments: [("city".to_owned(), json!("London"))].into(),
                namespace: None,
            },
        }],
    );
    let (result, _bg) = mgr
        .invoke_named::<CmfHook>(
            "cmf.tool_pre_invoke",
            payload,
            meta("tool", "get_weather"),
            None,
        )
        .await;

    assert!(result.continue_processing, "{:?}", result.violation);
    let out = forwarded(&result);
    let city = out.message.content.iter().find_map(|part| match part {
        ContentPart::ToolCall { content } => content.arguments.get("city"),
        _ => None,
    });
    assert_eq!(city, Some(&json!("[REDACTED]")), "city should match");
}

#[tokio::test]
async fn a_resource_ref_match_redacts_args_on_post() {
    let mgr = load(
        "
engine_settings:
  dispatch: policy
routes:
  - resource: hr://employees/*
    match:
      - kind: resource_ref
        name: secret-ref
        args:
          selector: redact
",
    )
    .await;

    let payload = message(
        Role::User,
        vec![
            resource_ref(
                "rr_secret",
                "hr://employees/secret",
                "secret-ref",
                "secret.path",
            ),
            resource_ref(
                "rr_public",
                "hr://employees/public",
                "public-ref",
                "public.path",
            ),
            resource_body("hr://employees/secret", "payroll"),
        ],
    );
    let (result, _bg) = mgr
        .invoke_named::<CmfHook>(
            "cmf.resource_post_fetch",
            payload,
            meta("resource", "hr://employees/secret"),
            None,
        )
        .await;

    assert!(result.continue_processing, "{:?}", result.violation);
    let out = forwarded(&result);
    assert_eq!(
        selector_of(out, "secret-ref"),
        Some("[REDACTED]"),
        "selector_of(out, \"secret-ref\") should match"
    );
    assert_eq!(
        selector_of(out, "public-ref"),
        Some("public.path"),
        "selector_of(out, \"public-ref\") should match"
    );
    let body = out.message.content.iter().find_map(|part| match part {
        ContentPart::Resource { content } => content.content.as_deref(),
        _ => None,
    });
    assert_eq!(body, Some("payroll"), "body should match");
}

#[tokio::test]
async fn a_later_match_still_selects_the_name_an_earlier_match_redacted() {
    let mgr = load(
        "
engine_settings:
  dispatch: policy
routes:
  - resource: hr://employees/*
    match:
      - kind: resource_ref
        name: secret-ref
        args:
          name: redact
      - kind: resource_ref
        name: secret-ref
        authorization:
          post_invocation:
            - when: \"exists(args.uri)\"
              do: deny
",
    )
    .await;

    let payload = message(
        Role::User,
        vec![resource_ref(
            "rr_secret",
            "hr://employees/secret",
            "secret-ref",
            "secret.path",
        )],
    );
    let (result, _bg) = mgr
        .invoke_named::<CmfHook>(
            "cmf.resource_post_fetch",
            payload,
            meta("resource", "hr://employees/secret"),
            None,
        )
        .await;

    assert!(!result.continue_processing, "{:?}", result.violation);
    assert!(
        violation_code(&result).contains("match[1]"),
        "the second entry still selects the original name: {}",
        violation_code(&result)
    );
}

#[tokio::test]
async fn a_tool_call_pdp_sees_that_call_and_a_text_pdp_sees_no_args() {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let recorder: Arc<dyn PdpResolver> = Arc::new(StructuredRecorder {
        seen: Arc::clone(&seen),
    });
    let mgr = load_engine(
        r#"
engine_settings:
  dispatch: policy
routes:
  - llm: "*"
    match:
      - kind: tool_call
        name: get_compensation
        authorization:
          post_invocation:
            - cel:
                expr: "true"
      - kind: text
        authorization:
          post_invocation:
            - cel:
                expr: "true"
"#,
        vec![recorder],
        None,
        true,
    )
    .await;

    let document = LlmRequestDocument::new(json!({
        "model": "gpt-4o",
        "tools": [{"type": "function", "name": "search"}],
    }));
    let mut extensions = meta("llm", "chat");
    extensions.llm_request = Some(document.clone());
    let payload = message(
        Role::Assistant,
        vec![
            ContentPart::Text {
                text: "hello".to_owned(),
            },
            tool_call_fields(
                "tc_dir",
                "get_directory",
                &[("salary", json!(1)), ("city", json!("London"))],
            ),
            tool_call("tc_pay", "get_compensation", 2),
        ],
    );
    let (result, _bg) = mgr
        .invoke_named::<CmfHook>("cmf.llm_output", payload, extensions, None)
        .await;

    assert!(result.continue_processing, "{:?}", result.violation);
    let recorded = seen.lock().expect("recorder").clone();
    assert_eq!(recorded.len(), 2, "recorded.len() should match");
    let call_args = recorded
        .first()
        .expect("a tool call was recorded")
        .args()
        .expect("the tool call has arguments");
    assert_eq!(
        call_args.get("salary"),
        Some(&json!(2)),
        "the tool call salary should match"
    );
    assert!(
        call_args.get("city").is_none(),
        "the text part has no city argument"
    );
    assert!(
        recorded.get(1).and_then(StructuredInput::args).is_none(),
        "the text part has no arguments"
    );
    let request = recorded
        .first()
        .expect("a tool call was recorded")
        .llm_request()
        .expect("the tool call keeps the request");
    let text_request = recorded
        .get(1)
        .expect("a text part was recorded")
        .llm_request()
        .expect("the text part keeps the request");
    assert!(
        Arc::ptr_eq(request, text_request),
        "the two values should be the same allocation"
    );
    assert!(
        Arc::ptr_eq(request, document.body_shared().expect("body")),
        "the two values should be the same allocation"
    );
}

#[tokio::test]
async fn a_text_plugin_does_not_rewrite_thinking_or_a_sibling_tool_call() {
    let mgr = plugin_engine(
        "toucher",
        r#"
engine_settings:
  dispatch: policy
plugins:
  - name: toucher
    kind: part-plugin
    hooks: [cmf.llm_output]
routes:
  - llm: "*"
    match:
      - kind: text
        authorization:
          post_invocation:
            - run(toucher)
"#,
    )
    .await;

    let (result, _bg) = mgr
        .invoke_named::<CmfHook>(
            "cmf.llm_output",
            mixed_assistant_message(),
            meta("llm", "chat"),
            None,
        )
        .await;

    assert!(result.continue_processing, "{:?}", result.violation);
    assert_isolated_touch(forwarded(&result));
}

#[tokio::test]
async fn a_text_field_plugin_does_not_rewrite_thinking_or_a_sibling_tool_call() {
    let mgr = plugin_engine(
        "toucher",
        r#"
engine_settings:
  dispatch: policy
plugins:
  - name: toucher
    kind: part-plugin
    hooks: [cmf.llm_output]
routes:
  - llm: "*"
    match:
      - kind: text
        result:
          text: "run(toucher)"
"#,
    )
    .await;

    let (result, _bg) = mgr
        .invoke_named::<CmfHook>(
            "cmf.llm_output",
            mixed_assistant_message(),
            meta("llm", "chat"),
            None,
        )
        .await;

    assert!(result.continue_processing, "{:?}", result.violation);
    assert_isolated_touch(forwarded(&result));
}

#[tokio::test]
async fn a_plugin_that_returns_two_parts_is_envelope_replaced() {
    assert_plugin_envelope(
        "duplicator",
        r#"
engine_settings:
  dispatch: policy
plugins:
  - name: duplicator
    kind: part-plugin
    hooks: [cmf.llm_output]
routes:
  - llm: "*"
    match:
      - kind: text
        authorization:
          post_invocation:
            - run(duplicator)
"#,
    )
    .await;
}

#[tokio::test]
async fn a_plugin_that_changes_kind_is_envelope_replaced() {
    assert_plugin_envelope(
        "retyper",
        r#"
engine_settings:
  dispatch: policy
plugins:
  - name: retyper
    kind: part-plugin
    hooks: [cmf.llm_output]
routes:
  - llm: "*"
    match:
      - kind: text
        authorization:
          post_invocation:
            - run(retyper)
"#,
    )
    .await;
}

#[tokio::test]
async fn a_part_bag_does_not_keep_a_sibling_tool_call() {
    let mgr = load(
        r#"
engine_settings:
  dispatch: policy
routes:
  - tool: get_compensation
    match:
      - kind: tool_call
        name: get_compensation
        authorization:
          pre_invocation:
            - when: 'view.kind == "tool_call" & view.name == "get_compensation" & view.index == 1 & view.role == "assistant" & view.action == "execute" & !exists(args.bonus)'
              do: "args.salary | redact"
"#,
    )
    .await;

    let payload = message(
        Role::Assistant,
        vec![
            tool_call_fields(
                "tc_dir",
                "get_directory",
                &[("salary", json!(1)), ("bonus", json!(9))],
            ),
            tool_call("tc_pay", "get_compensation", 2),
        ],
    );
    let (result, _bg) = mgr
        .invoke_named::<CmfHook>(
            "cmf.tool_pre_invoke",
            payload,
            meta("tool", "get_compensation"),
            None,
        )
        .await;

    assert!(result.continue_processing, "{:?}", result.violation);
    let out = forwarded(&result);
    assert_eq!(
        salary_of(out, "get_directory"),
        Some(&json!(1)),
        "salary_of(out, \"get_directory\") should match"
    );
    assert_eq!(
        argument_of(out, "get_directory", "bonus"),
        Some(&json!(9)),
        "argument_of(out, \"get_directory\", \"bonus\") should match"
    );
    assert_eq!(
        salary_of(out, "get_compensation"),
        Some(&json!("[REDACTED]")),
        "salary_of(out, \"get_compensation\") should match"
    );
}

#[tokio::test]
async fn a_text_part_does_not_see_a_sibling_tool_call() {
    let mgr = load(
        r#"
engine_settings:
  dispatch: policy
routes:
  - llm: "*"
    match:
      - kind: text
        authorization:
          post_invocation:
            - when: 'view.kind == "text" & view.role == "assistant" & view.action == "generate" & view.index == 1 & !exists(args.salary)'
              do: "result.text | redact"
"#,
    )
    .await;

    let payload = message(
        Role::Assistant,
        vec![
            tool_call("tc_pay", "get_compensation", 2),
            ContentPart::Text {
                text: "hello".to_owned(),
            },
        ],
    );
    let (result, _bg) = mgr
        .invoke_named::<CmfHook>("cmf.llm_output", payload, meta("llm", "chat"), None)
        .await;

    assert!(result.continue_processing, "{:?}", result.violation);
    let out = forwarded(&result);
    assert_eq!(
        text_of(out, false),
        Some("[REDACTED]"),
        "text_of(out, false) should match"
    );
    assert_eq!(
        salary_of(out, "get_compensation"),
        Some(&json!(2)),
        "salary_of(out, \"get_compensation\") should match"
    );
}

#[tokio::test]
async fn a_later_match_sees_the_redacted_value() {
    let mgr = load(
        r#"
engine_settings:
  dispatch: policy
routes:
  - llm: "*"
    match:
      - kind: tool_call
        name: get_compensation
        args:
          salary: redact
      - kind: tool_call
        name: get_compensation
        authorization:
          post_invocation:
            - when: 'args.salary == "[REDACTED]"'
              do: deny
"#,
    )
    .await;

    let (result, _bg) = mgr
        .invoke_named::<CmfHook>(
            "cmf.llm_output",
            compensation_and_directory(),
            meta("llm", "chat"),
            None,
        )
        .await;

    assert!(!result.continue_processing, "the message is denied");
    assert_eq!(
        violation_code(&result),
        "routes.llm:*.match[1].post_invocation[0]",
        "violation_code(&result) should match"
    );
}

#[tokio::test]
async fn a_route_authorization_sees_the_match_redaction() {
    let mgr = load(
        r#"
engine_settings:
  dispatch: policy
routes:
  - llm: "*"
    authorization:
      post_invocation:
        - when: 'args.salary == "[REDACTED]"'
          do: deny
    match:
      - kind: tool_call
        name: get_compensation
        args:
          salary: redact
"#,
    )
    .await;

    let (result, _bg) = mgr
        .invoke_named::<CmfHook>(
            "cmf.llm_output",
            compensation_and_directory(),
            meta("llm", "chat"),
            None,
        )
        .await;

    assert!(!result.continue_processing, "the message is denied");
    assert_eq!(
        violation_code(&result),
        "routes.llm:*.post_invocation[0]",
        "violation_code(&result) should match"
    );
}

#[tokio::test]
async fn a_global_match_runs_before_the_route_match() {
    let mgr = load(
        r#"
engine_settings:
  dispatch: policy
global:
  match:
    - kind: text
      result:
        text: redact
routes:
  - llm: "*"
    match:
      - kind: text
        authorization:
          post_invocation:
            - when: 'result.text == "[REDACTED]"'
              do: deny
"#,
    )
    .await;

    let payload = message(
        Role::Assistant,
        vec![ContentPart::Text {
            text: "hello".to_owned(),
        }],
    );
    let (result, _bg) = mgr
        .invoke_named::<CmfHook>("cmf.llm_output", payload, meta("llm", "chat"), None)
        .await;

    assert!(!result.continue_processing, "the message is denied");
    assert_eq!(
        violation_code(&result),
        "routes.llm:*.match[0].post_invocation[0]",
        "violation_code(&result) should match"
    );
}

fn compensation_and_directory() -> MessagePayload {
    message(
        Role::Assistant,
        vec![
            tool_call_fields(
                "tc_pay",
                "get_compensation",
                &[("salary", json!(100)), ("bonus", json!(5))],
            ),
            tool_call("tc_dir", "get_directory", 1),
        ],
    )
}

#[tokio::test]
async fn a_match_allow_does_not_skip_route_authorization() {
    let mgr = load(
        r#"
engine_settings:
  dispatch: policy
routes:
  - tool: get_record
    match:
      - kind: tool_result
        authorization:
          post_invocation:
            - allow
    authorization:
      post_invocation:
        - when: "!role.hr"
          do: "result.name | redact"
"#,
    )
    .await;

    let payload = message(
        Role::Tool,
        vec![tool_result(json!({"ssn": "123-45-6789", "name": "Ada"}))],
    );
    let (result, _bg) = mgr
        .invoke_named::<CmfHook>(
            "cmf.tool_post_invoke",
            payload,
            meta("tool", "get_record"),
            None,
        )
        .await;

    assert!(result.continue_processing, "{:?}", result.violation);
    assert_eq!(
        result_field(forwarded(&result), "name"),
        Some(&json!("[REDACTED]")),
        "result_field(forwarded(&result), \"name\") should match"
    );
    assert_eq!(
        result_field(forwarded(&result), "ssn"),
        Some(&json!("123-45-6789")),
        "result_field(forwarded(&result), \"ssn\") should match"
    );
}

#[tokio::test]
async fn a_match_allow_does_not_override_a_route_deny() {
    let mgr = load(
        "
engine_settings:
  dispatch: policy
routes:
  - tool: get_record
    match:
      - kind: tool_result
        authorization:
          post_invocation:
            - allow
    authorization:
      post_invocation:
        - deny
",
    )
    .await;

    let payload = message(Role::Tool, vec![tool_result(json!({"name": "Ada"}))]);
    let (result, _bg) = mgr
        .invoke_named::<CmfHook>(
            "cmf.tool_post_invoke",
            payload,
            meta("tool", "get_record"),
            None,
        )
        .await;

    assert!(!result.continue_processing, "the message is denied");
    assert_eq!(
        violation_code(&result),
        "routes.tool:get_record.post_invocation[0]",
        "violation_code(&result) should match"
    );
}

#[tokio::test]
async fn a_match_deny_does_not_run_route_authorization() {
    let mgr = plugin_engine(
        "marker",
        "
engine_settings:
  dispatch: policy
plugins:
  - name: marker
    kind: part-plugin
    hooks: [cmf.tool_post_invoke]
routes:
  - tool: get_record
    match:
      - kind: tool_result
        authorization:
          post_invocation:
            - deny
    authorization:
      post_invocation:
        - run(marker)
",
    )
    .await;

    let payload = message(Role::Tool, vec![tool_result(json!({"name": "Ada"}))]);
    let (result, _bg) = mgr
        .invoke_named::<CmfHook>(
            "cmf.tool_post_invoke",
            payload,
            meta("tool", "get_record"),
            None,
        )
        .await;

    assert!(!result.continue_processing, "the message is denied");
    assert_eq!(
        violation_code(&result),
        "routes.tool:get_record.match[0].post_invocation[0]",
        "violation_code(&result) should match"
    );
}

fn mixed_assistant_message() -> MessagePayload {
    message(
        Role::Assistant,
        vec![
            ContentPart::Thinking {
                text: "secret thought".to_owned(),
            },
            ContentPart::Text {
                text: "hello".to_owned(),
            },
            tool_call("tc_pay", "get_compensation", 2),
        ],
    )
}

fn assert_isolated_touch(payload: &MessagePayload) {
    assert_eq!(
        text_of(payload, true),
        Some("secret thought"),
        "text_of(payload, true) should match"
    );
    assert_eq!(
        text_of(payload, false),
        Some("TOUCHED"),
        "text_of(payload, false) should match"
    );
    assert_eq!(
        salary_of(payload, "get_compensation"),
        Some(&json!(2)),
        "salary_of(payload, \"get_compensation\") should match"
    );
}

fn violation_code(result: &PipelineResult) -> &str {
    &result.violation.as_ref().expect("denied").code
}

async fn plugin_engine(name: &str, yaml: &str) -> Arc<PolicyEngine> {
    load_engine(
        yaml,
        Vec::new(),
        Some(("part-plugin", part_factory(name))),
        false,
    )
    .await
}

async fn assert_plugin_envelope(name: &str, yaml: &str) {
    let mgr = plugin_engine(name, yaml).await;
    let (result, _bg) = mgr
        .invoke_named::<CmfHook>(
            "cmf.llm_output",
            mixed_assistant_message(),
            meta("llm", "chat"),
            None,
        )
        .await;
    assert!(!result.continue_processing, "the message is denied");
    assert_eq!(
        violation_code(&result),
        "policy.envelope_replaced",
        "violation_code(&result) should match"
    );
    if let Some(out) = result
        .modified_payload
        .as_ref()
        .and_then(|payload| payload.as_any().downcast_ref::<MessagePayload>())
    {
        assert_eq!(
            text_of(out, true),
            Some("secret thought"),
            "text_of(out, true) should match"
        );
        assert_eq!(
            text_of(out, false),
            Some("hello"),
            "text_of(out, false) should match"
        );
        assert_eq!(
            salary_of(out, "get_compensation"),
            Some(&json!(2)),
            "salary_of(out, \"get_compensation\") should match"
        );
    }
}

fn part_factory(name: &str) -> Box<dyn PluginFactory> {
    let mode = match name {
        "duplicator" => PartMode::Duplicate,
        "retyper" => PartMode::Retype,
        "marker" => PartMode::Marker,
        _ => PartMode::Touch,
    };
    Box::new(PartFactory { mode })
}

#[derive(Clone, Copy)]
enum PartMode {
    Touch,
    Duplicate,
    Retype,
    Marker,
}

struct PartFactory {
    mode: PartMode,
}

impl PluginFactory for PartFactory {
    fn create(&self, config: &PluginConfig) -> Result<PluginInstance, Box<CoreError>> {
        let hook: &'static str = if config.name == "marker" {
            "cmf.tool_post_invoke"
        } else {
            "cmf.llm_output"
        };
        let plugin = Arc::new(PartPlugin {
            cfg: config.clone(),
            mode: self.mode,
        });
        Ok(PluginInstance {
            plugin: plugin.clone(),
            handlers: vec![(
                hook,
                Arc::new(TypedHandlerAdapter::<CmfHook, _>::new(plugin)),
            )],
        })
    }
}

struct PartPlugin {
    cfg: PluginConfig,
    mode: PartMode,
}

#[async_trait]
impl Plugin for PartPlugin {
    fn config(&self) -> &PluginConfig {
        &self.cfg
    }
}

impl HookHandler<CmfHook> for PartPlugin {
    async fn handle(
        &self,
        payload: &MessagePayload,
        _extensions: &Extensions,
        _ctx: &mut PluginContext,
    ) -> PluginResult<MessagePayload> {
        if matches!(self.mode, PartMode::Marker) {
            return PluginResult::deny(PluginViolation::new("fixture.dispatched", "dispatched"));
        }
        let mut message = payload.message.clone();
        match self.mode {
            PartMode::Touch => {
                for part in &mut message.content {
                    match part {
                        ContentPart::Text { text } | ContentPart::Thinking { text } => {
                            *text = "TOUCHED".to_owned();
                        },
                        ContentPart::ToolCall { content } => {
                            content
                                .arguments
                                .insert("salary".to_owned(), json!("TOUCHED"));
                        },
                        _ => {},
                    }
                }
            },
            PartMode::Duplicate => {
                if let Some(part) = message.content.first().cloned() {
                    message.content.push(part);
                }
            },
            PartMode::Retype => {
                if let Some(ContentPart::Text { text }) = message.content.first() {
                    let text = text.clone();
                    if let Some(slot) = message.content.get_mut(0) {
                        *slot = ContentPart::Thinking { text };
                    }
                }
            },
            PartMode::Marker => {},
        }
        PluginResult::modify_payload(MessagePayload { message })
    }
}

struct StructuredRecorder {
    seen: Arc<Mutex<Vec<StructuredInput>>>,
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
        return Err(PdpError::Dispatch(
            "the match path must call evaluate_structured".to_owned(),
        ));
    }

    async fn evaluate_structured(
        &self,
        _call: &PdpCall,
        _bag: &AttributeBag,
        input: &StructuredInput,
    ) -> Result<PdpDecision, PdpError> {
        self.seen.lock().expect("recorder").push(input.clone());
        Ok(PdpDecision {
            cacheable: true,
            decision: Decision::Allow,
            diagnostics: Vec::new(),
        })
    }
}
