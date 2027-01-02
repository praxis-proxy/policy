// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

// A route and its policy are chosen for the tool, prompt or resource that a
// request names. A plugin that may change the message must not make the
// request name another one. These cases run every edit in both dispatch modes
// and under both modes that may change a payload, with no field rule, since a
// field rule already denies such a message.

#![allow(
    missing_docs,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unwrap_used,
    reason = "test code"
)]

use std::sync::Arc;

use async_trait::async_trait;

use praxis_policy_core::cmf::enums::{ResourceType, Role};
use praxis_policy_core::cmf::{
    CmfHook, ContentPart, Message, MessagePayload, PromptRequest, PromptResult, Resource,
    ResourceReference, ToolCall, ToolResult,
};
use praxis_policy_core::context::PluginContext;
use praxis_policy_core::engine::PolicyEngine;
use praxis_policy_core::error::PluginError;
use praxis_policy_core::executor::PipelineResult;
use praxis_policy_core::extensions::MetaExtension;
use praxis_policy_core::factory::{PluginFactory, PluginInstance};
use praxis_policy_core::hooks::adapter::TypedHandlerAdapter;
use praxis_policy_core::hooks::payload::Extensions;
use praxis_policy_core::hooks::trait_def::{HookHandler, PluginResult};
use praxis_policy_core::plugin::{Plugin, PluginConfig};

use praxis_policy_apl_runtime::{AplOptions, register_apl};

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[tokio::test]
async fn a_tool_call_that_names_another_tool_is_denied() {
    let cases: &[Case] = &[
        ("the name", |m| call_mut(m).name = "delete".to_owned()),
        ("the namespace", |m| {
            call_mut(m).namespace = Some("other".to_owned());
        }),
        ("the ID", |m| call_mut(m).tool_call_id = "tc_2".to_owned()),
        ("the name and the ID", |m| {
            let call = call_mut(m);
            call.name = "delete".to_owned();
            call.tool_call_id = "tc_2".to_owned();
        }),
    ];
    assert_all_denied(&allowed(TOOL_PRE, vec![tool_call()], cases).await);
}

#[tokio::test]
async fn a_prompt_request_that_names_another_prompt_is_denied() {
    let cases: &[Case] = &[
        ("the name", |m| {
            prompt_request_mut(m).name = "other".to_owned();
        }),
        ("the server", |m| {
            prompt_request_mut(m).server_id = Some("other".to_owned());
        }),
        ("the ID", |m| {
            prompt_request_mut(m).prompt_request_id = "pr_2".to_owned();
        }),
    ];
    assert_all_denied(&allowed(PROMPT_PRE, vec![prompt_request()], cases).await);
}

#[tokio::test]
async fn a_resource_reference_to_another_resource_is_denied() {
    let cases: &[Case] = &[
        ("the URI", |m| {
            reference_mut(m).uri = "hr://employees/43".to_owned();
        }),
        ("the ID", |m| {
            reference_mut(m).resource_request_id = "rr_2".to_owned();
        }),
    ];
    assert_all_denied(&allowed(RESOURCE_PRE, vec![reference()], cases).await);
}

#[tokio::test]
async fn a_tool_result_for_another_call_is_denied() {
    let cases: &[Case] = &[
        ("the call ID", |m| {
            tool_result_mut(m).tool_call_id = "tc_2".to_owned();
        }),
        ("the tool name", |m| {
            tool_result_mut(m).tool_name = "delete".to_owned();
        }),
    ];
    assert_all_denied(&allowed(TOOL_POST, vec![tool_result()], cases).await);
}

#[tokio::test]
async fn a_prompt_result_for_another_request_is_denied() {
    let cases: &[Case] = &[
        ("the request ID", |m| {
            prompt_result_mut(m).prompt_request_id = "pr_2".to_owned();
        }),
        ("the prompt name", |m| {
            prompt_result_mut(m).prompt_name = "other".to_owned();
        }),
    ];
    assert_all_denied(&allowed(PROMPT_POST, vec![prompt_result()], cases).await);
}

#[tokio::test]
async fn a_resource_for_another_request_is_denied() {
    let cases: &[Case] = &[
        ("the URI", |m| {
            resource_mut(m).uri = "hr://employees/43".to_owned();
        }),
        ("the request ID", |m| {
            resource_mut(m).resource_request_id = "rr_2".to_owned();
        }),
    ];
    assert_all_denied(&allowed(RESOURCE_POST, vec![resource()], cases).await);
}

#[tokio::test]
async fn a_request_part_turned_into_another_kind_is_denied() {
    let cases: [(Hook, ContentPart, Case); 6] = [
        (
            PROMPT_PRE,
            prompt_request(),
            ("a tool call", |m| m.content[0] = tool_call()),
        ),
        (
            TOOL_PRE,
            tool_call(),
            ("a prompt request", |m| m.content[0] = prompt_request()),
        ),
        (
            RESOURCE_PRE,
            reference(),
            ("a tool call", |m| m.content[0] = tool_call()),
        ),
        (
            TOOL_POST,
            tool_result(),
            ("text", |m| m.content[0] = text("done")),
        ),
        (
            PROMPT_POST,
            prompt_result(),
            ("a tool result", |m| m.content[0] = tool_result()),
        ),
        (
            RESOURCE_POST,
            resource(),
            ("a reference", |m| m.content[0] = reference()),
        ),
    ];
    let mut failures = Vec::new();
    for (hook, part, case) in cases {
        failures.extend(allowed(hook, vec![part], &[case]).await);
    }
    assert_all_denied(&failures);
}

#[tokio::test]
async fn a_removed_request_part_is_denied() {
    let mut failures = Vec::new();
    let removed: &[Case] = &[("removed", |m| {
        m.content
            .retain(|part| matches!(part, ContentPart::Text { .. }));
    })];
    for (hook, part) in [
        (TOOL_PRE, tool_call()),
        (PROMPT_PRE, prompt_request()),
        (RESOURCE_PRE, reference()),
        (TOOL_POST, tool_result()),
        (PROMPT_POST, prompt_result()),
        (RESOURCE_POST, resource()),
    ] {
        failures.extend(allowed(hook, vec![text("note"), part], removed).await);
    }
    assert_all_denied(&failures);
}

#[tokio::test]
async fn a_request_part_that_a_copy_makes_ambiguous_is_denied() {
    let mut failures = Vec::new();
    let copied: &[Case] = &[("copied", |m| {
        let copy = m.content[0].clone();
        m.content.push(copy);
    })];
    for (hook, part) in [
        (TOOL_PRE, tool_call()),
        (PROMPT_PRE, prompt_request()),
        (RESOURCE_PRE, reference()),
        (TOOL_POST, tool_result()),
        (PROMPT_POST, prompt_result()),
        (RESOURCE_POST, resource()),
    ] {
        failures.extend(allowed(hook, vec![part], copied).await);
    }
    let another: &[Case] = &[("another request at its URI", |m| {
        let mut copy = resource();
        if let ContentPart::Resource { content } = &mut copy {
            content.resource_request_id = "rr_2".to_owned();
        }
        m.content.push(copy);
    })];
    failures.extend(allowed(RESOURCE_POST, vec![resource()], another).await);
    assert_all_denied(&failures);
}

#[tokio::test]
async fn of_parts_alike_from_the_start_the_first_must_keep_its_name() {
    let renamed: &[Case] = &[("the first of two", |m| {
        tool_result_mut(m).tool_name = "delete".to_owned();
    })];
    assert_all_denied(&allowed(TOOL_POST, vec![tool_result(), tool_result()], renamed).await);
}

#[tokio::test]
async fn a_part_that_stands_in_may_give_way_only_to_the_preferred_kind() {
    let renamed: &[Case] = &[("the prompt it names", |m| {
        prompt_request_mut(m).name = "other".to_owned();
    })];
    assert_all_denied(&allowed(TOOL_PRE, vec![prompt_request()], renamed).await);
    let turned: &[Case] = &[("a tool call", |m| m.content[0] = tool_call())];
    assert_all_denied(&allowed(PROMPT_PRE, vec![prompt_request()], turned).await);
}

#[tokio::test]
async fn a_part_that_stands_in_gives_way_only_to_one_that_names_the_same() {
    let mut failures = Vec::new();
    let calls: &[Case] = &[
        ("a call to another tool", |m| {
            m.content[0] = call_for_prompt();
            call_mut(m).name = "delete".to_owned();
        }),
        ("a call with another ID", |m| {
            m.content[0] = call_for_prompt();
            call_mut(m).tool_call_id = "tc_2".to_owned();
        }),
        ("a call in another namespace", |m| {
            m.content[0] = call_for_prompt();
            call_mut(m).namespace = None;
        }),
        ("a call to another tool next to it", |m| {
            m.content.push(call_for_prompt());
            call_mut(m).name = "delete".to_owned();
        }),
    ];
    failures.extend(allowed(TOOL_PRE, vec![prompt_request()], calls).await);
    let requests: &[Case] = &[
        ("a request for another prompt", |m| {
            m.content[0] = prompt_for_call();
            prompt_request_mut(m).name = "other".to_owned();
        }),
        ("a request with another ID", |m| {
            m.content[0] = prompt_for_call();
            prompt_request_mut(m).prompt_request_id = "pr_2".to_owned();
        }),
        ("a request from another server", |m| {
            m.content[0] = prompt_for_call();
            prompt_request_mut(m).server_id = Some("other".to_owned());
        }),
    ];
    failures.extend(allowed(PROMPT_PRE, vec![tool_call()], requests).await);
    assert_all_denied(&failures);
}

#[tokio::test]
async fn edits_that_keep_the_request_part_are_allowed() {
    let cases: &[(Hook, Vec<ContentPart>, Case)] = &[
        (
            TOOL_PRE,
            vec![tool_call()],
            ("the arguments", |m| {
                call_mut(m)
                    .arguments
                    .insert("city".to_owned(), serde_json::json!("[REDACTED]"));
            }),
        ),
        (
            TOOL_PRE,
            vec![tool_call(), text("note")],
            ("the order", |m| {
                m.content.reverse();
            }),
        ),
        (
            TOOL_PRE,
            vec![tool_call()],
            ("a call before it", |m| {
                let mut other = tool_call();
                if let ContentPart::ToolCall { content } = &mut other {
                    content.tool_call_id = "tc_0".to_owned();
                    content.name = "lookup".to_owned();
                }
                m.content.insert(0, other);
            }),
        ),
        (
            PROMPT_PRE,
            vec![prompt_request()],
            ("the arguments", |m| {
                prompt_request_mut(m).arguments.clear();
            }),
        ),
        (
            RESOURCE_PRE,
            vec![reference()],
            ("the selector", |m| {
                reference_mut(m).selector = Some("other".to_owned());
            }),
        ),
        (
            TOOL_POST,
            vec![tool_result()],
            ("the content", |m| {
                tool_result_mut(m).content = serde_json::json!("[REDACTED]");
            }),
        ),
        (
            PROMPT_POST,
            vec![prompt_result()],
            ("the content", |m| {
                prompt_result_mut(m).content = Some("[REDACTED]".to_owned());
            }),
        ),
        (
            RESOURCE_POST,
            vec![resource()],
            ("the content", |m| {
                resource_mut(m).content = Some("[REDACTED]".to_owned());
            }),
        ),
        (
            RESOURCE_POST,
            vec![resource(), text("note")],
            ("a text part before it", |m| {
                m.content.insert(0, text("banner"));
            }),
        ),
        (
            TOOL_PRE,
            vec![prompt_request()],
            ("a tool call for the request that stood in", |m| {
                m.content[0] = call_for_prompt();
            }),
        ),
        (
            PROMPT_PRE,
            vec![tool_call()],
            ("a prompt request for the call that stood in", |m| {
                m.content[0] = prompt_for_call();
            }),
        ),
        (
            TOOL_POST,
            vec![tool_result(), tool_result()],
            ("the content of the first of two alike", |m| {
                tool_result_mut(m).content = serde_json::json!("[REDACTED]");
            }),
        ),
        (
            LLM_POST,
            vec![tool_call(), second_call()],
            ("one of its tool calls", |m| {
                m.content.remove(0);
            }),
        ),
    ];
    let mut failures = Vec::new();
    for (hook, parts, (label, edit)) in cases {
        for (dispatch, mode) in setups() {
            let result = run(*hook, dispatch, mode, parts.clone(), *edit).await;
            let mut expected = Message::with_content(Role::User, parts.clone());
            edit(&mut expected);
            let forwarded = forwarded(&result);
            if !result.continue_processing || forwarded != Some(content_of(&expected)) {
                failures.push(format!(
                    "{} {label}, {dispatch:?} {mode}: {:?}",
                    hook.name,
                    result.violation.map(|v| v.code)
                ));
            }
        }
    }
    assert!(
        failures.is_empty(),
        "an edit that keeps the part must reach the host: {failures:#?}"
    );
}

// -----------------------------------------------------------------------------
// Test Utilities
// -----------------------------------------------------------------------------

/// An edit a plugin makes to the message, and what it changes.
type Case = (&'static str, fn(&mut Message));

/// A hook, the entity it serves and the policy phase it runs in.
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
const TOOL_POST: Hook = Hook {
    name: "cmf.tool_post_invoke",
    entity: "tool",
    phase: "post_invocation",
};
const PROMPT_PRE: Hook = Hook {
    name: "cmf.prompt_pre_invoke",
    entity: "prompt",
    phase: "pre_invocation",
};
const PROMPT_POST: Hook = Hook {
    name: "cmf.prompt_post_invoke",
    entity: "prompt",
    phase: "post_invocation",
};
const RESOURCE_PRE: Hook = Hook {
    name: "cmf.resource_pre_fetch",
    entity: "resource",
    phase: "pre_invocation",
};
const RESOURCE_POST: Hook = Hook {
    name: "cmf.resource_post_fetch",
    entity: "resource",
    phase: "post_invocation",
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

fn setups() -> [(Dispatch, &'static str); 4] {
    [
        (Dispatch::Policy, "sequential"),
        (Dispatch::Policy, "transform"),
        (Dispatch::Hooks, "sequential"),
        (Dispatch::Hooks, "transform"),
    ]
}

/// The edits of `cases` that the request survives, in each setup.
async fn allowed(hook: Hook, parts: Vec<ContentPart>, cases: &[Case]) -> Vec<String> {
    let mut failures = Vec::new();
    for (label, edit) in cases {
        for (dispatch, mode) in setups() {
            let result = run(hook, dispatch, mode, parts.clone(), *edit).await;
            let code = result.violation.as_ref().map(|v| v.code.as_str());
            if result.continue_processing
                || code != Some("policy.envelope_replaced")
                || result.modified_payload.is_some()
            {
                failures.push(format!(
                    "{} {label}, {dispatch:?} {mode}: allowed {}, code {code:?}",
                    hook.name, result.continue_processing
                ));
            }
        }
    }
    failures
}

fn assert_all_denied(failures: &[String]) {
    assert!(
        failures.is_empty(),
        "a plugin changed what the request is about: {failures:#?}"
    );
}

async fn run(
    hook: Hook,
    dispatch: Dispatch,
    mode: &str,
    parts: Vec<ContentPart>,
    edit: fn(&mut Message),
) -> PipelineResult {
    let engine = Arc::new(PolicyEngine::default());
    engine.register_factory(
        "editor",
        Box::new(EditorFactory {
            hook: hook.name,
            edit,
        }),
    );
    let plugin = format!(
        "plugins:\n  - name: editor\n    kind: editor\n    hooks: [{}]\n    mode: {mode}\n",
        hook.name
    );
    let yaml = match dispatch {
        Dispatch::Policy => {
            register_apl(&engine, AplOptions::in_process());
            format!(
                "engine_settings:\n  dispatch: policy\n{plugin}routes:\n  - {}: '*'\n    \
                 authorization:\n      {}:\n        - \"run(editor)\"\n",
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
            entity_name: Some(entity_name(hook.entity).to_owned()),
            ..Default::default()
        })),
        ..Default::default()
    };
    let payload = MessagePayload {
        message: Message::with_content(Role::User, parts),
    };
    let (result, _background) = engine
        .invoke_named::<CmfHook>(hook.name, payload, extensions, None)
        .await;
    result
}

fn entity_name(entity: &str) -> &'static str {
    match entity {
        "tool" => "echo",
        "prompt" => "greet",
        "resource" => "hr://employees/42",
        _ => "model",
    }
}

fn forwarded(result: &PipelineResult) -> Option<String> {
    let payload = result.modified_payload.as_ref()?;
    let message = &payload.as_any().downcast_ref::<MessagePayload>()?.message;
    Some(content_of(message))
}

fn content_of(message: &Message) -> String {
    serde_json::to_string(&message.content).expect("parts serialize")
}

fn text(text: &str) -> ContentPart {
    ContentPart::Text {
        text: text.to_owned(),
    }
}

fn tool_call() -> ContentPart {
    ContentPart::ToolCall {
        content: ToolCall {
            tool_call_id: "tc_1".to_owned(),
            name: "echo".to_owned(),
            arguments: [("city".to_owned(), serde_json::json!("London"))].into(),
            namespace: Some("tools".to_owned()),
        },
    }
}

/// A tool call with the ID, name and server of [`prompt_request`].
fn call_for_prompt() -> ContentPart {
    ContentPart::ToolCall {
        content: ToolCall {
            tool_call_id: "pr_1".to_owned(),
            name: "greet".to_owned(),
            arguments: Default::default(),
            namespace: Some("prompts".to_owned()),
        },
    }
}

/// A prompt request with the ID, name and namespace of [`tool_call`].
fn prompt_for_call() -> ContentPart {
    ContentPart::PromptRequest {
        content: PromptRequest {
            prompt_request_id: "tc_1".to_owned(),
            name: "echo".to_owned(),
            arguments: Default::default(),
            server_id: Some("tools".to_owned()),
        },
    }
}

fn second_call() -> ContentPart {
    ContentPart::ToolCall {
        content: ToolCall {
            tool_call_id: "tc_2".to_owned(),
            name: "delete".to_owned(),
            arguments: Default::default(),
            namespace: None,
        },
    }
}

fn prompt_request() -> ContentPart {
    ContentPart::PromptRequest {
        content: PromptRequest {
            prompt_request_id: "pr_1".to_owned(),
            name: "greet".to_owned(),
            arguments: [("who".to_owned(), serde_json::json!("Ada"))].into(),
            server_id: Some("prompts".to_owned()),
        },
    }
}

fn reference() -> ContentPart {
    ContentPart::ResourceRef {
        content: ResourceReference {
            resource_request_id: "rr_1".to_owned(),
            uri: "hr://employees/42".to_owned(),
            name: None,
            resource_type: ResourceType::Uri,
            range_start: None,
            range_end: None,
            selector: None,
        },
    }
}

fn tool_result() -> ContentPart {
    ContentPart::ToolResult {
        content: ToolResult {
            tool_call_id: "tc_1".to_owned(),
            tool_name: "echo".to_owned(),
            content: serde_json::json!("London"),
            is_error: false,
        },
    }
}

fn prompt_result() -> ContentPart {
    ContentPart::PromptResult {
        content: PromptResult {
            prompt_request_id: "pr_1".to_owned(),
            prompt_name: "greet".to_owned(),
            description: None,
            messages: Vec::new(),
            content: Some("Hello, Ada".to_owned()),
            is_error: false,
            error_message: None,
        },
    }
}

fn resource() -> ContentPart {
    ContentPart::Resource {
        content: Resource {
            resource_request_id: "rr_1".to_owned(),
            uri: "hr://employees/42".to_owned(),
            content: Some("SSN 123-45-6789".to_owned()),
            resource_type: ResourceType::Uri,
            ..Resource::default()
        },
    }
}

fn call_mut(message: &mut Message) -> &mut ToolCall {
    message
        .content
        .iter_mut()
        .find_map(|part| match part {
            ContentPart::ToolCall { content } => Some(content),
            _ => None,
        })
        .expect("a tool call")
}

fn prompt_request_mut(message: &mut Message) -> &mut PromptRequest {
    message
        .content
        .iter_mut()
        .find_map(|part| match part {
            ContentPart::PromptRequest { content } => Some(content),
            _ => None,
        })
        .expect("a prompt request")
}

fn reference_mut(message: &mut Message) -> &mut ResourceReference {
    message
        .content
        .iter_mut()
        .find_map(|part| match part {
            ContentPart::ResourceRef { content } => Some(content),
            _ => None,
        })
        .expect("a resource reference")
}

fn tool_result_mut(message: &mut Message) -> &mut ToolResult {
    message
        .content
        .iter_mut()
        .find_map(|part| match part {
            ContentPart::ToolResult { content } => Some(content),
            _ => None,
        })
        .expect("a tool result")
}

fn prompt_result_mut(message: &mut Message) -> &mut PromptResult {
    message
        .content
        .iter_mut()
        .find_map(|part| match part {
            ContentPart::PromptResult { content } => Some(content),
            _ => None,
        })
        .expect("a prompt result")
}

fn resource_mut(message: &mut Message) -> &mut Resource {
    message
        .content
        .iter_mut()
        .find_map(|part| match part {
            ContentPart::Resource { content } => Some(content),
            _ => None,
        })
        .expect("a resource")
}

/// Changes the message with its edit and returns it.
struct Editor {
    cfg: PluginConfig,
    edit: fn(&mut Message),
}

#[async_trait]
impl Plugin for Editor {
    fn config(&self) -> &PluginConfig {
        &self.cfg
    }
}

impl HookHandler<CmfHook> for Editor {
    async fn handle(
        &self,
        payload: &MessagePayload,
        _extensions: &Extensions,
        _ctx: &mut PluginContext,
    ) -> PluginResult<MessagePayload> {
        let mut modified = payload.clone();
        (self.edit)(&mut modified.message);
        PluginResult::modify_payload(modified)
    }
}

struct EditorFactory {
    hook: &'static str,
    edit: fn(&mut Message),
}

impl PluginFactory for EditorFactory {
    fn create(&self, config: &PluginConfig) -> Result<PluginInstance, Box<PluginError>> {
        let plugin = Arc::new(Editor {
            cfg: config.clone(),
            edit: self.edit,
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
