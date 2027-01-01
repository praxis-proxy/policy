// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Plugins that add the tool call, result, resource or prompt that the field
//! rules of the route read.

#![allow(
    missing_docs,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "test code"
)]

use std::collections::HashMap;
use std::sync::Arc;

use async_trait::async_trait;
use serde_json::{Value, json};

use praxis_policy_apl_runtime::{AplOptions, DispatchCache, MemorySessionStore, register_apl};
use praxis_policy_core::cmf::enums::{ResourceType, Role};
use praxis_policy_core::cmf::{
    CmfHook, ContentPart, Message, MessagePayload, PromptRequest, PromptResult, Resource,
    ResourceReference, ToolCall, ToolResult,
};
use praxis_policy_core::context::PluginContext;
use praxis_policy_core::engine::PolicyEngine;
use praxis_policy_core::error::PluginError;
use praxis_policy_core::extensions::{Extensions, MetaExtension};
use praxis_policy_core::factory::{PluginFactory, PluginInstance};
use praxis_policy_core::hooks::{HookHandler, PluginResult, TypedHandlerAdapter};
use praxis_policy_core::plugin::{Plugin, PluginConfig};

const SECRET: &str = "111-22-3333";

/// A route, the field that its rules read, and the part that holds the field.
type Case = (
    &'static str,
    &'static str,
    &'static str,
    fn(&str) -> ContentPart,
);

const CASES: [Case; 6] = [
    ("tool", "cmf.tool_pre_invoke", "args.id", |id| {
        tool_call(id, "1")
    }),
    ("tool", "cmf.tool_post_invoke", "result.id", |id| {
        tool_result(id, "1")
    }),
    ("prompt", "cmf.prompt_pre_invoke", "args.id", |id| {
        prompt_request(id)
    }),
    ("prompt", "cmf.prompt_post_invoke", "result.content", |id| {
        ContentPart::PromptResult {
            content: PromptResult {
                prompt_request_id: "1".to_owned(),
                prompt_name: "t".to_owned(),
                description: None,
                messages: Vec::new(),
                content: Some(id.to_owned()),
                is_error: false,
                error_message: None,
            },
        }
    }),
    (
        "resource",
        "cmf.resource_pre_fetch",
        "args.selector",
        |id| ContentPart::ResourceRef {
            content: ResourceReference {
                resource_request_id: "1".to_owned(),
                uri: "t".to_owned(),
                name: None,
                resource_type: ResourceType::Uri,
                range_start: None,
                range_end: None,
                selector: Some(id.to_owned()),
            },
        },
    ),
    (
        "resource",
        "cmf.resource_post_fetch",
        "result.content",
        |id| ContentPart::Resource {
            content: Resource {
                resource_request_id: "1".to_owned(),
                uri: "t".to_owned(),
                name: None,
                title: None,
                description: None,
                resource_type: ResourceType::Uri,
                content: Some(id.to_owned()),
                blob: None,
                mime_type: None,
                size_bytes: None,
                annotations: HashMap::new(),
                icons: None,
                version: None,
            },
        },
    ),
];

fn arguments(id: &str) -> HashMap<String, Value> {
    HashMap::from([("id".to_owned(), json!(id))])
}

fn tool_call(id: &str, call: &str) -> ContentPart {
    ContentPart::ToolCall {
        content: ToolCall {
            tool_call_id: call.to_owned(),
            name: "t".to_owned(),
            arguments: arguments(id),
            namespace: None,
        },
    }
}

fn tool_result(id: &str, call: &str) -> ContentPart {
    ContentPart::ToolResult {
        content: ToolResult {
            tool_call_id: call.to_owned(),
            tool_name: "t".to_owned(),
            content: json!({"id": id}),
            is_error: false,
        },
    }
}

fn prompt_request(id: &str) -> ContentPart {
    ContentPart::PromptRequest {
        content: PromptRequest {
            prompt_request_id: "1".to_owned(),
            name: "t".to_owned(),
            arguments: arguments(id),
            server_id: None,
        },
    }
}

fn text(text: &str) -> ContentPart {
    ContentPart::Text {
        text: text.to_owned(),
    }
}

/// A rule reads the part as if the message had come with it.
#[tokio::test]
async fn a_rule_after_a_plugin_reads_the_part_that_the_plugin_added() {
    for (route, hook, field, part) in CASES {
        for before in [vec![], vec![text("hello")]] {
            let with = |id| json!([before.clone(), vec![part(id)]].concat());
            let run = |steps: &[&str]| {
                let steps = steps
                    .iter()
                    .map(|step| step.replace("FIELD", field))
                    .collect();
                Box::pin(run(route, hook, steps, before.clone(), vec![part(SECRET)]))
            };
            let context = format!("{hook} {}", before.len());
            assert_eq!(
                run(&["run(add)", "FIELD | redact"]).await,
                Ok(with("[REDACTED]")),
                "{context}"
            );
            assert_eq!(
                run(&["run(add)", "FIELD | mask(4)"]).await,
                Ok(with("*******3333")),
                "{context}"
            );
            // Both rules read it, and the second reads what the first left.
            assert_eq!(
                run(&["run(add)", "FIELD | mask(4)", "FIELD | mask(1)"]).await,
                Ok(with("**********3")),
                "{context}"
            );
            assert!(
                run(&["run(add)", "FIELD | len(..5)"]).await.is_err(),
                "{context}"
            );
            assert_eq!(
                run(&["run(add)", "FIELD | len(..11)"]).await,
                Ok(with(SECRET)),
                "{context}"
            );
            // A rule before the plugin finds nothing.
            assert_eq!(
                run(&["FIELD | redact", "run(add)"]).await,
                Ok(with(SECRET)),
                "{context}"
            );
        }
    }
}

/// An edit of the text has no place in the new part. That only matters to a rule
/// that has to read the part.
#[tokio::test]
async fn a_rule_after_an_edit_of_the_text_cannot_read_an_added_part() {
    for (route, hook, field, part) in CASES {
        let whole = field.split_once('.').expect("a field").0;
        for edited in [
            vec![format!("{whole}.** | redact"), "run(add)".to_owned()],
            vec![format!("{whole}.** | run(add) | redact")],
        ] {
            let run = |steps| {
                let before = vec![text(SECRET)];
                Box::pin(run(route, hook, steps, before, vec![part("new")]))
            };
            let left = run(edited.clone()).await;
            assert_eq!(left, Ok(json!([text("[REDACTED]"), part("new")])), "{hook}");
            for next in ["redact", "len(..99)"] {
                let next = vec![format!("{field} | {next}")];
                let reason = run([edited.clone(), next].concat()).await.expect_err(hook);
                assert!(reason.contains("a plugin added a"), "{hook}: {reason}");
            }
        }
    }
}

/// The plugin can also put the part in the place of what stood in for it, such as
/// a tool result for the text that it parsed.
#[tokio::test]
async fn a_rule_reads_a_part_that_replaces_what_stood_in_for_it() {
    let mut cases: Vec<_> = CASES
        .iter()
        .map(|&(route, hook, field, part)| (route, hook, field, text(SECRET), part))
        .collect();
    let call: fn(&str) -> ContentPart = |id| tool_call(id, "1");
    cases.push(("tool", CASES[0].1, "args.id", prompt_request(SECRET), call));
    cases.push((
        "prompt",
        CASES[2].1,
        "args.id",
        call(SECRET),
        prompt_request,
    ));
    for (route, hook, field, before, part) in cases {
        let run = |steps: &[&str]| {
            let steps = steps
                .iter()
                .map(|step| step.replace("FIELD", field))
                .collect();
            let plugins = [("replace", edit(move |parts| *parts = vec![part(SECRET)]))];
            let before = vec![before.clone()];
            Box::pin(async move { run_plugins(route, hook, steps, before, &plugins).await })
        };
        for (stage, left) in [("redact", "[REDACTED]"), ("len(..11)", SECRET)] {
            let rule = format!("FIELD | {stage}");
            let left = Ok(json!([part(left)]));
            assert_eq!(
                run(&["run(replace)", &rule]).await,
                left,
                "{hook} {before:?}"
            );
        }
        assert!(
            run(&["run(replace)", "FIELD | len(..5)"]).await.is_err(),
            "{hook}"
        );
        // Without a rule after it, nothing has to read the part.
        assert_eq!(
            run(&["run(replace)"]).await,
            Ok(json!([part(SECRET)])),
            "{hook}"
        );
    }
}

/// What a rule edited or hid is not given up for the part that replaces it.
#[tokio::test]
async fn a_part_cannot_replace_what_a_rule_has_edited() {
    let call = tool_call(SECRET, "1");
    let plugins = [("replace", edit(move |parts| *parts = vec![call.clone()]))];
    for (before, first) in [
        (text(SECRET), "args.** | redact"),
        (prompt_request(SECRET), "args.id | redact"),
        (prompt_request(SECRET), "args.id | omit"),
    ] {
        for next in [None, Some("args.id | redact"), Some("args.zz | str")] {
            let steps = [Some(first), Some("run(replace)"), next];
            let steps = steps.into_iter().flatten().map(str::to_owned).collect();
            let hook = "cmf.tool_pre_invoke";
            let before = vec![before.clone()];
            let left = Box::pin(run_plugins("tool", hook, steps, before, &plugins)).await;
            let reason = left.expect_err(first);
            assert!(
                reason.contains("no longer in the message"),
                "{first}: {reason}"
            );
        }
    }
}

/// A tool route reads a prompt request only for want of a tool call.
#[tokio::test]
async fn an_added_part_of_the_preferred_kind_is_read_instead() {
    let hook = "cmf.tool_pre_invoke";
    let run = |steps: &[&str], added| {
        let steps = steps.iter().map(|&step| step.to_owned()).collect();
        Box::pin(run("tool", hook, steps, vec![prompt_request("a")], added))
    };
    assert_eq!(
        run(
            &["run(add)", "args.id | redact"],
            vec![tool_call(SECRET, "1")]
        )
        .await,
        Ok(json!([prompt_request("a"), tool_call("[REDACTED]", "1")])),
    );
    let reason = run(
        &["args.id | redact", "run(add)", "args.id | redact"],
        vec![tool_call(SECRET, "1")],
    )
    .await;
    assert!(
        reason
            .expect_err("denied")
            .contains("a plugin added a `ToolCall`")
    );
}

/// A tool call read in the place of a prompt request must name what it named.
#[tokio::test]
async fn a_part_read_in_the_place_of_another_names_the_same() {
    let hook = "cmf.tool_pre_invoke";
    let renamed = |call: &str| {
        let mut part = tool_call(SECRET, call);
        if let ContentPart::ToolCall { content } = &mut part {
            content.name = "other".to_owned();
        }
        part
    };
    let steps = || vec!["run(replace)".to_owned(), "args.id | redact".to_owned()];
    for (label, part) in [
        ("another name", renamed("1")),
        ("another ID", tool_call(SECRET, "2")),
    ] {
        for replaces in [true, false] {
            let part = part.clone();
            let plugins = [(
                "replace",
                edit(move |parts| {
                    if replaces {
                        parts.clear();
                    }
                    parts.push(part.clone());
                }),
            )];
            let before = vec![prompt_request("a")];
            let left = Box::pin(run_plugins("tool", hook, steps(), before, &plugins)).await;
            let reason = left.expect_err(label);
            assert!(
                reason.contains("does not name what the"),
                "{label}, replaces {replaces}: {reason}"
            );
        }
    }
}

/// The same for a prompt route, which prefers a prompt request.
#[tokio::test]
async fn an_added_prompt_request_is_read_instead_of_a_tool_call() {
    let steps = vec!["run(add)".to_owned(), "args.id | redact".to_owned()];
    let before = vec![tool_call("a", "1")];
    let added = vec![prompt_request(SECRET)];
    let left = Box::pin(run("prompt", "cmf.prompt_pre_invoke", steps, before, added)).await;
    assert_eq!(
        left,
        Ok(json!([tool_call("a", "1"), prompt_request("[REDACTED]")]))
    );
}

/// A plugin can take a hidden value out and another one put it back, so that no
/// edit waits when the part is added. The value must not leave all the same.
#[tokio::test]
async fn a_hidden_value_does_not_leave_with_an_added_part() {
    let request = |arguments: Value| {
        let ContentPart::PromptRequest { mut content } = prompt_request("") else {
            panic!("a prompt request");
        };
        content.arguments = serde_json::from_value(arguments).expect("an object");
        ContentPart::PromptRequest { content }
    };
    let set = |arguments: Value| {
        let request = request(arguments);
        edit(move |parts| parts[0] = request.clone())
    };
    let both = |first: Edit, second: Edit| {
        edit(move |parts| {
            first(parts);
            second(parts);
        })
    };
    let add = edit(|parts| parts.push(tool_call("c", "1")));
    let drop_id = set(json!({"k": 1}));
    let put_back = set(json!({"id": SECRET}));
    for hide in ["redact", "omit", "mask(4)", "hash"] {
        let hide_id = format!("args.id | {hide}");
        let in_rule = format!("args.id | {hide} | run(a)");
        for (steps, a, b) in [
            (
                vec![
                    &*hide_id,
                    "run(a)",
                    "args.zz | redact",
                    "run(b)",
                    "args.zz | redact",
                ],
                Arc::clone(&drop_id),
                both(Arc::clone(&put_back), Arc::clone(&add)),
            ),
            (
                vec![
                    &*hide_id,
                    "run(a)",
                    "args.zz | str",
                    "run(b)",
                    "args.zz | str",
                    "run(c)",
                ],
                Arc::clone(&drop_id),
                Arc::clone(&add),
            ),
            (
                vec![&*in_rule, "args.zz | redact", "run(b)"],
                both(Arc::clone(&drop_id), Arc::clone(&add)),
                Arc::clone(&put_back),
            ),
        ] {
            if hide == "omit" && steps[0] == in_rule {
                continue; // No stage can follow `omit`.
            }
            let plugins = [("a", a), ("b", b), ("c", Arc::clone(&put_back))];
            let shown = format!("{steps:?}");
            let steps = steps.into_iter().map(str::to_owned).collect();
            let before = vec![request(json!({"id": SECRET, "k": 1}))];
            let hook = "cmf.tool_pre_invoke";
            let left = Box::pin(run_plugins("tool", hook, steps, before, &plugins)).await;
            let reason = left.expect_err(&shown);
            assert!(
                reason.contains("a plugin added a `ToolCall`"),
                "{shown}: {reason}"
            );
        }
    }
}

/// A rule can also have hidden an empty value, which leaves nothing to write.
#[tokio::test]
async fn an_omitted_empty_value_stays_hidden_when_a_part_is_added() {
    let hide = "args.** | redact | omit";
    let fill = |fields: &'static str| {
        edit(move |parts| {
            *parts = vec![match fields {
                "text" => text(SECRET),
                _ => prompt_request(SECRET),
            }];
            parts.push(tool_call("c", "1"));
        })
    };
    let ContentPart::PromptRequest { content: mut empty } = prompt_request("") else {
        panic!("a prompt request");
    };
    empty.arguments.clear();
    let empty = ContentPart::PromptRequest { content: empty };
    for (before, fields) in [(vec![], "text"), (vec![empty], "request")] {
        let run = |steps: &[&str]| {
            let steps = steps.iter().map(|&step| step.to_owned()).collect();
            let plugins = [("a", fill(fields))];
            let before = before.clone();
            Box::pin(async move {
                run_plugins("tool", "cmf.tool_pre_invoke", steps, before, &plugins).await
            })
        };
        let left = run(&[hide, "run(a)"]).await.expect(fields);
        assert!(!left.to_string().contains(SECRET), "{fields}: {left}");
        let left = run(&[hide, "run(a)", "args.zz | redact"]).await;
        let reason = left.expect_err(fields);
        assert!(
            reason.contains("a plugin added a `ToolCall`"),
            "{fields}: {reason}"
        );
    }
}

/// The rules follow twice if a part of the fallback kind comes first.
#[tokio::test]
async fn a_rule_reads_the_last_of_two_parts_that_plugins_add() {
    let plugins = [
        ("a", edit(|parts| parts.push(prompt_request("a")))),
        ("b", edit(|parts| parts.push(tool_call(SECRET, "1")))),
    ];
    let run = |steps: &[&str]| {
        let steps = steps.iter().map(|&step| step.to_owned()).collect();
        let before = vec![text("hello")];
        let hook = "cmf.tool_pre_invoke";
        Box::pin(run_plugins("tool", hook, steps, before, &plugins))
    };
    let check = "args.id | len(..100)";
    assert_eq!(
        run(&["run(a)", "args.zz | str", "run(b)", "args.id | redact"]).await,
        Ok(json!([
            text("hello"),
            prompt_request("a"),
            tool_call("[REDACTED]", "1")
        ])),
    );
    // A rule that hid or checked a value in the prompt request could no longer
    // follow it.
    for (first, done) in [("args.id | redact", "edited"), (check, "checked")] {
        let left = run(&["run(a)", first, "run(b)", check]).await;
        let reason = left.expect_err(&format!("the prompt request was {done}"));
        assert!(reason.contains("a plugin added a `ToolCall`"), "{reason}");
    }
}

/// The first of two parts is read, unless they look the same.
#[tokio::test]
async fn two_added_parts_need_their_own_ids() {
    let hook = "cmf.tool_post_invoke";
    for (second, expected) in [
        (
            "2",
            Some(json!([
                tool_result("[REDACTED]", "1"),
                tool_result("b", "2")
            ])),
        ),
        ("1", None),
    ] {
        let added = vec![tool_result(SECRET, "1"), tool_result("b", second)];
        let steps = vec!["run(add)".to_owned(), "result.id | redact".to_owned()];
        let left = Box::pin(run("tool", hook, steps, vec![], added)).await;
        assert_eq!(left.ok(), expected);
    }
}

// -----------------------------------------------------------------------------
// Test Utilities
// -----------------------------------------------------------------------------

/// The parts that leave after `steps`, or why the request was denied. The plugin
/// `add` adds `added` to the parts that are there.
async fn run(
    route: &str,
    hook: &'static str,
    steps: Vec<String>,
    before: Vec<ContentPart>,
    added: Vec<ContentPart>,
) -> Result<Value, String> {
    let add = edit(move |parts| parts.extend(added.clone()));
    run_plugins(route, hook, steps, before, &[("add", add)]).await
}

/// The same with any plugins, by name.
async fn run_plugins(
    route: &str,
    hook: &'static str,
    steps: Vec<String>,
    before: Vec<ContentPart>,
    plugins: &[(&str, Edit)],
) -> Result<Value, String> {
    let engine = Arc::new(PolicyEngine::default());
    let mut declared = String::new();
    let named = steps.join(" ");
    for (name, edit) in plugins {
        if !named.contains(&format!("run({name})")) {
            continue; // Without a step, it could never run.
        }
        let edit = Arc::clone(edit);
        engine.register_factory(*name, Box::new(EditFactory { hook, edit }));
        declared += &format!("  - {{name: {name}, kind: {name}, hooks: [{hook}]}}\n");
    }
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
    let phase = if hook.contains("_pre_") {
        "pre_invocation"
    } else {
        "post_invocation"
    };
    let steps: Vec<String> = steps.iter().map(|step| format!("'{step}'")).collect();
    engine
        .load_config_yaml(&format!(
            "engine_settings:\n  dispatch: policy\nplugins:\n{declared}\
             routes:\n  - {route}: t\n    authorization:\n      {phase}:\n        - when: \"!exists(role.none)\"\n          do: [{}]\n",
            steps.join(", ")
        ))
        .unwrap_or_else(|error| panic!("{steps:?}: {error}"));
    engine.initialize().await.expect("initialize");

    let mut message = Message::text(Role::User, "");
    message.content = before;
    let extensions = Extensions {
        meta: Some(Arc::new(MetaExtension {
            entity_type: Some(route.to_owned()),
            entity_name: Some("t".to_owned()),
            ..Default::default()
        })),
        ..Default::default()
    };
    let (result, _) = engine
        .invoke_named::<CmfHook>(hook, MessagePayload { message }, extensions, None)
        .await;
    if !result.continue_processing {
        return Err(result.violation.expect("a violation").reason);
    }
    let payload = result.modified_payload.expect("the final payload");
    let payload = payload
        .as_any()
        .downcast_ref::<MessagePayload>()
        .expect("a message");
    Ok(json!(payload.message.content))
}

/// What a plugin does to the parts of the message.
type Edit = Arc<dyn Fn(&mut Vec<ContentPart>) + Send + Sync>;

fn edit(edit: impl Fn(&mut Vec<ContentPart>) + Send + Sync + 'static) -> Edit {
    Arc::new(edit)
}

struct EditPlugin {
    config: PluginConfig,
    edit: Edit,
}

#[async_trait]
impl Plugin for EditPlugin {
    fn config(&self) -> &PluginConfig {
        &self.config
    }
}

impl HookHandler<CmfHook> for EditPlugin {
    async fn handle(
        &self,
        payload: &MessagePayload,
        _extensions: &Extensions,
        _context: &mut PluginContext,
    ) -> PluginResult<MessagePayload> {
        let mut payload = payload.clone();
        (self.edit)(&mut payload.message.content);
        PluginResult::modify_payload(payload)
    }
}

struct EditFactory {
    hook: &'static str,
    edit: Edit,
}

impl PluginFactory for EditFactory {
    fn create(&self, config: &PluginConfig) -> Result<PluginInstance, Box<PluginError>> {
        let plugin = Arc::new(EditPlugin {
            config: config.clone(),
            edit: Arc::clone(&self.edit),
        });
        let handler = Arc::new(TypedHandlerAdapter::<CmfHook, _>::new(Arc::clone(&plugin)));
        Ok(PluginInstance {
            plugin,
            handlers: vec![(self.hook, handler)],
        })
    }
}
