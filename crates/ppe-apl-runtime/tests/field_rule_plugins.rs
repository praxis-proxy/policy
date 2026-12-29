// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Plugins that write a field which the policy also edits.
//!
//! A plugin reads the message without the edits of the policy, so what it
//! writes can hold a value that the policy has hidden.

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
use praxis_policy_core::cmf::enums::Role;
use praxis_policy_core::cmf::{
    CmfHook, ContentPart, Message, MessagePayload, ToolCall, ToolResult,
};
use praxis_policy_core::context::PluginContext;
use praxis_policy_core::engine::PolicyEngine;
use praxis_policy_core::error::PluginError;
use praxis_policy_core::extensions::MetaExtension;
use praxis_policy_core::factory::{PluginFactory, PluginInstance};
use praxis_policy_core::hooks::adapter::TypedHandlerAdapter;
use praxis_policy_core::hooks::payload::Extensions;
use praxis_policy_core::hooks::trait_def::{HookHandler, PluginResult};
use praxis_policy_core::plugin::{Plugin, PluginConfig};

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[tokio::test]
async fn what_a_rule_hides_stays_hidden_after_a_plugin_in_a_later_rule() {
    let user = json!({"user": {"ssn": "111-22-3333", "name": "Ann"}});
    let users = json!({"users": [{"ssn": "111-22-3333"}, {"ssn": "444-55-6666"}]});
    for (before, rules, expected) in [
        (
            &user,
            ["user.ssn: redact", "user.ssn: run(note)"],
            json!({"user": {"ssn": "[REDACTED]", "name": "Ann!"}}),
        ),
        (
            &user,
            ["user.ssn: mask(4)", "user.ssn: run(note) | mask(2)"],
            // The note adds one character, and both masks apply.
            json!({"user": {"ssn": "**********3!", "name": "Ann!"}}),
        ),
        (
            &user,
            ["user.ssn: redact", "user: run(note)"],
            json!({"user": {"ssn": "[REDACTED]", "name": "Ann!"}}),
        ),
        (
            &user,
            ["'**.SSN': redact", "user: run(note)"],
            json!({"user": {"ssn": "[REDACTED]", "name": "Ann!"}}),
        ),
        (
            &user,
            ["user.ssn: omit", "user: run(note)"],
            json!({"user": {"name": "Ann!"}}),
        ),
        (
            &users,
            ["users.ssn: redact", "users: run(note)"],
            json!({"users": [{"ssn": "[REDACTED]"}, {"ssn": "[REDACTED]"}]}),
        ),
        (
            &users,
            ["users.0: omit", "users: run(note)"],
            json!({"users": [{"ssn": "444-55-6666!"}]}),
        ),
        // A value that `mask` cannot take is redacted.
        (
            &user,
            ["user.ssn: mask(4)", "user.ssn: run(count)"],
            json!({"user": {"ssn": "[REDACTED]", "name": 3}}),
        ),
        // Only what a rule did hide.
        (
            &user,
            [
                "user.ssn: \"redact(!exists(args.user))\"",
                "user.ssn: run(note)",
            ],
            json!({"user": {"ssn": "111-22-3333!", "name": "Ann!"}}),
        ),
    ] {
        for place in PLACES {
            // A block names a field once, and its rules have no fixed order.
            let field = |rule: &str| rule.split(": ").next().map(str::to_owned);
            if field(rules[0]) == field(rules[1]) && !matches!(place, Place::Steps) {
                continue;
            }
            assert_eq!(
                Box::pin(run(place, &rules, before)).await,
                Ok(expected.clone()),
                "{place:?} {rules:?}"
            );
        }
    }
}

// -----------------------------------------------------------------------------
// Test Utilities
// -----------------------------------------------------------------------------

/// Where the rules stand.
#[derive(Clone, Copy, Debug)]
enum Place {
    Args,
    Result,
    /// In a `do:` before the call.
    Steps,
}

const PLACES: [Place; 3] = [Place::Args, Place::Result, Place::Steps];

/// The plugins by name, with what each does to the fields of the message.
const PLUGINS: [(&str, fn(&mut Value)); 7] = [
    ("note", |fields| {
        each_text(fields, &|text| json!(format!("{text}!")));
    }),
    ("count", |fields| {
        each_text(fields, &|text| json!(text.len()));
    }),
    ("trim", |fields| {
        each_text(fields, &|text| json!(text.trim()));
    }),
    ("token", |fields| each_text(fields, &|_| json!("token-of"))),
    ("drop_id", |fields| {
        fields.as_object_mut().expect("an object").remove("id");
    }),
    ("drop_ids", |fields| {
        for user in fields["users"].as_array_mut().expect("a list") {
            user.as_object_mut().expect("an object").remove("id");
        }
    }),
    ("copy", |fields| {
        fields["copy"] = fields["users"][0]["id"].clone();
    }),
];

fn each_text(value: &mut Value, edit: &dyn Fn(&str) -> Value) {
    match value {
        Value::Object(fields) => fields.values_mut().for_each(|field| each_text(field, edit)),
        Value::Array(items) => items.iter_mut().for_each(|item| each_text(item, edit)),
        Value::String(text) => *value = edit(text),
        _ => {},
    }
}

/// The fields of the message that leaves, or why it was denied.
async fn run(place: Place, rules: &[&str], fields: &Value) -> Result<Value, String> {
    let hook = match place {
        Place::Args | Place::Steps => "cmf.tool_pre_invoke",
        Place::Result => "cmf.tool_post_invoke",
    };
    let engine = Arc::new(PolicyEngine::default());
    let mut plugins = String::new();
    let named = rules.join(" ");
    for (name, edit) in PLUGINS {
        if !named.contains(&format!("run({name})")) {
            continue;
        }
        engine.register_factory(name, Box::new(EditFactory { hook, edit }));
        plugins += &format!("  - {{name: {name}, kind: {name}, hooks: [{hook}]}}\n");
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
    let policy = match place {
        Place::Args => format!("    args:\n      {}\n", rules.join("\n      ")),
        Place::Result => {
            format!("    result:\n      {}\n", rules.join("\n      ")).replace("args.", "result.")
        },
        Place::Steps => {
            let steps: Vec<String> = rules
                .iter()
                .map(|rule| {
                    let (field, stages) = rule.split_once(": ").expect("a rule");
                    format!(
                        "'args.{} | {}'",
                        field.trim_matches('\''),
                        stages.trim_matches('"')
                    )
                })
                .collect();
            format!(
                "    authorization:\n      pre_invocation:\n        - when: \"!exists(args.none)\"\n          do: [{}]\n",
                steps.join(", ")
            )
        },
    };
    engine
        .load_config_yaml(&format!(
            "engine_settings:\n  dispatch: policy\nplugins:\n{plugins}routes:\n  - tool: t\n{policy}"
        ))
        .unwrap_or_else(|error| panic!("{policy}: {error}"));
    engine.initialize().await.expect("initialize");

    let mut message = Message::text(Role::User, "");
    message.content = vec![match place {
        Place::Args | Place::Steps => ContentPart::ToolCall {
            content: ToolCall {
                tool_call_id: "1".to_owned(),
                name: "t".to_owned(),
                arguments: serde_json::from_value(fields.clone()).expect("an object"),
                namespace: None,
            },
        },
        Place::Result => ContentPart::ToolResult {
            content: ToolResult {
                tool_call_id: "1".to_owned(),
                tool_name: "t".to_owned(),
                content: fields.clone(),
                is_error: false,
            },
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
    Ok(fields_of(&payload.message.content[0]))
}

fn fields_of(part: &ContentPart) -> Value {
    match part {
        ContentPart::ToolCall { content } => json!(content.arguments),
        ContentPart::ToolResult { content } => content.content.clone(),
        other => panic!("{other:?}"),
    }
}

struct EditPlugin {
    config: PluginConfig,
    edit: fn(&mut Value),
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
        let part = &mut payload.message.content[0];
        let mut fields = fields_of(part);
        (self.edit)(&mut fields);
        match part {
            ContentPart::ToolCall { content } => {
                content.arguments =
                    serde_json::from_value::<HashMap<_, _>>(fields).expect("an object");
            },
            ContentPart::ToolResult { content } => content.content = fields,
            other => panic!("{other:?}"),
        }
        PluginResult::modify_payload(payload)
    }
}

struct EditFactory {
    hook: &'static str,
    edit: fn(&mut Value),
}

impl PluginFactory for EditFactory {
    fn create(&self, config: &PluginConfig) -> Result<PluginInstance, Box<PluginError>> {
        let plugin = Arc::new(EditPlugin {
            config: config.clone(),
            edit: self.edit,
        });
        let handler = Arc::new(TypedHandlerAdapter::<CmfHook, _>::new(Arc::clone(&plugin)));
        Ok(PluginInstance {
            plugin,
            handlers: vec![(self.hook, handler)],
        })
    }
}
