// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Random messages in which a plugin moves, copies, edits and removes parts
//! around a field rule. The edit may only reach the part that the rule read.

#![allow(
    missing_docs,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "test code"
)]

use std::sync::Arc;

use async_trait::async_trait;
use proptest::prelude::*;
use proptest::sample::{Index, select};
use proptest::test_runner::{Config, TestRunner};
use serde_json::{Value, json};

use praxis_policy_apl_runtime::{AplOptions, DispatchCache, MemorySessionStore, register_apl};
use praxis_policy_core::cmf::enums::Role;
use praxis_policy_core::cmf::{CmfHook, ContentPart, Message, MessagePayload};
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
// Constants
// -----------------------------------------------------------------------------

const REDACTED: &str = "[REDACTED]";

const KINDS: [Kind; 9] = [
    Kind::Text,
    Kind::Thinking,
    Kind::Image,
    Kind::ToolCall,
    Kind::ToolResult,
    Kind::PromptRequest,
    Kind::PromptResult,
    Kind::ResourceRef,
    Kind::Resource,
];

/// The hook, the entity type and the block of the rule, with the kinds that the
/// rule reads. The first kind that the message has counts.
const ROUTES: [Route; 6] = [
    Route {
        hook: "cmf.tool_pre_invoke",
        entity: "tool",
        block: "args",
        kinds: &[Kind::ToolCall, Kind::PromptRequest],
    },
    Route {
        hook: "cmf.tool_post_invoke",
        entity: "tool",
        block: "result",
        kinds: &[Kind::ToolResult],
    },
    Route {
        hook: "cmf.prompt_pre_invoke",
        entity: "prompt",
        block: "args",
        kinds: &[Kind::PromptRequest, Kind::ToolCall],
    },
    Route {
        hook: "cmf.prompt_post_invoke",
        entity: "prompt",
        block: "result",
        kinds: &[Kind::PromptResult],
    },
    Route {
        hook: "cmf.resource_pre_fetch",
        entity: "resource",
        block: "args",
        kinds: &[Kind::ResourceRef],
    },
    Route {
        hook: "cmf.resource_post_fetch",
        entity: "resource",
        block: "result",
        kinds: &[Kind::Resource],
    },
];

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[test]
fn an_edit_reaches_only_the_part_that_the_rule_read() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime");
    // A message with two texts and no part for a rule with `**`, which the random
    // cases do not always meet. The first text is read, and the second goes.
    let texts = Case {
        route: ROUTES[0],
        wide: true,
        in_chain: false,
        second: false,
        before: (0..2)
            .map(|number| Part::new(ROUTES[0], (Some(Kind::Text), [0; 3]), number))
            .collect(),
        after: None,
    };
    assert_eq!(runtime.block_on(texts.run()), texts.expected(), "{texts:?}");
    let config = Config {
        cases: 4096,
        failure_persistence: None,
        ..Config::default()
    };
    TestRunner::new(config)
        .run(&case(), |case| {
            let expected = case.expected();
            let left = runtime.block_on(case.run());
            prop_assert_eq!(left, expected);
            Ok(())
        })
        .unwrap_or_else(|failure| panic!("{failure}"));
}

// -----------------------------------------------------------------------------
// Test Utilities
// -----------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Text,
    Thinking,
    Image,
    ToolCall,
    ToolResult,
    PromptRequest,
    PromptResult,
    ResourceRef,
    Resource,
}

#[derive(Clone, Copy, Debug)]
struct Route {
    hook: &'static str,
    entity: &'static str,
    block: &'static str,
    kinds: &'static [Kind],
}

/// One part. Rules edit `hidden`, `kept` and `list`.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Part {
    kind: Kind,
    /// The call or request ID.
    id: String,
    /// The name of the tool or prompt, or the URI.
    name: String,
    /// The namespace of a tool call, or the server of a prompt request.
    server: String,
    hidden: String,
    kept: String,
    list: Vec<String>,
}

/// The kind of a part, `None` for the one that the rule reads, with three small
/// numbers for its ID, name and server.
type Shape = (Option<Kind>, [u8; 3]);

/// What the plugin puts at one place of the message.
#[derive(Clone, Debug)]
enum Put {
    Old(Index),
    /// An old part with another `kept`.
    Edited(Index),
    New(Shape),
}

#[derive(Clone, Debug)]
struct Case {
    route: Route,
    /// The rule has a `**`. It is on the field that holds `hidden` either way.
    wide: bool,
    /// The plugin runs as a stage of the rule, or after it.
    in_chain: bool,
    /// A second rule takes the second item out of `list`, or redacts `kept` in a
    /// part without lists.
    second: bool,
    before: Vec<Part>,
    /// What the plugin returns, or nothing if it leaves the message alone.
    after: Option<Vec<Part>>,
}

impl Part {
    fn new(route: Route, (kind, [id, name, server]): Shape, number: usize) -> Self {
        Self {
            kind: kind.unwrap_or(route.kinds[0]),
            id: format!("id-{id}"),
            name: format!("name-{name}"),
            server: format!("server-{server}"),
            hidden: format!("hidden-{number}"),
            kept: format!("kept-{number}"),
            list: (0..4).map(|item| format!("item-{number}-{item}")).collect(),
        }
    }

    /// Whether a rule that read `self` could take `other` for it. A resource is
    /// known by its URI, and only a call or prompt request has a server.
    fn looks_like(&self, other: &Self) -> bool {
        let by_uri = matches!(self.kind, Kind::Resource | Kind::ResourceRef);
        let served = matches!(self.kind, Kind::ToolCall | Kind::PromptRequest);
        self.kind == other.kind
            && self.name == other.name
            && (by_uri || self.id == other.id)
            && (!served || self.server == other.server)
    }

    /// The part as PPE gets it, with every field filled.
    fn content(&self) -> ContentPart {
        let Self {
            kind,
            id,
            name,
            server,
            hidden,
            kept,
            list,
        } = self;
        let fields = json!({"hidden": hidden, "kept": kept, "list": list});
        let part = match kind {
            Kind::Text => json!({"content_type": "text", "text": hidden}),
            Kind::Thinking => json!({"content_type": "thinking", "text": hidden}),
            Kind::Image => json!({"content_type": "image", "content": {
                "type": "base64", "data": hidden,
            }}),
            Kind::ToolCall => json!({"content_type": "tool_call", "content": {
                "tool_call_id": id, "name": name, "namespace": server, "arguments": fields,
            }}),
            Kind::ToolResult => json!({"content_type": "tool_result", "content": {
                "tool_call_id": id, "tool_name": name, "is_error": true, "content": fields,
            }}),
            Kind::PromptRequest => json!({"content_type": "prompt_request", "content": {
                "prompt_request_id": id, "name": name, "server_id": server, "arguments": fields,
            }}),
            Kind::PromptResult => json!({"content_type": "prompt_result", "content": {
                "prompt_request_id": id, "prompt_name": name, "is_error": true,
                "content": hidden, "description": kept, "error_message": id,
                "messages": [Message::text(Role::User, id)],
            }}),
            Kind::ResourceRef => json!({"content_type": "resource_ref", "content": {
                "resource_request_id": id, "uri": name, "resource_type": "file",
                "selector": hidden, "name": kept, "range_start": 3, "range_end": 7,
            }}),
            Kind::Resource => json!({"content_type": "resource", "content": {
                "resource_request_id": id, "uri": name, "resource_type": "file",
                "blob": [1, 2], "content": hidden, "title": kept, "name": id,
                "description": id, "mime_type": "text/plain", "version": "1", "size_bytes": 9,
                "annotations": {"list": list}, "icons": [{"src": "icon"}],
            }}),
        };
        serde_json::from_value(part).expect("a valid part")
    }

    /// Do what the second rule does.
    fn apply_second_rule(&mut self) {
        match self.kind {
            Kind::PromptResult | Kind::ResourceRef => self.kept = REDACTED.to_owned(),
            _ => {
                self.list.remove(1);
            },
        }
    }
}

impl Case {
    /// The part that the rule reads, if the message has one.
    fn read(&self) -> Option<&Part> {
        self.route
            .kinds
            .iter()
            .find_map(|kind| self.before.iter().find(|part| part.kind == *kind))
    }

    /// Whether the second rule has to read a part that the plugin added, after the
    /// first rule edited what stood in for it. That denies.
    fn second_rule_meets_an_added_part(&self) -> bool {
        let has = |parts: &[Part], kind| parts.iter().any(|part| part.kind == kind);
        let kinds = match self.read() {
            // Only a part of the preferred kind takes the place of another one.
            Some(_) => &self.route.kinds[..1],
            // Without a `**` the first rule does not run, nor the plugin in it.
            None if self.wide => self.route.kinds,
            None => &[],
        };
        let after = self.after.as_deref().unwrap_or_default();
        self.in_chain
            && self.second
            && !has(&self.before, self.route.kinds[0])
            && kinds.iter().any(|kind| has(after, *kind))
    }

    /// Whether the plugin returned a part of the preferred kind that would take the
    /// place of the part that the rule read, with another ID, name or server. The
    /// first such part takes the place, and the engine denies if it names another.
    fn added_part_names_another(&self, read: &Part) -> bool {
        let preferred = self.route.kinds[0];
        read.kind != preferred
            && self
                .after
                .as_deref()
                .unwrap_or_default()
                .iter()
                .find(|part| part.kind == preferred)
                .is_some_and(|added| {
                    (&added.id, &added.name, &added.server) != (&read.id, &read.name, &read.server)
                })
    }

    /// The message that leaves, or `None` if the request is denied.
    fn expected(&self) -> Option<Value> {
        if self.second_rule_meets_an_added_part() {
            return None;
        }
        let mut left = self.after.clone().unwrap_or_else(|| self.before.clone());
        let Some(read) = self.read() else {
            return self.text_expected(left);
        };
        if self.added_part_names_another(read) {
            return None;
        }
        let alike = |parts: &[Part]| -> Vec<usize> {
            (0..parts.len())
                .filter(|at| read.looks_like(&parts[*at]))
                .collect()
        };
        let mut found = alike(&left);
        if self.after.is_none() && self.route.entity == "tool" {
            // Nothing moved, so the first one is still the one.
            found.truncate(1);
        } else if alike(&self.before).len() > 1 {
            return None;
        }
        let [at] = found[..] else {
            return None;
        };
        if left[at].id != read.id {
            return None;
        }
        left[at].hidden = REDACTED.to_owned();
        if self.second {
            left[at].apply_second_rule();
        }
        Some(shown(&left))
    }

    /// The same for a message without a part for the rule, whose text is read as one
    /// string.
    fn text_expected(&self, mut left: Vec<Part>) -> Option<Value> {
        if !self.wide {
            // A text has no fields, so the rule does not run, nor a plugin in it.
            return Some(shown(if self.in_chain { &self.before } else { &left }));
        }
        let is_text = |part: &Part| part.kind == Kind::Text;
        let Some(first) = left.iter().position(is_text) else {
            if self.before.iter().any(is_text) {
                return None;
            }
            left.push(Part::new(self.route, (Some(Kind::Text), [0; 3]), 0));
            let last = left.len() - 1;
            left[last].hidden = REDACTED.to_owned();
            return Some(shown(&left));
        };
        left[first].hidden = REDACTED.to_owned();
        let mut at = 0;
        left.retain(|part| {
            at += 1;
            !is_text(part) || at == first + 1
        });
        Some(shown(&left))
    }

    async fn run(&self) -> Option<Value> {
        let Route {
            hook,
            entity,
            block,
            ..
        } = self.route;
        let name = match self.route.kinds[0] {
            Kind::PromptResult | Kind::Resource => "content",
            Kind::ResourceRef => "selector",
            _ => "hidden",
        };
        let field = match (self.wide, self.read()) {
            (true, Some(_)) => format!("**.{name}"),
            (true, None) => "**".to_owned(),
            (false, _) => name.to_owned(),
        };
        let second = match self.route.kinds[0] {
            _ if !self.second => "",
            Kind::PromptResult => "      description: redact\n",
            Kind::ResourceRef => "      name: redact\n",
            Kind::Resource => "      annotations.list.1: omit\n",
            _ => "      list.1: omit\n",
        };
        let phase = if block == "args" {
            "pre_invocation"
        } else {
            "post_invocation"
        };
        let (stages, step) = if self.in_chain {
            ("redact | run(mover)", String::new())
        } else {
            (
                "redact",
                format!("    authorization:\n      {phase}: [\"run(mover)\"]\n"),
            )
        };
        let engine = Arc::new(PolicyEngine::default());
        engine.register_factory(
            "mover",
            Box::new(MoverFactory {
                hook,
                returns: self.after.as_deref().map(message),
            }),
        );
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
        engine
            .load_config_yaml(&format!(
                "engine_settings:\n  dispatch: policy\nplugins:\n  - name: mover\n    \
                 kind: mover\n    hooks: [{hook}]\nroutes:\n  - {entity}: '*'\n    {block}:\n      \
                 '{field}': '{stages}'\n{second}{step}"
            ))
            .expect("the policy loads");
        engine.initialize().await.expect("the engine starts");
        let extensions = Extensions {
            meta: Some(Arc::new(MetaExtension {
                entity_type: Some(entity.to_owned()),
                entity_name: Some("name".to_owned()),
                ..MetaExtension::default()
            })),
            ..Extensions::default()
        };

        let (result, _background) = engine
            .invoke_named::<CmfHook>(hook, message(&self.before), extensions, None)
            .await;

        result.continue_processing.then(|| {
            let payload = result.modified_payload.expect("a message leaves");
            let payload = payload.as_any().downcast_ref::<MessagePayload>();
            as_json(&payload.expect("it is a CMF message").message.content)
        })
    }
}

fn case() -> impl Strategy<Value = Case> {
    let part = || {
        let kind = proptest::option::weighted(0.5, select(KINDS.to_vec()));
        (kind, [0..2_u8, 0..2_u8, 0..2_u8])
    };
    let put = prop_oneof![
        6 => any::<Index>().prop_map(Put::Old),
        2 => any::<Index>().prop_map(Put::Edited),
        2 => part().prop_map(Put::New),
    ];
    (
        select(ROUTES.to_vec()),
        any::<[bool; 3]>(),
        proptest::collection::vec(part(), 1..5),
        proptest::option::weighted(0.8, proptest::collection::vec(put, 0..6)),
    )
        .prop_map(|(route, [wide, in_chain, second], before, puts)| {
            let before: Vec<Part> = before
                .into_iter()
                .enumerate()
                .map(|(number, part)| Part::new(route, part, number))
                .collect();
            let after = puts.map(|puts| {
                let mut old = before.clone();
                let mut after = Vec::new();
                for (place, put) in puts.into_iter().enumerate() {
                    let number = 100 + place;
                    match put {
                        Put::New(part) => after.push(Part::new(route, part, number)),
                        Put::Old(_) | Put::Edited(_) if old.is_empty() => {},
                        Put::Old(at) => after.push(old.remove(at.index(old.len()))),
                        Put::Edited(at) => {
                            let part = old.remove(at.index(old.len()));
                            after.push(Part {
                                kept: format!("kept-{number}"),
                                ..part
                            });
                        },
                    }
                }
                after
            });
            Case {
                route,
                wide,
                in_chain,
                second,
                before,
                after,
            }
        })
}

fn message(parts: &[Part]) -> MessagePayload {
    MessagePayload {
        message: Message::with_content(Role::Tool, parts.iter().map(Part::content).collect()),
    }
}

fn shown(parts: &[Part]) -> Value {
    as_json(&message(parts).message.content)
}

fn as_json(parts: &[ContentPart]) -> Value {
    serde_json::to_value(parts).expect("parts serialize")
}

struct Mover {
    config: PluginConfig,
    returns: Option<MessagePayload>,
}

#[async_trait]
impl Plugin for Mover {
    fn config(&self) -> &PluginConfig {
        &self.config
    }
}

impl HookHandler<CmfHook> for Mover {
    async fn handle(
        &self,
        _payload: &MessagePayload,
        _extensions: &Extensions,
        _ctx: &mut PluginContext,
    ) -> PluginResult<MessagePayload> {
        self.returns
            .clone()
            .map_or_else(PluginResult::allow, PluginResult::modify_payload)
    }
}

struct MoverFactory {
    hook: &'static str,
    returns: Option<MessagePayload>,
}

impl PluginFactory for MoverFactory {
    fn create(&self, config: &PluginConfig) -> Result<PluginInstance, Box<PluginError>> {
        let plugin = Arc::new(Mover {
            config: config.clone(),
            returns: self.returns.clone(),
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
