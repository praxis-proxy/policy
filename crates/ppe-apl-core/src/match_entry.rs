// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

// One `match:` entry: filters over a content part, plus the field rules and
// authorization that run against that part alone.

use serde::{Deserialize, Serialize};

use crate::pipeline::FieldRule;
use crate::rules::{Effect, Phase, PhaseSet};

/// The content-part kinds a `match:` entry can name.
///
/// The strings are the same snake-case values as `ViewKind` in praxis-policy-core.
/// This crate does not depend on that crate, so the runtime maps one to the other.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContentKind {
    /// Plain text.
    Text,
    /// Model reasoning.
    Thinking,
    /// A request to invoke a tool.
    ToolCall,
    /// What a tool returned.
    ToolResult,
    /// Inline resource content.
    Resource,
    /// A reference to a resource, without its content.
    ResourceRef,
    /// A request to render a prompt.
    PromptRequest,
    /// A rendered prompt.
    PromptResult,
    /// An image.
    Image,
    /// A video.
    Video,
    /// Audio.
    Audio,
    /// A document.
    Document,
}

/// One content-part selector and the rules that run on each part it selects.
///
/// `delegate()`, `restrict()`, and elicitation (including `require_approval()`)
/// are rejected while the entry is compiled. v1 keeps those route-level.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MatchEntry {
    /// When set, the part's kind must be this value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<ContentKind>,
    /// Exact name or glob, compared with `MessageView::name()`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Position in `message.content`, before entries that do not match are dropped.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub index: Option<usize>,
    /// Field rules for the part's argument side.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub args: Vec<FieldRule>,
    /// Field rules for the part's result side.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub result: Vec<FieldRule>,
    /// Authorization effects for the pre side. Compiled from `authorization:`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pre_invocation: Vec<Effect>,
    /// Authorization effects for the post side.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub post_invocation: Vec<Effect>,
    /// Diagnostic path, such as `routes.llm:claude.match[0]`.
    pub source: String,
}

impl MatchEntry {
    /// Whether this entry's `args:` rules run on the pre side.
    ///
    /// A tool result, a resource, and a prompt result use `result:` instead.
    /// Every other kind, and an entry that names no kind, can see `args:` before
    /// the call.
    #[must_use]
    pub fn runs_args_on_pre(&self) -> bool {
        if self.args.is_empty() {
            return false;
        }
        !matches!(
            self.kind,
            Some(ContentKind::ToolResult | ContentKind::Resource | ContentKind::PromptResult)
        )
    }

    /// Whether a part this entry can select still carries arguments on Post.
    ///
    /// This does not look at the `args:` pipeline. Post authorization can name
    /// `args.*` on a tool call, a prompt request, or a resource reference even
    /// when that pipeline is empty.
    #[must_use]
    pub fn args_side_on_post(&self) -> bool {
        matches!(
            self.kind,
            None | Some(
                ContentKind::ToolCall | ContentKind::PromptRequest | ContentKind::ResourceRef
            )
        )
    }

    /// Whether this entry's `args:` rules also run on the post side.
    ///
    /// A generated tool call, a prompt request, or a resource reference is still
    /// an argument-bearing part on Post. An entry that names no kind can select
    /// one of those parts, so its `args:` rules register the post handler too.
    #[must_use]
    pub fn runs_args_on_post(&self) -> bool {
        if self.args.is_empty() {
            return false;
        }
        matches!(
            self.kind,
            None | Some(
                ContentKind::ToolCall | ContentKind::PromptRequest | ContentKind::ResourceRef
            )
        )
    }

    /// Whether this entry's `result:` rules run on the post side.
    ///
    /// Tool calls, prompt requests, and resource references use `args:` instead.
    #[must_use]
    pub fn runs_result_on_post(&self) -> bool {
        if self.result.is_empty() {
            return false;
        }
        !matches!(
            self.kind,
            Some(ContentKind::ToolCall | ContentKind::PromptRequest | ContentKind::ResourceRef)
        )
    }

    /// Whether a per-view PDP input can carry this part's argument map.
    ///
    /// Tool calls and prompt requests have one. Text and result parts do not.
    /// An entry that names no kind can select a tool call, so the input is built
    /// when that part is one.
    #[must_use]
    pub fn structured_args_available(&self) -> bool {
        matches!(
            self.kind,
            None | Some(ContentKind::ToolCall | ContentKind::PromptRequest)
        )
    }

    /// Record the phases whose handlers must be installed for this entry.
    ///
    /// A tool-call `args:` block registers the post handler, because that is the
    /// hook that receives a generated call. Authorization effects register the
    /// phase they are written in even when the entry has no field rules.
    pub fn declare_phases(&self, set: &mut PhaseSet) {
        if self.runs_args_on_pre() {
            set.insert(Phase::Args);
        }
        if self.runs_args_on_post() || self.runs_result_on_post() {
            set.insert(Phase::Result);
        }
        if !self.pre_invocation.is_empty() {
            set.insert(Phase::PreInvocation);
        }
        if !self.post_invocation.is_empty() {
            set.insert(Phase::PostInvocation);
        }
    }
}

/// The first `delegate()`, `restrict()`, or elicitation in this tree.
///
/// Match entries reject all three at load. The name is the word the error uses.
#[must_use]
pub fn route_only_effect(effect: &Effect) -> Option<&'static str> {
    match effect {
        Effect::Delegate(_) => Some("delegate()"),
        Effect::Restrict { .. } => Some("restrict()"),
        Effect::Elicit(_) => Some("elicitation"),
        Effect::Sequential(effects) | Effect::Parallel(effects) => {
            effects.iter().find_map(route_only_effect)
        },
        Effect::When { body, .. } | Effect::WhenPdp { body, .. } => {
            body.iter().find_map(route_only_effect)
        },
        Effect::Pdp {
            on_allow, on_deny, ..
        } => on_allow
            .iter()
            .chain(on_deny.iter())
            .find_map(route_only_effect),
        Effect::Allow
        | Effect::Deny { .. }
        | Effect::Plugin { .. }
        | Effect::Fetch(_)
        | Effect::Taint { .. }
        | Effect::FieldOp { .. } => None,
    }
}
