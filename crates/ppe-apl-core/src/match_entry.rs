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

/// Which field side a kind uses.
///
/// `TextLike` is text or media: `args` before the call, `result` after it.
enum KindSide {
    Args,
    Result,
    TextLike,
}

impl ContentKind {
    /// Whether this is a tool-related kind.
    pub fn is_tool(self) -> bool {
        matches!(self, Self::ToolCall | Self::ToolResult)
    }

    /// Whether this is a resource-related kind.
    pub fn is_resource(self) -> bool {
        matches!(self, Self::Resource | Self::ResourceRef)
    }

    /// Whether this is a prompt-related kind.
    pub fn is_prompt(self) -> bool {
        matches!(self, Self::PromptRequest | Self::PromptResult)
    }

    /// Whether this is a media kind (image, video, audio, document).
    pub fn is_media(self) -> bool {
        matches!(
            self,
            Self::Image | Self::Video | Self::Audio | Self::Document
        )
    }

    /// Whether this is a text kind (text or thinking).
    pub fn is_text(self) -> bool {
        matches!(self, Self::Text | Self::Thinking)
    }

    /// Tool, resource, and prompt parts have a name.
    ///
    /// Text, thinking, and media parts do not. `MessageView::name()` is `None` for them.
    pub fn has_name(self) -> bool {
        !(self.is_text() || self.is_media())
    }

    /// A tool call, a prompt request, or a resource reference.
    ///
    /// These parts still carry arguments on the post side.
    pub(crate) fn carries_args(self) -> bool {
        matches!(self.side(), KindSide::Args)
    }

    /// A tool result, a resource, or a prompt result.
    ///
    /// These parts use `result:` even on the input hook.
    pub(crate) fn carries_result(self) -> bool {
        matches!(self.side(), KindSide::Result)
    }

    /// The field side this kind carries in one authorization phase.
    ///
    /// Tool calls, prompt requests, and resource references stay on `args` in
    /// both phases. Tool results, resources, and prompt results stay on
    /// `result`. Text and media use `args` before the call and `result` after it.
    pub(crate) fn field_side(self, phase: &str) -> &'static str {
        match self.side() {
            KindSide::Args => "args",
            KindSide::Result => "result",
            KindSide::TextLike => {
                if phase == "post_invocation" {
                    "result"
                } else {
                    "args"
                }
            },
        }
    }

    fn side(self) -> KindSide {
        match self {
            Self::ToolCall | Self::PromptRequest | Self::ResourceRef => KindSide::Args,
            Self::ToolResult | Self::Resource | Self::PromptResult => KindSide::Result,
            Self::Text
            | Self::Thinking
            | Self::Image
            | Self::Video
            | Self::Audio
            | Self::Document => KindSide::TextLike,
        }
    }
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
        !self.args.is_empty() && self.kind.is_none_or(|kind| !kind.carries_result())
    }

    /// Whether this entry's `args:` rules also run on the post side.
    ///
    /// A generated tool call, a prompt request, or a resource reference is still
    /// an argument-bearing part on Post. An entry that names no kind can select
    /// one of those parts, so its `args:` rules register the post handler too.
    #[must_use]
    pub fn runs_args_on_post(&self) -> bool {
        !self.args.is_empty() && self.kind.is_none_or(ContentKind::carries_args)
    }

    /// Whether this entry's `result:` rules run on the pre side.
    ///
    /// A tool result, a resource, and a prompt result use `result:` even on the
    /// input hook. An entry that names no kind can select one of those parts.
    #[must_use]
    pub fn runs_result_on_pre(&self) -> bool {
        !self.result.is_empty() && self.kind.is_none_or(ContentKind::carries_result)
    }

    /// Whether this entry's `result:` rules run on the post side.
    ///
    /// Tool calls, prompt requests, and resource references use `args:` instead.
    #[must_use]
    pub fn runs_result_on_post(&self) -> bool {
        !self.result.is_empty() && self.kind.is_none_or(|kind| !kind.carries_args())
    }

    /// The field block this kind never runs.
    ///
    /// `Some("args")` when `args:` is set on a tool result, a resource, or a
    /// prompt result. `Some("result")` when `result:` is set on a tool call, a
    /// prompt request, or a resource reference. An entry that names no kind can
    /// select either side, so it returns `None`. A block that runs on only one
    /// phase also returns `None`.
    #[must_use]
    pub fn unrunnable_field_block(&self) -> Option<&'static str> {
        self.kind?;
        if !self.args.is_empty() && !self.runs_args_on_pre() && !self.runs_args_on_post() {
            return Some("args");
        }
        if !self.result.is_empty() && !self.runs_result_on_pre() && !self.runs_result_on_post() {
            return Some("result");
        }
        None
    }

    /// Record the phases whose handlers must be installed for this entry.
    ///
    /// A tool-call `args:` block registers the post handler, because that is the
    /// hook that receives a generated call. A `tool_result`, a `resource`, or a
    /// `prompt_result` can also sit in the message on the input hook, and it
    /// still uses `result:`, so that block registers the pre handler too.
    /// Authorization effects register the phase they are written in even when
    /// the entry has no field rules.
    pub fn declare_phases(&self, set: &mut PhaseSet) {
        if self.runs_args_on_pre() || self.runs_result_on_pre() {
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
    let mut name = None;
    effect.any(|effect| {
        name = match effect {
            Effect::Delegate(_) => Some("delegate()"),
            Effect::Restrict { .. } => Some("restrict()"),
            Effect::Elicit(_) => Some("elicitation"),
            _ => None,
        };
        name.is_some()
    });
    name
}
