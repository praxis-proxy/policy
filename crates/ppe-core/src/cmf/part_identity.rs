// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

// Which content part of a message a request is about, and whether a changed
// message still holds it. The policy runtime reads and writes a route's fields
// through it, and the engine checks with it what plugins returned under either
// dispatch mode, so it lives beside the message types.

use super::constants::{ENTITY_PROMPT, ENTITY_RESOURCE, ENTITY_TOOL};
use super::{ContentPart, Message, MessagePayload, Resource};
use crate::error::PluginViolation;
use crate::hooks::payload::PluginPayload;
use crate::hooks::{HookPhase, lookup_hook_metadata};

// -----------------------------------------------------------------------------
// Constants
// -----------------------------------------------------------------------------

/// Denial code for a structured result that cannot be written safely.
pub const ENVELOPE_REPLACED_CODE: &str = "policy.envelope_replaced";

// -----------------------------------------------------------------------------
// Part Identity
// -----------------------------------------------------------------------------

/// Which content part's envelope was replaced by a non-object value.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReplacedPart {
    /// A [`ToolCall`](super::ToolCall).
    ToolCall,
    /// A [`ToolResult`](super::ToolResult).
    ToolResult,
    /// A [`PromptRequest`](super::PromptRequest).
    PromptRequest,
    /// A [`ResourceReference`](super::ResourceReference).
    ResourceRef,
    /// A [`Resource`](super::Resource).
    Resource,
    /// A [`PromptResult`](super::PromptResult).
    PromptResult,
    /// The text of the message.
    Text,
}

impl std::fmt::Display for ReplacedPart {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ToolCall => f.write_str("ToolCall"),
            Self::ToolResult => f.write_str("ToolResult"),
            Self::PromptRequest => f.write_str("PromptRequest"),
            Self::ResourceRef => f.write_str("ResourceRef"),
            Self::Resource => f.write_str("Resource"),
            Self::PromptResult => f.write_str("PromptResult"),
            Self::Text => f.write_str("Text"),
        }
    }
}

/// A selected envelope cannot accept a result edit.
///
/// Callers must deny the request when its envelope was replaced with a
/// non-object or its resource target is missing or ambiguous.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EnvelopeReplaced {
    /// The content part whose envelope could not be written.
    pub part: ReplacedPart,
    /// Why write-back could not apply the result.
    pub error: EnvelopeError,
}

/// Why an [`EnvelopeReplaced`] write-back failed. The caller denies the
/// request either way; the error only picks the denial's wording.
///
/// [`EnvelopeReplaced`]: EnvelopeReplaced
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EnvelopeError {
    /// The pipeline replaced the envelope as a whole with a non-object value.
    Replaced,
    /// The part the route projected is no longer in the message, for
    /// example because a plugin removed it.
    Removed,
    /// Several parts share the selected identity.
    Ambiguous,
    /// Plugin edits changed the shape needed to locate a field write.
    ShapeChanged,
    /// A plugin added the part after a rule had edited or hidden a value in what
    /// stood in for it.
    Added,
    /// A plugin put a part of the preferred kind where one of the fallback kind
    /// stood in, with another ID, name, or namespace or server.
    NamesAnother,
}

/// The selected part must remain unique before and after plugin execution.
///
/// The default selects nothing, so that the first matching part is used.
#[derive(Clone, Debug, Default)]
pub struct ResultIdentity {
    ambiguous: bool,
    key: Option<PartKey>,
    /// The message had no part of the selected kind, so its text was read.
    text: bool,
    /// The message had a text part when it was read as text.
    had_text: bool,
}

impl ResultIdentity {
    /// The part that a request at `hook_name` is about, as the field rules of
    /// its route read it: the tool call, prompt request or resource reference
    /// before the call, and its result after.
    ///
    /// `None` for a hook of another entity, such as a model's, whose message
    /// may hold any number of calls, for another payload, and for a message
    /// without such a part.
    pub(crate) fn for_hook(hook_name: &str, payload: &dyn PluginPayload) -> Option<Self> {
        let msg = &payload.as_any().downcast_ref::<MessagePayload>()?.message;
        let (identity, _) = Self::select_for_hook(hook_name, msg)?;
        (!identity.is_text()).then_some(identity)
    }

    /// The violation for a `payload` that plugins changed at `hook_name` so that
    /// it no longer holds the part this identity selected, or `None` if it does.
    ///
    /// Parts that shared the identity from the start keep their order, so the
    /// first of them must then be left as it was. A part that stood in for one of
    /// the kind the hook prefers gives way to one of that kind, as it does for
    /// the field rules.
    pub(crate) fn changed_in(
        &self,
        hook_name: &str,
        payload: &dyn PluginPayload,
    ) -> Option<PluginViolation> {
        let Some(payload) = payload.as_any().downcast_ref::<MessagePayload>() else {
            return Some(changed_part_violation(self.removed()));
        };
        let msg = &payload.message;
        let held = match &self.key {
            Some(key) if self.ambiguous => msg
                .content
                .iter()
                .find_map(|part| PartKey::from_part(part, key.kind()).map(|_| part))
                .filter(|part| key.matches(part))
                .map(|_| ())
                .ok_or_else(|| self.removed()),
            _ => self.index(msg).map(|_| ()),
        };
        let now = Self::select_for_hook(hook_name, msg);
        let given_way = now
            .as_ref()
            .and_then(|(now, preferred)| Some((now, self.gives_way_to(now, *preferred)?)));
        match given_way {
            Some((_, Err(names_another))) => Some(changed_part_violation(names_another)),
            Some((now, Ok(_))) if !now.is_ambiguous() => None,
            _ => held.err().map(changed_part_violation),
        }
    }

    /// The part the rules of `hook_name` read in `msg`, and the kind they prefer.
    fn select_for_hook(hook_name: &str, msg: &Message) -> Option<(Self, ReplacedPart)> {
        let meta = lookup_hook_metadata(hook_name)?;
        Some(match (meta.entity_type?, meta.phase) {
            (ENTITY_TOOL, HookPhase::Pre) => {
                (Self::from_tool_call_message(msg), ReplacedPart::ToolCall)
            },
            (ENTITY_TOOL, HookPhase::Post) => (
                Self::from_tool_result_message(msg),
                ReplacedPart::ToolResult,
            ),
            (ENTITY_PROMPT, HookPhase::Pre) => (
                Self::from_prompt_request_message(msg),
                ReplacedPart::PromptRequest,
            ),
            (ENTITY_PROMPT, HookPhase::Post) => {
                (Self::from_prompt_message(msg), ReplacedPart::PromptResult)
            },
            (ENTITY_RESOURCE, HookPhase::Pre) => {
                (Self::from_reference_message(msg), ReplacedPart::ResourceRef)
            },
            (ENTITY_RESOURCE, HookPhase::Post) => {
                (Self::from_resource_message(msg), ReplacedPart::Resource)
            },
            _ => return None,
        })
    }

    fn removed(&self) -> EnvelopeReplaced {
        EnvelopeReplaced {
            part: self.key.as_ref().map_or(ReplacedPart::Text, PartKey::kind),
            error: EnvelopeError::Removed,
        }
    }

    /// Identify the first resource and record whether its URI is unique.
    pub fn from_resource_message(msg: &Message) -> Self {
        Self::select(msg, ReplacedPart::Resource)
    }

    /// Identify the first resource reference by URI.
    pub fn from_reference_message(msg: &Message) -> Self {
        Self::select(msg, ReplacedPart::ResourceRef)
    }

    /// Identify the first prompt result by request ID and prompt name.
    pub fn from_prompt_message(msg: &Message) -> Self {
        Self::select(msg, ReplacedPart::PromptResult)
    }

    /// Identify the preferred prompt request, retaining the tool-call fallback.
    pub fn from_prompt_request_message(msg: &Message) -> Self {
        let kind = if msg
            .content
            .iter()
            .any(|part| matches!(part, ContentPart::PromptRequest { .. }))
        {
            ReplacedPart::PromptRequest
        } else {
            ReplacedPart::ToolCall
        };
        Self::select(msg, kind)
    }

    /// Identify the preferred tool call, retaining the prompt-request fallback.
    pub fn from_tool_call_message(msg: &Message) -> Self {
        let kind = if msg
            .content
            .iter()
            .any(|part| matches!(part, ContentPart::ToolCall { .. }))
        {
            ReplacedPart::ToolCall
        } else {
            ReplacedPart::PromptRequest
        };
        Self::select(msg, kind)
    }

    /// Identify the first tool result by call ID and tool name.
    pub fn from_tool_result_message(msg: &Message) -> Self {
        Self::select(msg, ReplacedPart::ToolResult)
    }

    /// Whether several parts shared the selected identity from the start.
    pub fn is_ambiguous(&self) -> bool {
        self.ambiguous
    }

    /// The kind of the part that takes the place of this one, if `now` is what
    /// the same rules would read in the message as it is now.
    ///
    /// Text gives way to any part. A part of the fallback kind gives way to one of
    /// the `preferred` kind that has its ID and name, and the namespace of a tool
    /// call for the server of a prompt request.
    ///
    /// # Errors
    ///
    /// A part of the `preferred` kind that names another, with
    /// [`EnvelopeError::NamesAnother`].
    pub fn gives_way_to(
        &self,
        now: &Self,
        preferred: ReplacedPart,
    ) -> Option<Result<ReplacedPart, EnvelopeReplaced>> {
        let now = now.key.as_ref()?;
        let kind = now.kind();
        match &self.key {
            Some(key) if kind == preferred && key.kind() != preferred => {
                Some(if key.names_the_same(now) {
                    Ok(kind)
                } else {
                    Err(EnvelopeReplaced {
                        part: kind,
                        error: EnvelopeError::NamesAnother,
                    })
                })
            },
            Some(_) => None,
            None => self.text.then_some(Ok(kind)),
        }
    }

    /// Whether the text of the message was read, for want of a part.
    pub fn is_text(&self) -> bool {
        self.text
    }

    fn select(msg: &Message, kind: ReplacedPart) -> Self {
        let key = msg
            .content
            .iter()
            .find_map(|part| PartKey::from_part(part, kind));
        let ambiguous = key.as_ref().is_some_and(|key| {
            msg.content
                .iter()
                .filter(|part| key.same_address(part))
                .take(2)
                .count()
                > 1
        });
        Self {
            ambiguous,
            text: key.is_none(),
            had_text: key.is_none() && has_text(msg),
            key,
        }
    }

    /// Return the selected resource, or `None` when no resource was selected.
    ///
    /// # Errors
    ///
    /// Refuses a removed target or a URI that was or became ambiguous.
    pub fn resource<'a>(&self, msg: &'a Message) -> Result<Option<&'a Resource>, EnvelopeReplaced> {
        if !matches!(self.key, Some(PartKey::Resource { .. })) {
            return Ok(None);
        }
        let Some(index) = self.index(msg)? else {
            return Ok(None);
        };
        match msg.content.get(index) {
            Some(ContentPart::Resource { content }) => Ok(Some(content)),
            _ => Err(EnvelopeReplaced {
                part: ReplacedPart::Resource,
                error: EnvelopeError::Removed,
            }),
        }
    }

    /// Return the selected part, or `None` when no part was selected.
    ///
    /// # Errors
    ///
    /// Refuses a removed target or one that was or became ambiguous.
    pub fn part<'a>(&self, msg: &'a Message) -> Result<Option<&'a ContentPart>, EnvelopeReplaced> {
        self.index(msg)
            .map(|index| index.and_then(|index| msg.content.get(index)))
    }

    /// The position of the selected part, or `None` when no part was selected.
    ///
    /// # Errors
    ///
    /// Refuses a removed target or one that was or became ambiguous.
    pub fn index(&self, msg: &Message) -> Result<Option<usize>, EnvelopeReplaced> {
        let Some(key) = &self.key else {
            // A plugin may have moved the text into a part of another kind.
            if self.had_text && !has_text(msg) {
                return Err(EnvelopeReplaced {
                    part: ReplacedPart::Text,
                    error: EnvelopeError::Removed,
                });
            }
            return Ok(None);
        };
        let part = key.kind();
        if self.ambiguous {
            return Err(EnvelopeReplaced {
                part,
                error: EnvelopeError::Ambiguous,
            });
        }
        let mut matches = msg
            .content
            .iter()
            .enumerate()
            .filter_map(|(index, part)| key.same_address(part).then_some(index));
        let Some(index) = matches.next() else {
            return Err(EnvelopeReplaced {
                part,
                error: EnvelopeError::Removed,
            });
        };
        if matches.next().is_some() {
            return Err(EnvelopeReplaced {
                part,
                error: EnvelopeError::Ambiguous,
            });
        }
        if !msg.content.get(index).is_some_and(|part| key.matches(part)) {
            return Err(EnvelopeReplaced {
                part,
                error: EnvelopeError::Removed,
            });
        }
        Ok(Some(index))
    }
}

#[derive(Clone, Debug)]
enum PartKey {
    Resource {
        uri: String,
        request_id: String,
    },
    ResourceRef {
        uri: String,
        request_id: String,
    },
    PromptRequest {
        request_id: String,
        name: String,
        server_id: Option<String>,
    },
    ToolCall {
        request_id: String,
        name: String,
        namespace: Option<String>,
    },
    PromptResult {
        request_id: String,
        name: String,
    },
    ToolResult {
        request_id: String,
        name: String,
    },
}

impl PartKey {
    /// Whether a tool call and a prompt request have the same ID and name, and
    /// the tool's namespace is the prompt's server.
    fn names_the_same(&self, other: &Self) -> bool {
        match (self, other) {
            (
                Self::PromptRequest {
                    request_id,
                    name,
                    server_id: group,
                },
                Self::ToolCall {
                    request_id: other_id,
                    name: other_name,
                    namespace: other_group,
                },
            )
            | (
                Self::ToolCall {
                    request_id,
                    name,
                    namespace: group,
                },
                Self::PromptRequest {
                    request_id: other_id,
                    name: other_name,
                    server_id: other_group,
                },
            ) => request_id == other_id && name == other_name && group == other_group,
            _ => false,
        }
    }

    fn same_address(&self, part: &ContentPart) -> bool {
        match (self, part) {
            (Self::Resource { uri, .. }, ContentPart::Resource { content }) => content.uri == *uri,
            (Self::ResourceRef { uri, .. }, ContentPart::ResourceRef { content }) => {
                content.uri == *uri
            },
            _ => self.matches(part),
        }
    }

    fn from_part(part: &ContentPart, kind: ReplacedPart) -> Option<Self> {
        match (kind, part) {
            (ReplacedPart::Resource, ContentPart::Resource { content }) => Some(Self::Resource {
                uri: content.uri.clone(),
                request_id: content.resource_request_id.clone(),
            }),
            (ReplacedPart::ResourceRef, ContentPart::ResourceRef { content }) => {
                Some(Self::ResourceRef {
                    uri: content.uri.clone(),
                    request_id: content.resource_request_id.clone(),
                })
            },
            (ReplacedPart::PromptResult, ContentPart::PromptResult { content }) => {
                Some(Self::PromptResult {
                    request_id: content.prompt_request_id.clone(),
                    name: content.prompt_name.clone(),
                })
            },
            (ReplacedPart::PromptRequest, ContentPart::PromptRequest { content }) => {
                Some(Self::PromptRequest {
                    request_id: content.prompt_request_id.clone(),
                    name: content.name.clone(),
                    server_id: content.server_id.clone(),
                })
            },
            (ReplacedPart::ToolCall, ContentPart::ToolCall { content }) => Some(Self::ToolCall {
                request_id: content.tool_call_id.clone(),
                name: content.name.clone(),
                namespace: content.namespace.clone(),
            }),
            (ReplacedPart::ToolResult, ContentPart::ToolResult { content }) => {
                Some(Self::ToolResult {
                    request_id: content.tool_call_id.clone(),
                    name: content.tool_name.clone(),
                })
            },
            _ => None,
        }
    }

    fn kind(&self) -> ReplacedPart {
        match self {
            Self::Resource { .. } => ReplacedPart::Resource,
            Self::ResourceRef { .. } => ReplacedPart::ResourceRef,
            Self::PromptResult { .. } => ReplacedPart::PromptResult,
            Self::PromptRequest { .. } => ReplacedPart::PromptRequest,
            Self::ToolCall { .. } => ReplacedPart::ToolCall,
            Self::ToolResult { .. } => ReplacedPart::ToolResult,
        }
    }

    fn matches(&self, part: &ContentPart) -> bool {
        match (self, part) {
            (Self::Resource { uri, request_id }, ContentPart::Resource { content }) => {
                content.uri == *uri && content.resource_request_id == *request_id
            },
            (Self::ResourceRef { uri, request_id }, ContentPart::ResourceRef { content }) => {
                content.uri == *uri && content.resource_request_id == *request_id
            },
            (Self::PromptResult { request_id, name }, ContentPart::PromptResult { content }) => {
                content.prompt_request_id == *request_id && content.prompt_name == *name
            },
            (Self::ToolResult { request_id, name }, ContentPart::ToolResult { content }) => {
                content.tool_call_id == *request_id && content.tool_name == *name
            },
            (
                Self::PromptRequest {
                    request_id,
                    name,
                    server_id,
                },
                ContentPart::PromptRequest { content },
            ) => {
                content.prompt_request_id == *request_id
                    && content.name == *name
                    && content.server_id == *server_id
            },
            (
                Self::ToolCall {
                    request_id,
                    name,
                    namespace,
                },
                ContentPart::ToolCall { content },
            ) => {
                content.tool_call_id == *request_id
                    && content.name == *name
                    && content.namespace == *namespace
            },
            _ => false,
        }
    }
}

// -----------------------------------------------------------------------------
// Utilities
// -----------------------------------------------------------------------------

/// The denial for a message that no longer holds the part its request is about.
fn changed_part_violation(changed: EnvelopeReplaced) -> PluginViolation {
    let part = changed.part;
    let reason = match changed.error {
        EnvelopeError::NamesAnother => format!(
            "a plugin added a `{part}` that is read in the place of the part this request is \
             about, but it does not name what the other part named; keep its ID, name, and \
             namespace or server"
        ),
        EnvelopeError::Ambiguous => format!(
            "a plugin changed the message so that the `{part}` this request is about can no \
             longer be told apart from another part; a plugin may add parts, but not copies of it"
        ),
        _ => format!(
            "a plugin removed the `{part}` this request is about, or changed its kind, name, \
             URI or ID; a plugin may change its arguments or content, but not what it names"
        ),
    };
    PluginViolation::new(ENVELOPE_REPLACED_CODE, reason)
}

fn has_text(msg: &Message) -> bool {
    msg.content
        .iter()
        .any(|part| matches!(part, ContentPart::Text { .. }))
}

#[cfg(test)]
#[expect(clippy::expect_used, clippy::indexing_slicing, reason = "tests")]
mod tests {
    use super::*;
    use crate::cmf::constants::{
        HOOK_CMF_LLM_OUTPUT, HOOK_CMF_PROMPT_PRE_INVOKE, HOOK_CMF_TOOL_POST_INVOKE,
        HOOK_CMF_TOOL_PRE_INVOKE,
    };
    use crate::cmf::enums::Role;
    use crate::cmf::{PromptRequest, ToolCall, ToolResult};
    use crate::http_hook::{HOOK_HTTP_REQUEST, HttpPayload};

    // -------------------------------------------------------------------------
    // Tests
    // -------------------------------------------------------------------------

    #[test]
    fn only_the_hooks_of_a_tool_prompt_or_resource_name_a_part() {
        let calls = payload(vec![call("1", "echo"), call("2", "delete")]);

        assert!(
            ResultIdentity::for_hook(HOOK_CMF_TOOL_PRE_INVOKE, &calls).is_some(),
            "a tool call names the tool"
        );
        assert!(
            ResultIdentity::for_hook(HOOK_CMF_LLM_OUTPUT, &calls).is_none(),
            "a model's message may hold any number of calls"
        );
        assert!(
            ResultIdentity::for_hook(HOOK_HTTP_REQUEST, &HttpPayload).is_none(),
            "an HTTP request carries no message"
        );
        assert!(
            ResultIdentity::for_hook("host.custom", &calls).is_none(),
            "a hook without metadata names no part"
        );
        assert!(
            ResultIdentity::for_hook(HOOK_CMF_TOOL_PRE_INVOKE, &payload(vec![text()])).is_none(),
            "a message without the part names none"
        );
    }

    #[test]
    fn a_renamed_call_is_refused_and_an_edited_one_kept() {
        let before = payload(vec![call("1", "echo")]);
        let asked = ResultIdentity::for_hook(HOOK_CMF_TOOL_PRE_INVOKE, &before).expect("a call");
        let mut edited = before.clone();
        if let ContentPart::ToolCall { content } = &mut edited.message.content[0] {
            content
                .arguments
                .insert("city".to_owned(), serde_json::json!("x"));
        }

        assert!(
            asked
                .changed_in(HOOK_CMF_TOOL_PRE_INVOKE, &edited)
                .is_none(),
            "new arguments leave the call it names"
        );
        let renamed = payload(vec![call("1", "delete")]);
        let violation = asked
            .changed_in(HOOK_CMF_TOOL_PRE_INVOKE, &renamed)
            .expect("a renamed call is refused");
        assert_eq!(
            violation.code, ENVELOPE_REPLACED_CODE,
            "the refusal has the code of the field rules"
        );
        assert!(
            violation.reason.contains("`ToolCall`"),
            "the reason names the part: {}",
            violation.reason
        );
        assert!(
            asked
                .changed_in(HOOK_CMF_TOOL_PRE_INVOKE, &HttpPayload)
                .is_some(),
            "a payload of another type holds no call"
        );
    }

    #[test]
    fn a_copy_of_the_call_is_refused() {
        let before = payload(vec![call("1", "echo")]);
        let asked = ResultIdentity::for_hook(HOOK_CMF_TOOL_PRE_INVOKE, &before).expect("a call");
        let copied = payload(vec![call("1", "echo"), call("1", "echo")]);

        let violation = asked
            .changed_in(HOOK_CMF_TOOL_PRE_INVOKE, &copied)
            .expect("a copy is refused");
        assert!(
            violation.reason.contains("told apart"),
            "the reason says the call is ambiguous: {}",
            violation.reason
        );
    }

    #[test]
    fn of_results_alike_from_the_start_the_first_must_stay() {
        let before = payload(vec![result("echo"), result("echo")]);
        let asked = ResultIdentity::for_hook(HOOK_CMF_TOOL_POST_INVOKE, &before).expect("a result");

        assert!(
            asked
                .changed_in(
                    HOOK_CMF_TOOL_POST_INVOKE,
                    &payload(vec![result("echo"), result("x")])
                )
                .is_none(),
            "the first result is the one the request is about"
        );
        assert!(
            asked
                .changed_in(
                    HOOK_CMF_TOOL_POST_INVOKE,
                    &payload(vec![result("x"), result("echo")])
                )
                .is_some(),
            "the first result must keep its identity"
        );
    }

    #[test]
    fn a_part_that_stands_in_gives_way_only_to_the_preferred_kind() {
        let before = payload(vec![prompt("greet")]);
        let asked = ResultIdentity::for_hook(HOOK_CMF_TOOL_PRE_INVOKE, &before).expect("a request");

        assert!(
            asked
                .changed_in(HOOK_CMF_TOOL_PRE_INVOKE, &payload(vec![call("1", "greet")]))
                .is_none(),
            "on a tool's hook a tool call takes the place of a prompt request"
        );
        for other in [call("2", "greet"), call("1", "echo")] {
            let violation = asked
                .changed_in(
                    HOOK_CMF_TOOL_PRE_INVOKE,
                    &payload(vec![prompt("greet"), other]),
                )
                .expect("the call names another");
            assert!(
                violation
                    .reason
                    .contains("does not name what the other part named"),
                "a call in its place keeps its ID and name: {}",
                violation.reason
            );
        }
        assert!(
            asked
                .changed_in(HOOK_CMF_TOOL_PRE_INVOKE, &payload(vec![prompt("other")]))
                .is_some(),
            "a prompt request cannot name another prompt"
        );
        let asked =
            ResultIdentity::for_hook(HOOK_CMF_PROMPT_PRE_INVOKE, &before).expect("a request");
        assert!(
            asked
                .changed_in(
                    HOOK_CMF_PROMPT_PRE_INVOKE,
                    &payload(vec![call("1", "greet")])
                )
                .is_some(),
            "on a prompt's hook a tool call cannot take the place of a prompt request"
        );
    }

    // -------------------------------------------------------------------------
    // Test Utilities
    // -------------------------------------------------------------------------

    fn payload(content: Vec<ContentPart>) -> MessagePayload {
        MessagePayload {
            message: Message::with_content(Role::User, content),
        }
    }

    fn text() -> ContentPart {
        ContentPart::Text {
            text: "hello".to_owned(),
        }
    }

    fn call(id: &str, name: &str) -> ContentPart {
        ContentPart::ToolCall {
            content: ToolCall {
                tool_call_id: id.to_owned(),
                name: name.to_owned(),
                arguments: std::collections::HashMap::new(),
                namespace: None,
            },
        }
    }

    fn result(name: &str) -> ContentPart {
        ContentPart::ToolResult {
            content: ToolResult {
                tool_call_id: "1".to_owned(),
                tool_name: name.to_owned(),
                content: serde_json::json!("done"),
                is_error: false,
            },
        }
    }

    fn prompt(name: &str) -> ContentPart {
        ContentPart::PromptRequest {
            content: PromptRequest {
                prompt_request_id: "1".to_owned(),
                name: name.to_owned(),
                arguments: std::collections::HashMap::new(),
                server_id: None,
            },
        }
    }
}
