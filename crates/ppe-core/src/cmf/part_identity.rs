// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

// Which content part of a message a request is about, and whether a changed
// message still holds it. The policy runtime reads and writes a route's fields
// through it, so it lives beside the message types that both crates share.

use super::{ContentPart, Message, Resource};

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

    /// The kind of the part that is missing here and that `now` has, if `now`
    /// is what the same rules would read in the message as it is now.
    ///
    /// Text gives way to any part, and a part of the fallback kind to one of the
    /// `preferred` kind.
    pub fn gives_way_to(&self, now: &Self, preferred: ReplacedPart) -> Option<ReplacedPart> {
        let kind = now.key.as_ref()?.kind();
        let gives_way = match &self.key {
            Some(key) => kind == preferred && key.kind() != preferred,
            None => self.text,
        };
        gives_way.then_some(kind)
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

fn has_text(msg: &Message) -> bool {
    msg.content
        .iter()
        .any(|part| matches!(part, ContentPart::Text { .. }))
}
