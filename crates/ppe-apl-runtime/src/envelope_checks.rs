// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

// Missing fields and read-only rewrites would otherwise load successfully
// and silently leave policy intent unenforced on fixed envelopes.

use praxis_policy_core::cmf::constants::{ENTITY_HTTP, ENTITY_PROMPT, ENTITY_RESOURCE};
use praxis_policy_core::visitor::VisitorError;

use praxis_policy_apl_core::match_entry::{ContentKind, MatchEntry};
use praxis_policy_apl_core::pipeline::{FieldRule, ScanKind, Stage};
use praxis_policy_apl_core::rules::{CompiledRoute, Condition, Effect, Expression};

use crate::dispatch_plan::walk_effects;
use crate::message_projection::{
    OPEN_MAP_FIELDS, PROMPT_RESULT_FIELDS, PROMPT_RESULT_READ_ONLY, RESOURCE_FIELDS,
    RESOURCE_READ_ONLY, RESOURCE_REF_FIELDS, RESOURCE_REF_READ_ONLY,
};

// -----------------------------------------------------------------------------
// Constants
// -----------------------------------------------------------------------------

/// The field-path segment that matches at any depth (`**.ssn`).
const RECURSIVE_SEGMENT: &str = "**";

const ICON_FIELD_PATHS: &[&[&str]] = &[
    &["icons"],
    &["icons", "[]"],
    &["icons", "[]", "src"],
    &["icons", "[]", "mime_type"],
    &["icons", "[]", "sizes"],
    &["icons", "[]", "sizes", "[]"],
];

/// Reject field blocks on HTTP routes, whose payload exposes no fields.
///
/// `scope` identifies the configuration declaration in the diagnostic.
///
/// # Errors
///
/// Returns a configuration error for an unsupported field block.
pub(crate) fn reject_field_stages_without_fields(
    entity_type: &str,
    scope: &str,
    layer: &CompiledRoute,
) -> Result<(), VisitorError> {
    if entity_type != ENTITY_HTTP {
        return Ok(());
    }
    let block = if !layer.args.is_empty() {
        "args"
    } else if !layer.result.is_empty() {
        "result"
    } else {
        return Ok(());
    };
    Err(format!(
        "{scope}: an `http:` route cannot declare a `{block}:` block, because a \
         generic HTTP request carries no message for a field path to address. Read the request \
         from the `http.*` attributes under `pre_invocation:` (or `post_invocation:`) instead."
    )
    .into())
}

/// Reject field operations that change fixed envelope identity fields.
///
/// Checks and labels remain permitted. Recursive paths that can address a
/// read-only field or its descendants are also refused.
///
/// # Errors
///
/// Returns a configuration error naming the scope and protected field.
pub(crate) fn reject_writes_to_read_only_fields(
    entity_type: &str,
    scope: &str,
    layer: &CompiledRoute,
) -> Result<(), VisitorError> {
    for envelope in fixed_envelopes(entity_type, layer) {
        for field_use in &envelope.uses {
            if field_use.stages.iter().any(stage_writes)
                && reaches_read_only_descendant(&envelope, field_use)
            {
                return Err(format!(
                    "{scope}: {origin} changes `{field}`, which is read-only on a \
                     `{entity_type}:` route. It identifies what was authorized, so it can be \
                     checked (in a rule, or with a stage such as `str`) but not rewritten.",
                    origin = field_use.origin,
                    field = field_use.field,
                )
                .into());
            }
        }
    }
    Ok(())
}

/// Reject paths that cannot resolve within a fixed resource or prompt envelope.
///
/// Content is opaque; annotation descendants remain addressable. Redaction
/// paths match names without case, while other stages require exact names.
/// Dynamic tool and prompt argument maps are outside this fixed-field check.
///
/// # Errors
///
/// Returns a configuration error for an unknown field or a scalar descendant.
pub(crate) fn reject_unknown_field_paths(
    entity_type: &str,
    scope: &str,
    layer: &CompiledRoute,
) -> Result<(), VisitorError> {
    for envelope in fixed_envelopes(entity_type, layer) {
        let block = envelope.block;
        for field_use in &envelope.uses {
            let ignore_case = matches_without_case(field_use.stages);
            let mut segments = field_use
                .field
                .split(|ch| ch == '.' || (field_use.condition && ch == '['))
                .peekable();
            let recursive = segments
                .peek()
                .is_some_and(|segment| *segment == RECURSIVE_SEGMENT);
            while segments.next_if_eq(&RECURSIVE_SEGMENT).is_some() {}
            let first = segments.next().unwrap_or_default();
            if recursive {
                let has_open_map = envelope
                    .fields
                    .iter()
                    .any(|field| OPEN_MAP_FIELDS.contains(field));
                if has_open_map || first.is_empty() {
                    continue;
                }
            }
            let Some(known) = envelope_field(envelope.fields, first, ignore_case) else {
                // A kindless match with no name can select text or thinking,
                // with or without an index. Any other unknown name, and a
                // descendant of `text`, is still a load error. A known field
                // is checked below.
                let text = envelope_field(&["text"], first, ignore_case).is_some();
                if envelope.allow_scalar_text
                    && text
                    && segments.all(|segment| segment == RECURSIVE_SEGMENT)
                {
                    continue;
                }
                return Err(format!(
                    "{scope}: {origin} names `{field}`, but a `{entity_type}:` `{block}` has no \
                     field `{first}`. Its fields are: {fields}.",
                    origin = field_use.origin,
                    field = field_use.field,
                    fields = envelope.fields.join(", "),
                )
                .into());
            };
            if known == "icons" {
                if field_use.condition && segments.any(|segment| segment != RECURSIVE_SEGMENT) {
                    return Err(format!("{scope}: a condition names `{field}`, but icon descendants are available only to field pipelines", field = field_use.field).into());
                }
                let pattern: Vec<&str> = field_use.field.split('.').collect();
                if ICON_FIELD_PATHS
                    .iter()
                    .any(|path| selector_matches(&pattern, path, ignore_case))
                {
                    continue;
                }
                return Err(format!("{scope}: {origin} names `{field}`, but icons have only src, mime_type and sizes fields", origin = field_use.origin, field = field_use.field).into());
            }
            if segments.any(|segment| segment != RECURSIVE_SEGMENT)
                && !OPEN_MAP_FIELDS.contains(&known)
            {
                return Err(format!(
                    "{scope}: {origin} names `{field}`, but `{first}` holds a single value with \
                     no fields inside it. Address `{first}` as a whole.",
                    origin = field_use.origin,
                    field = field_use.field,
                )
                .into());
            }
        }
    }
    Ok(())
}

/// Match a selector against one fixed schema path. `[]` denotes an array index.
fn selector_matches(pattern: &[&str], path: &[&str], ignore_case: bool) -> bool {
    let Some((segment, rest)) = pattern.split_first() else {
        return path.is_empty();
    };
    if *segment == RECURSIVE_SEGMENT {
        return selector_matches(rest, path, ignore_case)
            || path
                .split_first()
                .is_some_and(|(_, tail)| selector_matches(pattern, tail, ignore_case));
    }
    let Some((key, tail)) = path.split_first() else {
        return false;
    };
    let same = if *key == "[]" {
        segment.parse::<usize>().is_ok()
    } else if ignore_case {
        segment.eq_ignore_ascii_case(key)
    } else {
        *segment == *key
    };
    (same && selector_matches(rest, tail, ignore_case))
        || (*key == "[]" && selector_matches(pattern, tail, ignore_case))
}

/// Whether the full selector can reach a protected value.
fn reaches_read_only_descendant(envelope: &FixedEnvelope<'_>, field: &FieldUse<'_>) -> bool {
    let pattern: Vec<&str> = field.field.split('.').collect();
    if pattern.iter().all(|segment| *segment == RECURSIVE_SEGMENT) {
        return false;
    }
    let ignore_case = matches_without_case(field.stages);
    envelope
        .read_only
        .iter()
        .any(|field| selector_matches(&pattern, &[field], ignore_case))
        || (envelope.read_only.contains(&"icons")
            && ICON_FIELD_PATHS
                .iter()
                .any(|path| selector_matches(&pattern, path, ignore_case)))
}

/// Return the fixed envelopes addressed by a route's field operations.
fn fixed_envelopes<'a>(entity_type: &str, layer: &'a CompiledRoute) -> Vec<FixedEnvelope<'a>> {
    let envelope = |block, rules, fields, read_only| {
        fixed_envelope(
            block,
            fields,
            read_only,
            field_uses(
                rules,
                &layer.pre_invocation,
                &layer.post_invocation,
                block,
                &format!("the `{block}:` block"),
                |phase| format!("a `{phase}:` rule"),
            ),
            false,
        )
    };
    let mut envelopes = match entity_type {
        ENTITY_RESOURCE => vec![
            envelope(
                "args",
                &layer.args,
                RESOURCE_REF_FIELDS,
                RESOURCE_REF_READ_ONLY,
            ),
            envelope("result", &layer.result, RESOURCE_FIELDS, RESOURCE_READ_ONLY),
        ],
        ENTITY_PROMPT => vec![envelope(
            "result",
            &layer.result,
            PROMPT_RESULT_FIELDS,
            PROMPT_RESULT_READ_ONLY,
        )],
        _ => Vec::new(),
    };
    push_match_envelopes(layer, &mut envelopes);
    envelopes
}

/// Add the fixed envelopes a match entry can select.
///
/// The selectable kinds choose the envelopes. A match with no kind can select
/// an embedded resource or prompt result on any message route, so both fixed
/// envelopes apply there too. A match that names only a tool result keeps that
/// open map, and a text match is not a resource envelope.
fn push_match_envelopes<'a>(layer: &'a CompiledRoute, envelopes: &mut Vec<FixedEnvelope<'a>>) {
    for entry in &layer.matches {
        let kindless = entry.kind.is_none();
        let resource_args = matches!(entry.kind, Some(ContentKind::ResourceRef)) || kindless;
        let resource_result = matches!(entry.kind, Some(ContentKind::Resource)) || kindless;
        let prompt_result = matches!(entry.kind, Some(ContentKind::PromptResult)) || kindless;
        // Text and thinking have no name. A kindless match with no name
        // selects them, with or without an index. A name filter cannot.
        let allow_scalar_text = kindless && entry.name.is_none();
        if resource_args {
            envelopes.push(match_envelope(
                entry,
                "args",
                &entry.args,
                RESOURCE_REF_FIELDS,
                RESOURCE_REF_READ_ONLY,
                allow_scalar_text,
            ));
        }
        if resource_result {
            envelopes.push(match_envelope(
                entry,
                "result",
                &entry.result,
                RESOURCE_FIELDS,
                RESOURCE_READ_ONLY,
                allow_scalar_text,
            ));
        }
        if prompt_result {
            envelopes.push(match_envelope(
                entry,
                "result",
                &entry.result,
                PROMPT_RESULT_FIELDS,
                PROMPT_RESULT_READ_ONLY,
                allow_scalar_text,
            ));
        }
    }
}

fn match_envelope<'a>(
    entry: &'a MatchEntry,
    block: &'static str,
    rules: &'a [FieldRule],
    fields: &'static [&'static str],
    read_only: &'static [&'static str],
    allow_scalar_text: bool,
) -> FixedEnvelope<'a> {
    fixed_envelope(
        block,
        fields,
        read_only,
        field_uses(
            rules,
            &entry.pre_invocation,
            &entry.post_invocation,
            block,
            &format!("match entry `{}`", entry.source),
            |phase| format!("match entry `{}` `{phase}:`", entry.source),
        ),
        allow_scalar_text,
    )
}

/// The one place a `FixedEnvelope` is built.
fn fixed_envelope<'a>(
    block: &'static str,
    fields: &'static [&'static str],
    read_only: &'static [&'static str],
    uses: Vec<FieldUse<'a>>,
    allow_scalar_text: bool,
) -> FixedEnvelope<'a> {
    FixedEnvelope {
        block,
        fields,
        read_only,
        uses,
        allow_scalar_text,
    }
}

/// Field paths from one block's rules and the two authorization lists.
///
/// `origin` names the rules. `phase_origin` names a field operation in
/// `pre_invocation` or `post_invocation`. The two callers use different
/// strings, and the load error prints them.
fn field_uses<'a>(
    rules: &'a [FieldRule],
    pre_invocation: &'a [Effect],
    post_invocation: &'a [Effect],
    block: &'static str,
    origin: &str,
    mut phase_origin: impl FnMut(&str) -> String,
) -> Vec<FieldUse<'a>> {
    let mut uses: Vec<FieldUse<'a>> = rules
        .iter()
        .map(|rule| FieldUse {
            condition: false,
            field: &rule.field,
            origin: origin.to_owned(),
            stages: &rule.pipeline.stages,
        })
        .collect();
    for (phase, effects) in [
        ("pre_invocation", pre_invocation),
        ("post_invocation", post_invocation),
    ] {
        walk_effects(effects, &mut |effect| {
            if let Effect::When { condition, .. } = effect {
                condition_fields(condition, block, &mut uses);
            }
            if let Effect::FieldOp { path, stages } = effect {
                stage_condition_fields(stages, block, &mut uses);
                if let Some(field) = path
                    .strip_prefix(block)
                    .and_then(|rest| rest.strip_prefix('.'))
                {
                    uses.push(FieldUse {
                        condition: false,
                        field,
                        origin: phase_origin(phase),
                        stages,
                    });
                }
            }
        });
    }
    for rule in rules {
        stage_condition_fields(&rule.pipeline.stages, block, &mut uses);
    }
    uses
}

fn stage_condition_fields<'a>(
    stages: &'a [Stage],
    block: &'static str,
    uses: &mut Vec<FieldUse<'a>>,
) {
    for stage in stages {
        if let Stage::Redact {
            condition: Some(condition),
        } = stage
        {
            condition_fields(condition, block, uses);
        }
    }
}

fn condition_fields<'a>(
    expression: &'a Expression,
    block: &'static str,
    uses: &mut Vec<FieldUse<'a>>,
) {
    let mut add = |key: &'a str| condition_key_fields(key, block, uses);
    match expression {
        Expression::Condition(condition) => match condition {
            Condition::Comparison { key, .. }
            | Condition::IsTrue { key }
            | Condition::IsFalse { key }
            | Condition::Exists { key } => add(key),
            Condition::InSet {
                value_key, set_key, ..
            } => {
                add(value_key);
                add(set_key);
            },
        },
        Expression::And(expressions) | Expression::Or(expressions) => {
            for expression in expressions {
                condition_fields(expression, block, uses);
            }
        },
        Expression::Not(expression) => condition_fields(expression, block, uses),
        Expression::Always => {},
    }
}

fn condition_key_fields<'a>(key: &'a str, block: &'static str, uses: &mut Vec<FieldUse<'a>>) {
    let mut add = |reference: &'a str| {
        if let Some(field) = reference
            .strip_prefix(block)
            .and_then(|key| key.strip_prefix('.'))
        {
            uses.push(FieldUse {
                condition: true,
                field,
                origin: "a condition".to_owned(),
                stages: &[],
            });
        }
    };
    add(key);
    let mut rest = key;
    while let Some((_, after_open)) = rest.split_once('[') {
        let Some((operand, tail)) = after_open.split_once(']') else {
            break;
        };
        add(operand.trim());
        rest = tail;
    }
}

/// One block's field uses and the fixed envelope they address.
struct FixedEnvelope<'a> {
    block: &'static str,
    fields: &'static [&'static str],
    read_only: &'static [&'static str],
    uses: Vec<FieldUse<'a>>,
    /// The match can select text or thinking, so the scalar `text` path is
    /// not an unknown resource or prompt field. That holds for a kindless
    /// match with no name, whether or not it sets `index`. A name filter
    /// cannot select those parts.
    allow_scalar_text: bool,
}

/// Whether the path contains a stage that matches keys without case.
fn matches_without_case(stages: &[Stage]) -> bool {
    stages
        .iter()
        .any(|stage| matches!(stage, Stage::Redact { .. }))
}

/// Resolve an envelope name using the stage's case-matching contract.
fn envelope_field(
    fields: &'static [&'static str],
    name: &str,
    ignore_case: bool,
) -> Option<&'static str> {
    if ignore_case {
        let name = name.to_lowercase();
        fields.iter().copied().find(|f| f.to_lowercase() == name)
    } else {
        fields.iter().copied().find(|f| *f == name)
    }
}

/// One field path addressed in an envelope, where it was written, and the
/// stages applied to it.
struct FieldUse<'a> {
    condition: bool,
    field: &'a str,
    origin: String,
    stages: &'a [Stage],
}

/// Whether a field-pipeline stage can change the value it is applied to. A
/// plugin counts as changing it, since it may rewrite the value.
fn stage_writes(stage: &Stage) -> bool {
    match stage {
        Stage::Mask { .. }
        | Stage::Redact { .. }
        | Stage::Omit
        | Stage::Hash
        | Stage::Plugin { .. }
        | Stage::Scan {
            kind: ScanKind::PiiRedact,
        } => true,
        Stage::Type(_)
        | Stage::Regex { .. }
        | Stage::Validate { .. }
        | Stage::Length { .. }
        | Stage::Range { .. }
        | Stage::Enum { .. }
        | Stage::Taint { .. }
        | Stage::Scan {
            kind: ScanKind::PiiDetect | ScanKind::InjectionScan,
        } => false,
    }
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "tests assert on known-good config")]
mod tests {
    use super::{reject_unknown_field_paths, reject_writes_to_read_only_fields};
    use praxis_policy_apl_core::match_entry::ContentKind;
    use praxis_policy_apl_core::parser::compile_policy_block_value;
    use praxis_policy_core::cmf::ViewKind;
    use praxis_policy_core::cmf::constants::{ENTITY_LLM, ENTITY_RESOURCE, ENTITY_TOOL};

    // -----------------------------------------------------------------------------
    // Tests
    // -----------------------------------------------------------------------------

    #[test]
    fn a_resource_match_rejects_an_unknown_field_and_a_read_only_rewrite() {
        let unknown = compiled("match:\n  - kind: resource\n    result:\n      ssn: redact\n");
        let err = reject_unknown_field_paths(ENTITY_RESOURCE, "route", &unknown).unwrap_err();
        assert!(err.to_string().contains("ssn"), "{err}");

        let rewrite = compiled("match:\n  - kind: resource\n    result:\n      uri: redact\n");
        let err =
            reject_writes_to_read_only_fields(ENTITY_RESOURCE, "route", &rewrite).unwrap_err();
        assert!(err.to_string().contains("uri"), "{err}");
    }

    #[test]
    fn an_index_match_keeps_unnamed_text_and_rejects_a_name_or_a_typo() {
        let text = compiled("match:\n  - index: 0\n    result:\n      text: redact\n");
        reject_unknown_field_paths(ENTITY_RESOURCE, "route", &text).unwrap();

        let typo = compiled("match:\n  - index: 0\n    result:\n      urii: redact\n");
        let err = reject_unknown_field_paths(ENTITY_RESOURCE, "route", &typo).unwrap_err();
        assert!(err.to_string().contains("urii"), "{err}");

        let named = compiled(
            "match:\n  - index: 0\n    name: \"hr://employees\"\n    result:\n      text: redact\n",
        );
        let err = reject_unknown_field_paths(ENTITY_RESOURCE, "route", &named).unwrap_err();
        assert!(err.to_string().contains("text"), "{err}");

        let uri = compiled("match:\n  - index: 1\n    result:\n      uri: redact\n");
        let err = reject_writes_to_read_only_fields(ENTITY_RESOURCE, "route", &uri).unwrap_err();
        assert!(err.to_string().contains("uri"), "{err}");
    }

    #[test]
    fn an_unfiltered_match_keeps_scalar_text_on_a_resource_route_and_a_tool_route() {
        let route = compiled("match:\n  - result:\n      text: redact\n");
        reject_unknown_field_paths(ENTITY_RESOURCE, "route", &route).unwrap();
        reject_unknown_field_paths(ENTITY_TOOL, "route", &route).unwrap();

        let named =
            compiled("match:\n  - name: \"hr://employees\"\n    result:\n      text: redact\n");
        let err = reject_unknown_field_paths(ENTITY_RESOURCE, "route", &named).unwrap_err();
        assert!(err.to_string().contains("text"), "{err}");

        let nested = compiled("match:\n  - result:\n      text.more: redact\n");
        let err = reject_unknown_field_paths(ENTITY_TOOL, "route", &nested).unwrap_err();
        assert!(err.to_string().contains("text"), "{err}");
    }

    #[test]
    fn a_text_match_on_a_resource_route_is_not_the_resource_envelope() {
        let route = compiled("match:\n  - kind: text\n    result:\n      text: redact\n");
        reject_unknown_field_paths(ENTITY_RESOURCE, "route", &route).unwrap();
    }

    #[test]
    fn an_unfiltered_tool_match_rejects_a_resource_content_descendant() {
        let route = compiled("match:\n  - result:\n      content.typo: redact\n");
        let err = reject_unknown_field_paths(ENTITY_TOOL, "route", &route).unwrap_err();
        assert!(err.to_string().contains("content"), "{err}");

        let open = compiled("match:\n  - kind: tool_result\n    result:\n      temp: redact\n");
        reject_unknown_field_paths(ENTITY_TOOL, "route", &open).unwrap();
    }

    #[test]
    fn content_kind_and_view_kind_serialize_to_the_same_names() {
        for kind in every_content_kind() {
            let view = view_kind_for(kind);
            assert_eq!(
                serde_json::to_value(kind).unwrap(),
                serde_json::to_value(view).unwrap()
            );
            assert_eq!(content_kind_for(view), kind);
            assert_eq!(kind.is_text(), view.is_text());
            assert_eq!(kind.is_media(), view.is_media());
            assert_eq!(kind.is_tool(), view.is_tool());
            assert_eq!(kind.is_resource(), view.is_resource());
            assert_eq!(kind.is_prompt(), view.is_prompt());
            assert_eq!(kind.has_name(), !(view.is_text() || view.is_media()));
        }
    }

    #[test]
    fn a_tool_call_match_keeps_an_open_argument_map() {
        let route = compiled("match:\n  - kind: tool_call\n    args:\n      salary: redact\n");
        reject_unknown_field_paths(ENTITY_LLM, "route", &route).unwrap();
    }

    #[test]
    fn a_kindless_named_match_must_fit_prompt_results_on_every_message_route() {
        let route = compiled("match:\n  - name: summarize\n    result:\n      uri: redact\n");
        for entity_type in [ENTITY_LLM, ENTITY_TOOL, ENTITY_RESOURCE] {
            let err = reject_unknown_field_paths(entity_type, "route", &route).unwrap_err();
            assert!(err.to_string().contains("uri"), "{err}");
        }
    }

    #[test]
    fn a_kindless_named_match_rejects_a_dynamic_tool_argument_field() {
        let route =
            compiled("match:\n  - name: get_compensation\n    args:\n      salary: redact\n");
        let err = reject_unknown_field_paths(ENTITY_LLM, "route", &route).unwrap_err();
        assert!(err.to_string().contains("salary"), "{err}");
    }

    // -----------------------------------------------------------------------------
    // Test Utilities
    // -----------------------------------------------------------------------------

    fn compiled(yaml: &str) -> praxis_policy_apl_core::rules::CompiledRoute {
        let value: serde_yaml::Value = serde_yaml::from_str(yaml).unwrap();
        compile_policy_block_value("route", &value).unwrap()
    }

    fn every_content_kind() -> [ContentKind; 12] {
        [
            ContentKind::Text,
            ContentKind::Thinking,
            ContentKind::ToolCall,
            ContentKind::ToolResult,
            ContentKind::Resource,
            ContentKind::ResourceRef,
            ContentKind::PromptRequest,
            ContentKind::PromptResult,
            ContentKind::Image,
            ContentKind::Video,
            ContentKind::Audio,
            ContentKind::Document,
        ]
    }

    fn view_kind_for(kind: ContentKind) -> ViewKind {
        match kind {
            ContentKind::Text => ViewKind::Text,
            ContentKind::Thinking => ViewKind::Thinking,
            ContentKind::ToolCall => ViewKind::ToolCall,
            ContentKind::ToolResult => ViewKind::ToolResult,
            ContentKind::Resource => ViewKind::Resource,
            ContentKind::ResourceRef => ViewKind::ResourceRef,
            ContentKind::PromptRequest => ViewKind::PromptRequest,
            ContentKind::PromptResult => ViewKind::PromptResult,
            ContentKind::Image => ViewKind::Image,
            ContentKind::Video => ViewKind::Video,
            ContentKind::Audio => ViewKind::Audio,
            ContentKind::Document => ViewKind::Document,
        }
    }

    fn content_kind_for(kind: ViewKind) -> ContentKind {
        match kind {
            ViewKind::Text => ContentKind::Text,
            ViewKind::Thinking => ContentKind::Thinking,
            ViewKind::ToolCall => ContentKind::ToolCall,
            ViewKind::ToolResult => ContentKind::ToolResult,
            ViewKind::Resource => ContentKind::Resource,
            ViewKind::ResourceRef => ContentKind::ResourceRef,
            ViewKind::PromptRequest => ContentKind::PromptRequest,
            ViewKind::PromptResult => ContentKind::PromptResult,
            ViewKind::Image => ContentKind::Image,
            ViewKind::Video => ContentKind::Video,
            ViewKind::Audio => ContentKind::Audio,
            ViewKind::Document => ContentKind::Document,
        }
    }
}
