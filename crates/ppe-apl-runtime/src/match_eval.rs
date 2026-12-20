// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

// Match evaluation for one message.
//
// Order: route field rules and their write replay, then each match entry in
// layer order, then route authorization. A deny stops the rest, including
// route approval and delegation. Each write batch is applied once and drained.

use std::sync::Arc;

use praxis_policy_apl_cmf::{extract_args, extract_result};
use praxis_policy_apl_core::attributes::AttributeBag;
use praxis_policy_apl_core::evaluator::{Decision, evaluate_effects};
use praxis_policy_apl_core::match_entry::{ContentKind, MatchEntry};
use praxis_policy_apl_core::pipeline::{FieldRule, TaintEvent};
use praxis_policy_apl_core::route::{
    FieldRulesOutcome, FieldSide, RouteDecision, RoutePayload, StructuredInput,
    evaluate_field_rules,
};
use praxis_policy_apl_core::rules::{CompiledRoute, Effect};
use praxis_policy_apl_core::step::{
    DelegationInvoker, DispatchPhase, ElicitationInvoker, PdpResolver, PluginInvoker,
};
use praxis_policy_core::cmf::enums::Role;
use praxis_policy_core::cmf::{Message, MessagePayload, MessageView, ViewAction, ViewKind};
use praxis_policy_core::config::Pattern;
use praxis_policy_core::hooks::payload::PluginPayload as _;
use praxis_policy_core::hooks::trait_def::HookTypeDef;

use crate::cmf_invoker::HookPluginInvoker;
use crate::message_projection::{
    ENVELOPE_REPLACED_CODE, EnvelopeReplaced, Projection, apply_written_paths,
    extract_args_by_identity, extract_args_from_message, extract_result_by_identity,
    extract_result_from_message, part_address_ambiguous, project_content_part, replay_part_writes,
    write_args_by_identity, write_result_back_to_message,
};
use crate::payload_fields::PayloadFields;

/// Run route field rules, then each matching content part, then route authorization.
///
/// Writes from field rules and from each part are applied before the next step.
/// The returned modified flags stay clear: those writes are already in the
/// invoker payload. Route-authorization writes are applied here too, so the
/// handler must not replay them again.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn evaluate_content_matches<H>(
    route: &CompiledRoute,
    phase: DispatchPhase,
    projection: Projection,
    route_payload: &mut RoutePayload,
    bag: &mut AttributeBag,
    invoker: &HookPluginInvoker<H>,
    plugins: &Arc<dyn PluginInvoker>,
    pdp: &Arc<dyn PdpResolver>,
    delegations: &Arc<dyn DelegationInvoker>,
    elicitations: &Arc<dyn ElicitationInvoker>,
    structured_input: bool,
) -> RouteDecision
where
    H: HookTypeDef,
    H::Payload: PayloadFields,
{
    let mut taints = Vec::new();
    let route_fields = match phase {
        DispatchPhase::Pre => {
            evaluate_field_rules(
                &route.args,
                &mut route_payload.args,
                bag,
                plugins,
                phase,
                "args",
            )
            .await
        },
        DispatchPhase::Post => {
            if let Some(result) = route_payload.result.as_mut() {
                evaluate_field_rules(&route.result, result, bag, plugins, phase, "result").await
            } else {
                FieldRulesOutcome {
                    taints: Vec::new(),
                    modified: false,
                    deny: None,
                }
            }
        },
    };
    taints.extend(route_fields.taints);
    if let Some(decision) = route_fields.deny {
        return finish_applied(
            decision,
            taints,
            replay_route_writes(invoker, phase, projection)
                .await
                .map_err(|error| error.reason(block_name(phase))),
        );
    }
    if let Err(error) = replay_route_writes(invoker, phase, projection).await {
        return envelope_decision(error.reason(block_name(phase)), taints);
    }

    let Some(message) = message_of(invoker).await else {
        return route_authorization(
            route,
            phase,
            projection,
            route_payload,
            bag,
            invoker,
            plugins,
            pdp,
            delegations,
            elicitations,
            taints,
        )
        .await;
    };
    let content_len = message.content.len();
    // Later entries select against these names. A field write may redact a
    // resource's display name, and that write must not hide the part from a
    // match that named it.
    let selectors = selector_snapshot(&message);

    for entry in &route.matches {
        let Some(message) = message_of(invoker).await else {
            break;
        };
        if message.content.len() != content_len {
            return envelope_decision(
                format!(
                    "{}: the content list changed before this match entry ran",
                    entry.source
                ),
                taints,
            );
        }
        let selected = selected_indexes(&selectors, entry);
        for index in selected {
            if rules_for(
                entry,
                phase,
                field_side_for(view_kind_at(&message, index), phase),
            )
            .is_empty()
                && auth_for(entry, phase).is_empty()
            {
                continue;
            }
            invoker.set_part_scope(Some(index)).await;
            let halt = run_part(
                entry,
                index,
                content_len,
                phase,
                route_payload,
                bag,
                invoker,
                plugins,
                pdp,
                delegations,
                elicitations,
                structured_input,
                &mut taints,
            )
            .await;
            invoker.set_part_scope(None).await;
            if let Some(decision) = halt {
                return decision;
            }
        }
    }

    route_authorization(
        route,
        phase,
        projection,
        route_payload,
        bag,
        invoker,
        plugins,
        pdp,
        delegations,
        elicitations,
        taints,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn route_authorization<H>(
    route: &CompiledRoute,
    phase: DispatchPhase,
    projection: Projection,
    route_payload: &mut RoutePayload,
    bag: &mut AttributeBag,
    invoker: &HookPluginInvoker<H>,
    plugins: &Arc<dyn PluginInvoker>,
    pdp: &Arc<dyn PdpResolver>,
    delegations: &Arc<dyn DelegationInvoker>,
    elicitations: &Arc<dyn ElicitationInvoker>,
    mut taints: Vec<TaintEvent>,
) -> RouteDecision
where
    H: HookTypeDef,
    H::Payload: PayloadFields,
{
    refresh_route_payload(invoker, phase, projection, route_payload).await;
    // Match writes are already in the shared message. Route predicates read the
    // bag, so replace the route projection there before route authorization.
    bag.clear_prefix("args");
    bag.clear_prefix("result");
    extract_args(&route_payload.args, bag);
    if matches!(phase, DispatchPhase::Post)
        && let Some(result) = route_payload.result.as_ref()
    {
        extract_result(result, bag);
    }
    let effects: &[Effect] = match phase {
        DispatchPhase::Pre => &route.pre_invocation,
        DispatchPhase::Post => &route.post_invocation,
    };
    let auth = evaluate_effects(
        effects,
        bag,
        pdp,
        plugins,
        delegations,
        elicitations,
        phase,
        route_payload,
    )
    .await;
    taints.extend(auth.taints);
    let mut decision = finish_applied(
        auth.decision,
        taints,
        replay_route_writes(invoker, phase, projection)
            .await
            .map_err(|error| error.reason(block_name(phase))),
    );
    decision.constraints = auth.constraints;
    decision.pending = auth.pending;
    decision
}

#[allow(clippy::too_many_arguments)]
async fn run_part<H>(
    entry: &MatchEntry,
    index: usize,
    content_len: usize,
    phase: DispatchPhase,
    route_payload: &RoutePayload,
    bag: &AttributeBag,
    invoker: &HookPluginInvoker<H>,
    plugins: &Arc<dyn PluginInvoker>,
    pdp: &Arc<dyn PdpResolver>,
    delegations: &Arc<dyn DelegationInvoker>,
    elicitations: &Arc<dyn ElicitationInvoker>,
    structured_input: bool,
    taints: &mut Vec<TaintEvent>,
) -> Option<RouteDecision>
where
    H: HookTypeDef,
    H::Payload: PayloadFields,
{
    let Some(message) = message_of(invoker).await else {
        return Some(envelope_decision(
            format!("{}: match evaluation has no message", entry.source),
            taints.clone(),
        ));
    };
    if message.content.len() != content_len || index >= message.content.len() {
        return Some(envelope_decision(
            format!(
                "{}: the content list changed before content index {index}",
                entry.source
            ),
            taints.clone(),
        ));
    }
    if part_address_ambiguous(&message, index) {
        return Some(envelope_decision(
            format!(
                "{}: content index {index} is not a unique part",
                entry.source
            ),
            taints.clone(),
        ));
    }
    let Ok(index_value) = i64::try_from(index) else {
        return Some(envelope_decision(
            format!(
                "{}: content index {index} does not fit in a policy integer",
                entry.source
            ),
            taints.clone(),
        ));
    };
    let Some(part) = message.content.get(index) else {
        return Some(envelope_decision(
            format!(
                "{}: content index {index} is outside the message",
                entry.source
            ),
            taints.clone(),
        ));
    };
    let view = MessageView::new(part, message.role, None, None);
    let kind = view.kind();
    let side = field_side_for(kind, phase);
    let name = view.name().map(str::to_owned);
    let role = view.role();
    let action = view.action();
    let projection = project_content_part(part);

    let mut part_bag = bag_with_view(
        bag,
        kind,
        role,
        action,
        name.as_deref(),
        index_value,
        side,
        &projection,
    );
    let structured = structured_for(
        &route_payload.structured,
        structured_input,
        side,
        kind,
        &projection,
    );
    let mut part_payload = payload_for(side, projection, structured);

    let rules = rules_for(entry, phase, side);
    if !rules.is_empty() {
        let fields = evaluate_field_rules(
            rules,
            side_root(&mut part_payload, side),
            &mut part_bag,
            plugins,
            phase,
            side_name(side),
        )
        .await;
        taints.extend(fields.taints);
        if let Some(decision) = fields.deny {
            return Some(finish_applied(
                decision,
                taints.clone(),
                replay_part(invoker, index, content_len, phase).await,
            ));
        }
        if let Err(reason) = replay_part(invoker, index, content_len, phase).await {
            return Some(envelope_decision(reason, taints.clone()));
        }
        if let Err(reason) = refresh_part(
            invoker,
            index,
            content_len,
            side,
            kind,
            index_value,
            bag,
            &route_payload.structured,
            structured_input,
            &mut part_bag,
            &mut part_payload,
        )
        .await
        {
            return Some(envelope_decision(reason, taints.clone()));
        }
    }

    let effects = auth_for(entry, phase);
    if effects.is_empty() {
        return None;
    }
    let auth = evaluate_effects(
        effects,
        &mut part_bag,
        pdp,
        plugins,
        delegations,
        elicitations,
        phase,
        &mut part_payload,
    )
    .await;
    taints.extend(auth.taints);
    let decision = finish_applied(
        auth.decision,
        taints.clone(),
        replay_part(invoker, index, content_len, phase).await,
    );
    // An allow falls through to the next entry and then to route authorization.
    // A deny, including a failed write-back, stops the message.
    matches!(decision.decision, Decision::Deny { .. }).then_some(decision)
}

async fn refresh_part<H>(
    invoker: &HookPluginInvoker<H>,
    index: usize,
    content_len: usize,
    side: FieldSide,
    kind: ViewKind,
    index_value: i64,
    bag: &AttributeBag,
    structured: &StructuredInput,
    structured_input: bool,
    part_bag: &mut AttributeBag,
    part_payload: &mut RoutePayload,
) -> Result<(), String>
where
    H: HookTypeDef,
    H::Payload: PayloadFields,
{
    let Some(message) = message_of(invoker).await else {
        return Err("match write-back has no message".to_owned());
    };
    if message.content.len() != content_len || index >= message.content.len() {
        return Err(format!(
            "the content list changed before content index {index} was authorized"
        ));
    }
    let Some(part) = message.content.get(index) else {
        return Err(format!(
            "content index {index} is outside the message after authorization"
        ));
    };
    let view = MessageView::new(part, message.role, None, None);
    let name = view.name().map(str::to_owned);
    let projection = project_content_part(part);
    *part_bag = bag_with_view(
        bag,
        kind,
        view.role(),
        view.action(),
        name.as_deref(),
        index_value,
        side,
        &projection,
    );
    *part_payload = payload_for(
        side,
        projection.clone(),
        structured_for(structured, structured_input, side, kind, &projection),
    );
    Ok(())
}

async fn replay_part<H>(
    invoker: &HookPluginInvoker<H>,
    index: usize,
    content_len: usize,
    phase: DispatchPhase,
) -> Result<(), String>
where
    H: HookTypeDef,
    H::Payload: PayloadFields,
{
    let writes = invoker.field_writes(phase).await;
    if writes.is_empty() {
        return Ok(());
    }
    let mut payload = invoker.current_payload().await;
    let Some(message) = payload.as_any_mut().downcast_mut::<MessagePayload>() else {
        return Err("match write-back has no message".to_owned());
    };
    replay_part_writes(&mut message.message, index, content_len, writes)?;
    invoker.replace_payload(payload).await;
    Ok(())
}

async fn replay_route_writes<H>(
    invoker: &HookPluginInvoker<H>,
    phase: DispatchPhase,
    projection: Projection,
) -> Result<(), EnvelopeReplaced>
where
    H: HookTypeDef,
    H::Payload: PayloadFields,
{
    let writes = invoker.field_writes(phase).await;
    if writes.is_empty() {
        return Ok(());
    }
    let mut payload = invoker.current_payload().await;
    let Some(message) = payload.as_any_mut().downcast_mut::<MessagePayload>() else {
        return Ok(());
    };
    let identity = invoker.identity(phase);
    if phase == DispatchPhase::Pre {
        let mut merged = extract_args_by_identity(&message.message, projection, identity)?;
        apply_written_paths(&mut merged, writes, projection, true)?;
        write_args_by_identity(&mut message.message, &merged, projection, identity)?;
    } else {
        let mut merged = extract_result_by_identity(&message.message, projection, identity)?;
        apply_written_paths(&mut merged, writes, projection, false)?;
        write_result_back_to_message(&mut message.message, &merged, projection, identity)?;
    }
    invoker.replace_payload(payload).await;
    Ok(())
}

async fn refresh_route_payload<H>(
    invoker: &HookPluginInvoker<H>,
    phase: DispatchPhase,
    projection: Projection,
    route_payload: &mut RoutePayload,
) where
    H: HookTypeDef,
    H::Payload: PayloadFields,
{
    let Some(message) = message_of(invoker).await else {
        return;
    };
    match phase {
        DispatchPhase::Pre => {
            route_payload.args = extract_args_from_message(&message, projection);
        },
        DispatchPhase::Post => {
            // A generated tool call is edited on the args side during Post.
            route_payload.args = extract_args_from_message(&message, projection);
            if route_payload.result.is_some() {
                route_payload.result = Some(extract_result_from_message(&message, projection).0);
            }
        },
    }
}

async fn message_of<H>(invoker: &HookPluginInvoker<H>) -> Option<Message>
where
    H: HookTypeDef,
    H::Payload: PayloadFields,
{
    let payload = invoker.current_payload().await;
    payload
        .as_any()
        .downcast_ref::<MessagePayload>()
        .map(|message| message.message.clone())
}

/// Kind and name of each part, taken before match entries write.
fn selector_snapshot(message: &Message) -> Vec<(ViewKind, Option<String>)> {
    message
        .content
        .iter()
        .map(|part| {
            let view = MessageView::new(part, message.role, None, None);
            (view.kind(), view.name().map(str::to_owned))
        })
        .collect()
}

fn selected_indexes(selectors: &[(ViewKind, Option<String>)], entry: &MatchEntry) -> Vec<usize> {
    selectors
        .iter()
        .enumerate()
        .filter_map(|(index, (kind, name))| {
            entry_accepts(entry, *kind, name.as_deref(), index).then_some(index)
        })
        .collect()
}

fn entry_accepts(entry: &MatchEntry, kind: ViewKind, name: Option<&str>, index: usize) -> bool {
    if let Some(want) = entry.kind
        && !kinds_match(kind, want)
    {
        return false;
    }
    if let Some(pattern) = &entry.name {
        let Some(name) = name else {
            return false;
        };
        if !Pattern::new(pattern).matches(name) {
            return false;
        }
    }
    if let Some(want) = entry.index
        && want != index
    {
        return false;
    }
    true
}

fn view_kind_at(message: &Message, index: usize) -> ViewKind {
    message
        .content
        .get(index)
        .map(|part| MessageView::new(part, message.role, None, None).kind())
        .unwrap_or(ViewKind::Text)
}

fn field_side_for(kind: ViewKind, phase: DispatchPhase) -> FieldSide {
    match kind {
        ViewKind::ToolCall | ViewKind::PromptRequest | ViewKind::ResourceRef => FieldSide::Args,
        ViewKind::ToolResult | ViewKind::Resource | ViewKind::PromptResult => FieldSide::Result,
        ViewKind::Text
        | ViewKind::Thinking
        | ViewKind::Image
        | ViewKind::Video
        | ViewKind::Audio
        | ViewKind::Document => match phase {
            DispatchPhase::Pre => FieldSide::Args,
            DispatchPhase::Post => FieldSide::Result,
        },
    }
}

fn rules_for(entry: &MatchEntry, phase: DispatchPhase, side: FieldSide) -> &[FieldRule] {
    match (phase, side) {
        (DispatchPhase::Pre, FieldSide::Args) if entry.runs_args_on_pre() => &entry.args,
        (DispatchPhase::Post, FieldSide::Args) if entry.runs_args_on_post() => &entry.args,
        (DispatchPhase::Post, FieldSide::Result) if entry.runs_result_on_post() => &entry.result,
        _ => &[],
    }
}

fn auth_for(entry: &MatchEntry, phase: DispatchPhase) -> &[Effect] {
    match phase {
        DispatchPhase::Pre => &entry.pre_invocation,
        DispatchPhase::Post => &entry.post_invocation,
    }
}

fn side_root(payload: &mut RoutePayload, side: FieldSide) -> &mut serde_json::Value {
    match side {
        FieldSide::Args => &mut payload.args,
        FieldSide::Result => payload.result.get_or_insert(serde_json::Value::Null),
    }
}

fn side_name(side: FieldSide) -> &'static str {
    match side {
        FieldSide::Args => "args",
        FieldSide::Result => "result",
    }
}

fn payload_for(
    side: FieldSide,
    projection: serde_json::Value,
    structured: StructuredInput,
) -> RoutePayload {
    let mut payload = match side {
        FieldSide::Args => RoutePayload::new(projection),
        FieldSide::Result => RoutePayload::with_result(serde_json::Value::Null, projection),
    };
    payload.field_side = Some(side);
    payload.with_structured(structured)
}

fn structured_for(
    base: &StructuredInput,
    enabled: bool,
    side: FieldSide,
    kind: ViewKind,
    projection: &serde_json::Value,
) -> StructuredInput {
    if !enabled {
        return StructuredInput::default();
    }
    let args = (side == FieldSide::Args
        && matches!(kind, ViewKind::ToolCall | ViewKind::PromptRequest)
        && projection.is_object())
    .then(|| Arc::new(projection.clone()));
    let mut structured = StructuredInput::new(base.llm_request().cloned(), args);
    if let (Some(metadata), Some(cedar), Some(provenance)) = (
        base.metadata().cloned(),
        base.cedar_metadata().cloned(),
        base.metadata_provenance().cloned(),
    ) {
        structured = structured.with_metadata(metadata, cedar, provenance);
    }
    structured
}

#[allow(clippy::too_many_arguments)]
fn bag_with_view(
    base: &AttributeBag,
    kind: ViewKind,
    role: Role,
    action: ViewAction,
    name: Option<&str>,
    index: i64,
    side: FieldSide,
    projection: &serde_json::Value,
) -> AttributeBag {
    let mut bag = base.clone();
    bag.clear_prefix("args");
    bag.clear_prefix("result");
    match side {
        FieldSide::Args => extract_args(projection, &mut bag),
        FieldSide::Result => extract_result(projection, &mut bag),
    }
    bag.set("view.kind", kind_name(kind));
    bag.set("view.role", role_name(role));
    bag.set("view.action", action_name(action));
    bag.set("view.index", index);
    if let Some(name) = name {
        bag.set("view.name", name);
    }
    bag
}

fn kinds_match(kind: ViewKind, want: ContentKind) -> bool {
    matches!(
        (kind, want),
        (ViewKind::Text, ContentKind::Text)
            | (ViewKind::Thinking, ContentKind::Thinking)
            | (ViewKind::ToolCall, ContentKind::ToolCall)
            | (ViewKind::ToolResult, ContentKind::ToolResult)
            | (ViewKind::Resource, ContentKind::Resource)
            | (ViewKind::ResourceRef, ContentKind::ResourceRef)
            | (ViewKind::PromptRequest, ContentKind::PromptRequest)
            | (ViewKind::PromptResult, ContentKind::PromptResult)
            | (ViewKind::Image, ContentKind::Image)
            | (ViewKind::Video, ContentKind::Video)
            | (ViewKind::Audio, ContentKind::Audio)
            | (ViewKind::Document, ContentKind::Document)
    )
}

fn kind_name(kind: ViewKind) -> &'static str {
    match kind {
        ViewKind::Text => "text",
        ViewKind::Thinking => "thinking",
        ViewKind::ToolCall => "tool_call",
        ViewKind::ToolResult => "tool_result",
        ViewKind::Resource => "resource",
        ViewKind::ResourceRef => "resource_ref",
        ViewKind::PromptRequest => "prompt_request",
        ViewKind::PromptResult => "prompt_result",
        ViewKind::Image => "image",
        ViewKind::Video => "video",
        ViewKind::Audio => "audio",
        ViewKind::Document => "document",
    }
}

fn role_name(role: Role) -> &'static str {
    match role {
        Role::System => "system",
        Role::Developer => "developer",
        Role::User => "user",
        Role::Assistant => "assistant",
        Role::Tool => "tool",
    }
}

fn action_name(action: ViewAction) -> &'static str {
    match action {
        ViewAction::Read => "read",
        ViewAction::Write => "write",
        ViewAction::Execute => "execute",
        ViewAction::Invoke => "invoke",
        ViewAction::Send => "send",
        ViewAction::Receive => "receive",
        ViewAction::Generate => "generate",
    }
}

fn block_name(phase: DispatchPhase) -> &'static str {
    match phase {
        DispatchPhase::Pre => "args",
        DispatchPhase::Post => "result",
    }
}

fn denied(decision: Decision, taints: Vec<TaintEvent>) -> RouteDecision {
    RouteDecision::applied(decision, taints, Vec::new(), None)
}

fn envelope_decision(reason: String, taints: Vec<TaintEvent>) -> RouteDecision {
    denied(
        Decision::Deny {
            reason: Some(reason),
            rule_source: ENVELOPE_REPLACED_CODE.to_owned(),
        },
        taints,
    )
}

fn finish_applied(
    decision: Decision,
    taints: Vec<TaintEvent>,
    replay: Result<(), String>,
) -> RouteDecision {
    match replay {
        Ok(()) => denied(decision, taints),
        Err(error) => envelope_decision(error, taints),
    }
}
