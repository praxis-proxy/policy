// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

// `ElicitationPluginInvoker` — `praxis-policy-apl-core::ElicitationInvoker` impl
// bound to the `ElicitationHook` family. Drives dispatch off a
// pre-resolved [`RouteDispatchPlan::elicitation_entries`] and forwards
// to `PolicyEngine::invoke_entries::<ElicitationHook>(...)`.
//
// # When this runs
//
// The praxis-policy-apl-core evaluator calls one of the three trait methods per
// `Effect::Elicit` it walks, across the lifetime of one elicitation:
//
//   * `dispatch(step, resolved_from)` — first arrival. Builds an
//     `ElicitationPayload` in `Dispatch` mode and invokes the named
//     handler, which registers the intent / opens the backchannel and
//     returns the correlation id + pending metadata.
//   * `check(step, id, resolved_from)` — every retry. `Check` mode; the
//     handler reports the current status without blocking.
//   * `validate(step, id, resolved_from)` — once resolved. `Validate`
//     mode; the handler verifies the response is genuine.
//
// Check and validate carry the approver the live request selects in
// `from`, so a channel can refuse an id dispatched to someone else.
//
// All three resolve the handler the same way delegation does — `name →
// entry` off the plan (`step.plugin_name`). Elicitation routes by plugin
// name, not `(kind, channel)`; `channel` is only an audit label.
//
// # Shared extensions
//
// Like `DelegationPluginInvoker`, this carries the request's shared
// `Extensions` so the handler can read identity (the approver, the
// subject) through the normal hook extensions argument. Get the handle
// via `CmfPluginInvoker::extensions_arc()`.

use std::sync::Arc;

use async_trait::async_trait;
use tokio::sync::Mutex;

use praxis_policy_core::elicitation::{
    BINDING_MISMATCH_CODE, CHANNEL_FAILURE_CODES, ElicitationHook, ElicitationOp,
    ElicitationOutcomeKind, ElicitationPayload, ElicitationStatusKind, STORE_UNAVAILABLE_CODE,
    UNKNOWN_ID_CODE,
};
use praxis_policy_core::engine::PolicyEngine;
use praxis_policy_core::hooks::payload::Extensions;
use praxis_policy_core::plugin::PluginMode;

use praxis_policy_apl_core::step::{
    ElicitStep, ElicitationDispatch, ElicitationError, ElicitationInvoker, ElicitationOutcome,
    ElicitationStatus, ElicitationValidation,
};

use crate::dispatch_plan::RouteDispatchPlan;

/// Bridges APL elicitation-step dispatch (`require_approval(...)`,
/// `confirm(...)`, …) to PPE `ElicitationHook` plugins.
pub struct ElicitationPluginInvoker {
    engine: Arc<PolicyEngine>,
    /// Same `Arc<Mutex<Extensions>>` as the CMF invoker for this request,
    /// so the handler reads the same identity the policy evaluated against.
    extensions: Arc<Mutex<Extensions>>,
    /// Pre-resolved per-route elicitation lineup (`name → entry`).
    plan: Arc<RouteDispatchPlan>,
    route_key: String,
    tool: String,
    requester: String,
    peek: bool,
}

impl ElicitationPluginInvoker {
    /// Construct an invoker bound to the request's shared extensions and
    /// the route's pre-resolved dispatch plan. Take the extensions Arc
    /// from `CmfPluginInvoker::extensions_arc()` so this and the CMF
    /// invoker see the same Extensions.
    pub fn new(
        engine: Arc<PolicyEngine>,
        extensions: Arc<Mutex<Extensions>>,
        plan: Arc<RouteDispatchPlan>,
    ) -> Self {
        Self {
            engine,
            extensions,
            plan,
            route_key: String::new(),
            tool: String::new(),
            requester: String::new(),
            peek: false,
        }
    }

    /// Attach the selected route, live tool, and requester for approval binding.
    pub fn with_context(
        mut self,
        route_key: String,
        tool: String,
        requester: String,
        peek: bool,
    ) -> Self {
        self.route_key = route_key;
        self.tool = tool;
        self.requester = requester;
        self.peek = peek;
        self
    }

    /// Resolve the route's `elicit` entry for `plugin_name`. A plugin without one
    /// is not registered, or could not be built for the route. That is `Rejected`,
    /// not `NotFound`: under `on_error: continue`, going on would drop the approval.
    fn entry_for(
        &self,
        op: &str,
        plugin_name: &str,
    ) -> Result<praxis_policy_core::registry::HookEntry, ElicitationError> {
        self.plan
            .elicitation_entries
            .get(plugin_name)
            .cloned()
            .ok_or_else(|| ElicitationError::Rejected {
                code: praxis_policy_apl_core::step::elicitation_codes::INVALID.to_owned(),
                reason: format!(
                    "{op}: plugin `{plugin_name}` is not registered for approvals, or could not \
                     be started for this route"
                ),
            })
    }

    /// Common dispatch: invoke the resolved entry with `payload`, returns
    /// the resolved `ElicitationPayload` on allow, or an
    /// `ElicitationError` on a handler deny / missing payload. `op` names
    /// the operation (`"dispatch"` / `"check"` / `"validate"`) so a
    /// failure reads accurately rather than always saying "dispatch".
    async fn invoke(
        &self,
        op: &str,
        plugin_name: &str,
        payload: ElicitationPayload,
    ) -> Result<ElicitationPayload, ElicitationError> {
        let entry = self.entry_for(op, plugin_name)?;
        // The load checks this too, but an application can register the plugin
        // after it.
        let mode = entry.plugin_ref.trusted_config().mode;
        if can_drop_the_answer(mode) {
            return Err(ElicitationError::Rejected {
                code: praxis_policy_apl_core::step::elicitation_codes::INVALID.to_owned(),
                reason: format!(
                    "{op}: plugin `{plugin_name}` uses mode `{mode}`, which can drop its \
                     answer; use `sequential`"
                ),
            });
        }
        // Turned off by an error under `on_error: disable`, not by its author.
        // Going on without it would drop the approval from every later call.
        let turned_off = || {
            (mode != PluginMode::Disabled && entry.plugin_ref.is_disabled()).then(|| {
                ElicitationError::Rejected {
                    code: praxis_policy_apl_core::step::elicitation_codes::INVALID.to_owned(),
                    reason: format!("{op}: an earlier error turned plugin `{plugin_name}` off"),
                }
            })
        };
        if let Some(off) = turned_off() {
            return Err(off);
        }
        let current_extensions = self.extensions.lock().await.clone();

        let (result, _bg) = self
            .engine
            .invoke_entries::<ElicitationHook>(
                std::slice::from_ref(&entry),
                payload,
                current_extensions,
                None,
            )
            .await;
        // Another request's error may have turned it off since. One of its own
        // is in `errors`.
        if result.errors.is_empty()
            && let Some(off) = turned_off()
        {
            return Err(off);
        }

        // A check or validate judges whether an approval holds, for an id the
        // caller presented or one just dispatched. Only a channel that could
        // not be reached may follow `on_error` there; any other failure leaves
        // the approval unproven, so it denies.
        let judging = op != "dispatch";
        if !result.continue_processing {
            return Err(match result.violation {
                Some(v) => {
                    let reason = format!("{op}: plugin `{plugin_name}` halted: {}", v.reason);
                    if v.code == STORE_UNAVAILABLE_CODE {
                        ElicitationError::StoreUnavailable {
                            code: v.code,
                            reason,
                        }
                    } else if v.code == UNKNOWN_ID_CODE
                        || v.code == BINDING_MISMATCH_CODE
                        || (judging && !CHANNEL_FAILURE_CODES.contains(&v.code.as_str()))
                    {
                        ElicitationError::Rejected {
                            code: v.code,
                            reason,
                        }
                    } else {
                        ElicitationError::HandlerViolation {
                            code: v.code,
                            reason,
                        }
                    }
                },
                None => unproven(
                    judging,
                    format!("{op}: plugin `{plugin_name}` halted without violation detail"),
                ),
            });
        }

        ElicitationPayload::from_pipeline_result(&result).ok_or_else(|| {
            unproven(
                judging,
                format!("{op}: plugin `{plugin_name}` returned allow but no ElicitationPayload"),
            )
        })
    }
}

/// Whether PPE can lose what an elicitation plugin says in this `mode`.
///
/// The plugin answers by changing the payload, or by denying when, say, the
/// approval state is lost. Only `sequential` keeps both. When either is dropped
/// while the approval is asked for, a step with `on_error: continue` lets the
/// request go on. A plugin with `mode: disabled` is never asked, so it
/// has no answer to lose.
pub(crate) fn can_drop_the_answer(mode: PluginMode) -> bool {
    !matches!(mode, PluginMode::Sequential | PluginMode::Disabled)
}

/// A plugin failure with no code. On a check or validate it denies as
/// invalid; on dispatch it stays a handler error that follows `on_error`.
fn unproven(judging: bool, reason: String) -> ElicitationError {
    if judging {
        ElicitationError::Rejected {
            code: praxis_policy_apl_core::step::elicitation_codes::INVALID.to_owned(),
            reason,
        }
    } else {
        ElicitationError::Handler(reason)
    }
}

/// Map a step's optional channel/purpose/scope/timeout onto the payload's
/// input builders. Shared by all three operations.
fn apply_step_inputs(mut payload: ElicitationPayload, step: &ElicitStep) -> ElicitationPayload {
    if let Some(purpose) = &step.purpose {
        payload = payload.with_purpose(purpose.clone());
    }
    if let Some(scope) = &step.scope {
        payload = payload.with_scope(scope.clone());
    }
    if let Some(timeout) = &step.timeout {
        payload = payload.with_timeout(timeout.clone());
    }
    if let Some(channel) = &step.channel {
        payload = payload.with_channel(channel.clone());
    }
    payload
}

#[async_trait]
impl ElicitationInvoker for ElicitationPluginInvoker {
    async fn dispatch(
        &self,
        step: &ElicitStep,
        resolved_from: &str,
    ) -> Result<ElicitationDispatch, ElicitationError> {
        let payload = apply_step_inputs(
            ElicitationPayload::new(ElicitationOp::Dispatch, step.kind.as_str(), resolved_from),
            step,
        )
        .with_binding(&self.route_key, &self.tool, &self.requester);
        let out = self.invoke("dispatch", &step.plugin_name, payload).await?;

        // The handler must mint an id on dispatch.
        let id = out.id.ok_or_else(|| {
            ElicitationError::Handler(format!(
                "dispatch: plugin `{}` dispatched without returning an id",
                step.plugin_name
            ))
        })?;
        Ok(ElicitationDispatch {
            id,
            approver: out.approver,
            intent_id: out.intent_id,
            expires_at: out.expires_at,
        })
    }

    async fn check(
        &self,
        step: &ElicitStep,
        id: &str,
        resolved_from: &str,
    ) -> Result<ElicitationStatus, ElicitationError> {
        let payload = apply_step_inputs(
            ElicitationPayload::new(ElicitationOp::Check, step.kind.as_str(), resolved_from)
                .with_elicitation_id(id),
            step,
        )
        .with_binding(&self.route_key, &self.tool, &self.requester);
        let out = self.invoke("check", &step.plugin_name, payload).await?;

        match out.status {
            Some(ElicitationStatusKind::Pending) | None => Ok(ElicitationStatus::Pending),
            Some(ElicitationStatusKind::Expired) => Ok(ElicitationStatus::Expired),
            Some(ElicitationStatusKind::Resolved) => {
                // Resolved must carry an outcome; default to Denied
                // (fail-safe — never silently treat as approved).
                let outcome = match out.outcome {
                    Some(ElicitationOutcomeKind::Approved) => ElicitationOutcome::Approved,
                    Some(ElicitationOutcomeKind::Denied) | None => ElicitationOutcome::Denied,
                };
                Ok(ElicitationStatus::Resolved { outcome })
            },
        }
    }

    async fn validate(
        &self,
        step: &ElicitStep,
        id: &str,
        resolved_from: &str,
    ) -> Result<ElicitationValidation, ElicitationError> {
        let payload = apply_step_inputs(
            ElicitationPayload::new(ElicitationOp::Validate, step.kind.as_str(), resolved_from)
                .with_elicitation_id(id),
            step,
        )
        .with_binding(&self.route_key, &self.tool, &self.requester)
        .with_peek(self.peek);
        let out = self.invoke("validate", &step.plugin_name, payload).await?;

        Ok(ElicitationValidation {
            // Absent `valid` is treated as not-valid (fail-closed).
            valid: out.valid.unwrap_or(false),
            approver: out.approver,
            intent_id: out.intent_id,
            reason: out.reason,
        })
    }
}
