// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

// `HookPluginInvoker<H>` — `praxis-policy-apl-core::PluginInvoker` impl bound to
// one hook family. Drives dispatch off a pre-resolved [`RouteDispatchPlan`]
// (from [`DispatchCache`]) and forwards entries to
// `PolicyEngine::invoke_entries::<H>(...)`, which runs the full
// executor pipeline (sequential / transform / audit / concurrent /
// fire-and-forget; on_error / timeouts / mode / write tokens all
// honored). Compile-time payload type safety is provided by the
// `H: HookTypeDef` bound on `invoke_entries`.
//
// # One invoker, one family per instance
//
// [`CmfPluginInvoker`] and [`HttpPluginInvoker`] are the two aliases in
// use: a route's entity type picks which one a request builds, so a plugin
// on an HTTP route is handed an `HttpPayload` rather than a fabricated chat
// message. The generic is erased the moment the invoker becomes
// `Arc<dyn PluginInvoker>`, which carries no payload, so the APL evaluator
// sees one type either way.
//
// # Request-scoped vs session-scoped state
//
// The invoker carries **request-scoped** state — payload + extensions
// — under interior mutability (`Arc<tokio::sync::Mutex<_>>`) so mutations
// from one plugin call accumulate for the next call in the same
// request. **Session-scoped** state (labels that survive across requests
// in the same session) goes through the pluggable [`SessionStore`]
// trait: hydrated at `for_request` start, persisted via
// [`persist_session`] after route evaluation. Session ID is pulled from
// `extensions.agent.session_id`; absent → both ops are no-ops.
//
// Alongside the payload, the invoker records *whether* a plugin ever
// handed back a payload ([`payload_was_modified`]). That flag is the
// authoritative answer for the host: a plugin mutation is only
// detectable at the moment it's accepted, not by comparing message
// content afterwards (content comparison can't see mutations to
// non-text parts, and equality isn't defined on the CMF payload types).
//
// # Per-call taint extraction
//
// Each plugin invocation diffs `result.modified_extensions.security.labels`
// against the labels visible to *that call*. New labels become
// `PluginOutcome.taints` as `TaintEvent { scopes: vec![Session] }` —
// CMF's monotonic label channel is session-semantic by design, so
// Session is the natural default. Multi-scope plugin emissions (or
// `Message` scope) require either a future second label channel in
// Extensions or explicit config-side `Step::Taint { scopes: [...] }` /
// `Stage::Taint`.
//
// # Lifetime model
//
// One invoker instance per request. Host pre-builds the family's
// payload, hydrates session-scoped state via `for_request`
// (which is async because it awaits `SessionStore::load_labels`), then
// drives `evaluate_route`. After evaluation, host calls
// [`current_payload`] for body re-serialization and
// [`persist_session`] to commit accumulated session state.
//
// Background tasks returned by `invoke_entries` are dropped for v0;
// when audit/fire-and-forget plugin support is wired into APL's
// lifecycle, we'll thread a `BackgroundTasks` aggregator through the
// invoker.

use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};

use async_trait::async_trait;
use tokio::sync::Mutex;

use praxis_policy_core::cmf::part_identity::{
    ENVELOPE_REPLACED_CODE, EnvelopeReplaced, ResultIdentity,
};
use praxis_policy_core::cmf::{CmfHook, MessagePayload};
use praxis_policy_core::engine::PolicyEngine;
use praxis_policy_core::extensions::{MetadataOutcome, ResolvedSession};
use praxis_policy_core::hooks::HookPhase;
use praxis_policy_core::hooks::payload::{Extensions, PluginPayload as _};
use praxis_policy_core::hooks::trait_def::HookTypeDef;
use praxis_policy_core::http_hook::HttpHook;
use praxis_policy_core::metadata::{MetadataFetchHook, MetadataFetchRequest};
use praxis_policy_core::plugin::OnError;

use praxis_policy_apl_core::attributes::AttributeBag;
use praxis_policy_apl_core::evaluator::Decision;
use praxis_policy_apl_core::pipeline::{TaintEvent, TaintScope};
use praxis_policy_apl_core::step::{
    AddedPart, DispatchPhase, FetchStep, FieldAfterPlugins, FieldLocation, FieldParent,
    MetadataFetchError, MetadataFetchOutcome, PluginError, PluginInvocation, PluginInvoker,
    PluginOutcome,
};

use crate::dispatch_plan::RouteDispatchPlan;
use crate::message_projection::{FieldWrite, Projection, apply_written_paths, envelope_reason};
use crate::payload_fields::{
    PayloadFields, added_part, field_value_for_identity, fields_for_identity, payload_identities,
};
use crate::session_store::{SessionStore, SessionStoreError};

/// The invoker an MCP or A2A route builds: CMF hooks, carrying the request's
/// chat message.
pub type CmfPluginInvoker = HookPluginInvoker<CmfHook>;

/// The invoker a generic-HTTP route builds. `HttpPayload` carries no fields,
/// so a plugin on such a route reads the exchange from its `Extensions`
/// rather than from a message that was never filled.
pub type HttpPluginInvoker = HookPluginInvoker<HttpHook>;

/// Bridges APL plugin dispatch to one hook family's PPE hooks.
///
/// Carries the request's `H::Payload` and `Extensions` for its
/// entire lifetime so plugin mutations accumulate (one plugin's
/// `[REDACTED]` output is visible to the next plugin in the same
/// route; one plugin's added label seeds the next plugin's filter view).
///
/// `H` supplies both halves of the family in one parameter: the typed
/// dispatch through `invoke_entries::<H>` and, via
/// [`PayloadFields`](crate::payload_fields), what an
/// `args:` / `result:` stage can address on the payload.
pub struct HookPluginInvoker<H: HookTypeDef>
where
    H::Payload: PayloadFields,
{
    engine: Arc<PolicyEngine>,
    /// Per-request extensions under interior mutability. Locked across
    /// awaits — `tokio::sync::Mutex` is required because the executor's
    /// `invoke_entries` is async.
    extensions: Arc<Mutex<Extensions>>,
    /// Per-request payload under interior mutability. Same reasoning as
    /// `extensions` — accumulated text rewrites have to be visible to
    /// the next dispatch in the same request.
    payload: Arc<Mutex<H::Payload>>,
    /// Set the moment a plugin's `modified_payload` is accepted into
    /// `payload` above. Request-scoped and sticky: once any plugin in
    /// the request mutates, it stays `true`.
    ///
    /// This is the *signal* the host reads to decide whether to forward
    /// a modified payload. It exists because the fact is only knowable
    /// here — a caller comparing message content afterwards sees text
    /// parts only, so a redaction of a `ToolResult` (or any other
    /// non-text part) looks identical to no mutation at all.
    payload_modified: AtomicBool,
    /// For each phase, whether a plugin has changed the payload since the policy
    /// last took over its fields.
    fields_changed: [AtomicBool; 2],
    /// Pre-resolved per-route plugin lineup. Built (or fetched from a
    /// shared `DispatchCache`) at request start by the host.
    plan: Arc<RouteDispatchPlan>,
    /// Session ID resolved at request start by
    /// [`session_resolver::resolve_session`]: `agent.session_id` (tier 0),
    /// then the subject's `session_id` (tier 1), then
    /// `agent.asserted_session_id` (tier 2), then identity-derived (tier 3),
    /// then none. `None` when no subject is present, so
    /// hydration and persistence become no-ops.
    session_id: Option<String>,
    /// Owner of `session_id` (a hash of the subject), passed to the store
    /// so it can cap sessions per subject.
    session_owner: Option<String>,
    /// Pluggable session-scoped state backend. `Arc<dyn SessionStore>`
    /// rather than a generic so a single invoker type works for memory /
    /// Redis / future-distributed stores without monomorphization churn.
    session_store: Arc<dyn SessionStore>,
    /// The session as audit may record it. `None` when no session resolved.
    resolved_session: Option<ResolvedSession>,
    /// Labels present in `extensions.security.labels` immediately after
    /// `SessionStore` hydration but before any plugins have run. Used
    /// by `persist_session` to diff against final labels and append only
    /// the additions to the session store. Empty when there was no
    /// `session_id` (so no hydration happened).
    initial_labels: HashSet<String>,
    /// Labels the session store returned at request start.
    stored_labels: HashSet<String>,
    /// Labels a policy asked to save to the session. Kept apart from
    /// `security.labels`, which cannot show that a policy added a label the
    /// request already had.
    session_taints: Mutex<HashSet<String>>,
    /// Whether this phase has a PDP consumer for structured metadata.
    project_structured_metadata: bool,
    /// Which content parts a field stage's readback reads. Must match the
    /// route handler's, so the readback sees the part the pipeline wrote.
    projection: Projection,
    /// Original reference, resource and prompt selections.
    identities: [ResultIdentity; 7],
    /// For each phase, the parts that plugins added and that the rules read since,
    /// first one of the fallback kind and then one of the preferred kind.
    added: [[OnceLock<ResultIdentity>; 2]; 2],
    written_fields: Mutex<Vec<(DispatchPhase, FieldWrite)>>,
}

impl<H: HookTypeDef> HookPluginInvoker<H>
where
    H::Payload: PayloadFields,
{
    /// Construct an invoker bound to one request's payload + extensions
    /// and the pre-resolved dispatch plan for the request's route.
    /// Hydrates accumulated session-scoped labels into
    /// `extensions.security.labels` before returning, so the first
    /// plugin sees the full session-monotonic view.
    /// # Errors
    ///
    /// Returns `SessionStoreError` when the accumulated session labels cannot be
    /// read. Construction fails rather than continuing, because a plugin that ran
    /// without the session's existing taint would be deciding on a partial view.
    pub async fn for_request(
        engine: Arc<PolicyEngine>,
        extensions: Extensions,
        payload: H::Payload,
        plan: Arc<RouteDispatchPlan>,
        session_store: Arc<dyn SessionStore>,
    ) -> Result<Self, SessionStoreError> {
        let identified = extensions.clone();
        Self::for_identified_request(
            engine,
            &identified,
            extensions,
            payload,
            plan,
            session_store,
        )
        .await
    }

    /// [`Self::for_request`], with the session resolved from `identified`, which
    /// may hold identity fields that `extensions` hides from this route.
    /// # Errors
    ///
    /// As [`Self::for_request`].
    pub(crate) async fn for_identified_request(
        engine: Arc<PolicyEngine>,
        identified: &Extensions,
        mut extensions: Extensions,
        payload: H::Payload,
        plan: Arc<RouteDispatchPlan>,
        session_store: Arc<dyn SessionStore>,
    ) -> Result<Self, SessionStoreError> {
        // Resolve the session id: agent (tier 0), subject `session_id`
        // (tier 1), asserted (tier 2), identity-derived (tier 3), else none. Snapshotted before
        // hydration so the lookup is independent of the COW write
        // that hydration performs.
        let crypto_failed = |error: praxis_policy_core::crypto::CryptoError| {
            tracing::error!(alarm = "policy_crypto_failure", op = "session_id", %error);
            SessionStoreError::Backend("session id hashing failed".to_owned())
        };
        let resolved =
            crate::session_resolver::resolve_session(identified).map_err(crypto_failed)?;
        // What audit may record: an opaque digest of the key and its tier.
        // The key itself stays inside this invoker.
        let resolved_session = match &resolved {
            Some((key, source)) => Some(ResolvedSession {
                audit_id: crate::session_resolver::audit_id(key).map_err(crypto_failed)?,
                source: *source,
            }),
            None => None,
        };
        let session_owner = match &resolved {
            Some((_key, source)) => crate::session_resolver::session_owner(identified, *source)
                .map_err(crypto_failed)?,
            None => None,
        };
        let session_id: Option<String> = resolved.map(|(key, _source)| key);

        // Hydration: union the session's accumulated labels into the
        // request's security labels. Skipped when there's no session_id
        // (anonymous/sessionless traffic has no state to load and is
        // unaffected by a store outage). A load error propagates so the
        // caller fails the request closed *before* any decision is made
        // — a distributed store being unreachable must never silently
        // present as "no accumulated labels".
        let mut stored_labels = HashSet::new();
        if let Some(sid) = &session_id {
            let stored = session_store.load_labels(sid).await?;
            if !stored.is_empty() {
                extensions = hydrate_labels(extensions, &stored);
                stored_labels.extend(stored);
            }
        }

        let initial_labels = snapshot_labels(&extensions);
        let identities = payload_identities(&payload);

        Ok(Self {
            engine,
            extensions: Arc::new(Mutex::new(extensions)),
            payload: Arc::new(Mutex::new(payload)),
            payload_modified: AtomicBool::new(false),
            fields_changed: Default::default(),
            plan,
            session_id,
            session_owner,
            resolved_session,
            session_store,
            initial_labels,
            stored_labels,
            session_taints: Mutex::new(HashSet::new()),
            project_structured_metadata: true,
            projection: Projection::default(),
            identities,
            added: Default::default(),
            written_fields: Mutex::new(Vec::new()),
        })
    }

    /// The session this request resolved to, as audit may record it.
    pub(crate) fn resolved_session(&self) -> Option<&ResolvedSession> {
        self.resolved_session.as_ref()
    }

    /// Enable structured metadata projection only for phases containing PDPs.
    #[must_use]
    pub fn with_structured_metadata_projection(mut self, enabled: bool) -> Self {
        self.project_structured_metadata = enabled;
        self
    }

    /// Select the content-part projection used by field-stage readback.
    #[must_use]
    pub fn with_projection(mut self, projection: Projection) -> Self {
        self.projection = projection;
        self
    }

    /// Snapshot the current payload. Call after route evaluation to
    /// extract the final (possibly-mutated) payload for body
    /// re-serialization.
    pub async fn current_payload(&self) -> H::Payload {
        self.payload.lock().await.clone()
    }

    /// Did any plugin in this request hand back a payload?
    ///
    /// `true` from the moment a `modified_payload` is accepted into the
    /// request's payload, and never resets. The host uses this to decide
    /// whether to forward `current_payload` downstream. Reported
    /// independently of *what* changed: a plugin that rewrites a tool
    /// result, a tool call's arguments, or a thinking block is as
    /// visible here as one that rewrites text.
    ///
    /// Deliberately `false` when a plugin returned a payload of the
    /// wrong concrete type — that mutation was dropped (with a warning),
    /// so claiming it landed would forward an unmutated payload while
    /// asserting it changed.
    pub fn payload_was_modified(&self) -> bool {
        // Pairs with the `Release` store in `invoke`: plugin branches
        // can run on other tasks (`dispatch_parallel`), so the write
        // has to be visible to this read.
        self.payload_modified.load(Ordering::Acquire)
    }

    /// Snapshot the current extensions. Useful for hosts that need to
    /// inspect the post-evaluation extension state (audit, telemetry).
    pub async fn current_extensions(&self) -> Extensions {
        self.extensions.lock().await.clone()
    }

    /// Shared `Arc<Mutex<Extensions>>` handle. Used by collaborators
    /// (notably `DelegationPluginInvoker`) that need to mutate the
    /// same request-scoped extensions this invoker sees — e.g. a
    /// `delegate(...)` step minting a token needs to write
    /// `raw_credentials.delegated_tokens.*` into the same Extensions
    /// the next CMF plugin will read.
    pub fn extensions_arc(&self) -> Arc<Mutex<Extensions>> {
        Arc::clone(&self.extensions)
    }

    /// Shared `Arc<RouteDispatchPlan>` handle. Collaborators (e.g.
    /// `DelegationPluginInvoker`) need this to look up their own
    /// entries in the same per-route plan the CMF invoker uses.
    pub fn plan_arc(&self) -> Arc<RouteDispatchPlan> {
        Arc::clone(&self.plan)
    }

    /// Drain APL-emitted session-scoped taints into the request's
    /// `security.labels` so the existing label-monotonic flow
    /// (`persist_session` below) picks them up. Filters by
    /// `TaintScope::Session` — Message-scoped taints (and any future
    /// scope) are deliberately ignored here; they have their own
    /// destination (TBD: a labels slot on `MessagePayload`).
    ///
    /// Host (`AplRouteHandler`) calls this once per request after
    /// `evaluate_pre` / `evaluate_post` returns, with the
    /// `RouteDecision.taints` slice. No-op when the slice has no
    /// Session-scoped entries — common for routes that don't taint.
    pub async fn apply_session_taints(
        &self,
        taints: &[praxis_policy_apl_core::pipeline::TaintEvent],
    ) {
        use praxis_policy_core::extensions::SecurityExtension;

        let session_labels: Vec<&str> = taints
            .iter()
            .filter(|t| t.scopes.contains(&TaintScope::Session))
            .map(|t| t.label.as_str())
            .collect();
        if session_labels.is_empty() {
            return;
        }
        self.session_taints
            .lock()
            .await
            .extend(session_labels.iter().map(|label| (*label).to_owned()));
        let mut current = self.extensions.lock().await;
        // `Extensions.security` is `Option<Arc<SecurityExtension>>`.
        // Initialize the slot if absent; `Arc::make_mut` gives us a
        // mutable reference to the underlying value, cloning when
        // other Arc holders exist (e.g., a downstream snapshot reader).
        let arc = current
            .security
            .get_or_insert_with(|| Arc::new(SecurityExtension::default()));
        let sec = Arc::make_mut(arc);
        for label in session_labels {
            sec.add_label(label);
        }
    }

    /// Persist session-scoped state added during this request. Diffs
    /// current `security.labels` against the post-hydration snapshot
    /// and appends new labels to the session store, along with any label
    /// [`Self::apply_session_taints`] added that the session does not hold
    /// yet. No-op (returns `Ok`) when there was no session ID or no new
    /// labels. Host calls this exactly once after route evaluation completes.
    ///
    /// An append error is returned so the caller can fail the request
    /// closed. Because this runs after the policy decision is
    /// computed, the route handler converts an append error into a Deny
    /// outcome rather than dropping the accumulated taint silently.
    /// # Errors
    ///
    /// Returns `SessionStoreError` when the labels cannot be appended. The route
    /// handler turns this into a deny: the decision is already computed by this
    /// point, so dropping the taint instead would let the next request decide
    /// without it.
    pub async fn persist_session(&self) -> Result<(), SessionStoreError> {
        let Some(sid) = &self.session_id else {
            return Ok(());
        };
        let session_taints = self.session_taints.lock().await.clone();
        let current = self.extensions.lock().await;
        let Some(security) = current.security.as_ref() else {
            return Ok(());
        };
        let new_labels: Vec<String> = security
            .labels
            .iter()
            .filter(|l| {
                !self.stored_labels.contains(l.as_str())
                    && (session_taints.contains(l.as_str())
                        || !self.initial_labels.contains(l.as_str()))
            })
            .cloned()
            .collect();
        drop(current); // release the lock before the await
        if !new_labels.is_empty() {
            match &self.session_owner {
                Some(owner) => {
                    self.session_store
                        .append_owned_labels(owner, sid, &new_labels)
                        .await?;
                },
                None => self.session_store.append_labels(sid, &new_labels).await?,
            }
        }
        Ok(())
    }
}

impl<H: HookTypeDef> HookPluginInvoker<H>
where
    H::Payload: PayloadFields,
{
    async fn invoke_at(
        &self,
        plugin_name: &str,
        _bag: &AttributeBag,
        invocation: PluginInvocation<'_>,
        location: Option<FieldLocation<'_>>,
    ) -> Result<PluginOutcome, PluginError> {
        let resolved = self
            .plan
            .get(plugin_name)
            .ok_or_else(|| PluginError::NotFound(plugin_name.to_owned()))?;

        // Snapshot extensions to read entity_type — the dispatcher
        // needs it for hook routing. Dropped immediately so we don't
        // hold the lock across the per-entry payload clone.
        let request_entity_type: Option<String> = {
            let ext = self.extensions.lock().await;
            ext.meta.as_ref().and_then(|m| m.entity_type.clone())
        };

        // Pick the entry whose registered hook matches the current
        // dispatch context via praxis-policy-core's hook metadata table.
        // Replaces the prior naming heuristic.
        let dispatch_phase = match invocation.phase() {
            DispatchPhase::Pre => HookPhase::Pre,
            DispatchPhase::Post => HookPhase::Post,
        };
        let entry = resolved
            .pick_entry(H::NAME, request_entity_type.as_deref(), dispatch_phase)
            .ok_or_else(|| {
                PluginError::Dispatch(format!(
                    "plugin '{plugin_name}' has no hook matching dispatch \
                     context (family={}, entity_type={:?}, phase={:?}); declared hooks: {:?}; \
                     move the step to a route whose context the plugin serves, \
                     or use a plugin with a hook for this context",
                    H::NAME,
                    request_entity_type,
                    dispatch_phase,
                    resolved.entries_by_hook.keys().collect::<Vec<_>>(),
                ))
            })?;

        // The executor skips a plugin that is off. Under `on_error: disable` an
        // error may turn one off. Under `fail` only the host does.
        let trusted = entry.plugin_ref.trusted_config();
        let must_run = trusted.mode.can_block() && trusted.on_error == OnError::Fail;
        let turned_off = || {
            (must_run && entry.plugin_ref.is_disabled()).then(|| {
                PluginError::Dispatch(format!("plugin '{plugin_name}' has been turned off"))
            })
        };
        if let Some(off) = turned_off() {
            return Err(off);
        }

        // Snapshot the current payload + extensions — `invoke_entries`
        // consumes by-value, so we clone for the call and keep the
        // canonical copies in shared state for the next dispatch. This
        // dispatch is part of the same policy invocation, so acquired
        // metadata is shared read-only; the executor filters it on
        // `read_metadata`.
        let current_payload = self.payload.lock().await.clone();
        let current_extensions = self.extensions.lock().await.clone();

        // Per-call taint diff baseline. New labels in `result` minus
        // these become `PluginOutcome.taints`.
        let before_labels = snapshot_labels(&current_extensions);

        // Per-call field baseline for pipeline-stage dispatch: the field
        // as *this payload* holds it right now.
        //
        // This is the only sound thing to compare a readback against. The
        // pipeline's own `value` may already carry earlier stages' edits
        // (`mask`, `redact`, `hash`) that were never pushed into the
        // payload, so comparing against it would read the payload's
        // untouched original as "the plugin's new value" and hand the
        // pre-redaction plaintext back to the pipeline, undoing the
        // earlier stage.
        let field_before = match invocation {
            PluginInvocation::Field { name, phase, .. } => {
                match field_value_for_identity(
                    &current_payload,
                    name,
                    phase,
                    self.projection,
                    self.identity(phase),
                    location,
                ) {
                    Ok(value) => value,
                    Err(error) => {
                        return Ok(PluginOutcome {
                            decision: result_target_denial(error, phase),
                            taints: Vec::new(),
                            modified_value: None,
                        });
                    },
                }
            },
            PluginInvocation::Step { .. } => None,
        };

        let (result, _bg) = self
            .engine
            .invoke_entries::<H>(
                std::slice::from_ref(entry),
                current_payload,
                current_extensions,
                None,
            )
            .await;
        // It may have been turned off before it could run.
        if !result.is_denied()
            && let Some(off) = turned_off()
        {
            return Err(off);
        }

        // Map deny: violation reason → APL deny reason; plugin code →
        // rule_source for audit attribution.
        let mut decision = if result.is_denied() {
            let (reason, rule_source) = match result.violation {
                Some(v) => (Some(v.reason), v.code),
                None => (None, "policy.forbidden".to_owned()),
            };
            Decision::Deny {
                reason,
                rule_source,
            }
        } else {
            Decision::Allow
        };

        // Persist any plugin-side payload mutation back into the shared
        // request payload. `PluginPayload` only exposes `as_any`, so we
        // downcast-ref and clone. `PayloadFields: Clone` makes this
        // cheap relative to the invoke cost.
        //
        // Gated on `payload_modified`, not on `modified_payload.is_some()`:
        // the executor returns the final payload on every allowed
        // pipeline, so `is_some()` is true even when the plugin never
        // touched it.
        let modified_value = if !result.payload_modified {
            None
        } else if let Some(mp_boxed) = result.modified_payload.as_ref() {
            if let Some(modified) = mp_boxed.as_any().downcast_ref::<H::Payload>() {
                *self.payload.lock().await = modified.clone();
                // Record the mutation for the host. `Release` so the
                // flag is visible to `payload_was_modified` even when
                // this call ran on a `dispatch_parallel` branch task.
                self.payload_modified.store(true, Ordering::Release);
                for changed in &self.fields_changed {
                    changed.store(true, Ordering::Release);
                }
                match invocation {
                    PluginInvocation::Field { name, phase, .. } => {
                        let rewritten = match field_value_for_identity(
                            modified,
                            name,
                            phase,
                            self.projection,
                            self.identity(phase),
                            location,
                        ) {
                            Ok(value) => {
                                value.filter(|new_value| field_before.as_ref() != Some(new_value))
                            },
                            Err(error) => {
                                if matches!(decision, Decision::Allow) {
                                    decision = result_target_denial(error, phase);
                                }
                                None
                            },
                        };
                        if rewritten.is_none() {
                            tracing::debug!(
                                plugin = %plugin_name,
                                field = %name,
                                "plugin mutated the payload but not this field; \
                                 leaving the field value alone"
                            );
                        }
                        rewritten
                    },
                    PluginInvocation::Step { .. } => None,
                }
            } else {
                // Left out of `payload_modified` on purpose: nothing
                // was written, so the host must keep forwarding the
                // payload it already has.
                tracing::warn!(
                    plugin = %plugin_name,
                    hook_family = %H::NAME,
                    expected = %std::any::type_name::<H::Payload>(),
                    "plugin returned a modified payload of another type; \
                     dropping the mutation"
                );
                None
            }
        } else {
            None
        };

        // Promote modified extensions back into shared state + extract
        // newly-added labels as taints. The executor returns
        // `Option<Extensions>` for the modified view — `Some` only when
        // a plugin actually changed extensions. The executor has
        // already validated label monotonicity on the way out.
        let taints = if let Some(mut modified_ext) = result.modified_extensions {
            let after_labels = snapshot_labels(&modified_ext);
            let new_labels: Vec<String> =
                after_labels.difference(&before_labels).cloned().collect();
            let mut parent_extensions = self.extensions.lock().await;
            modified_ext.retain_metadata_from(&parent_extensions);
            *parent_extensions = modified_ext;
            new_labels
                .into_iter()
                .map(|label| TaintEvent {
                    label,
                    // v0: CMF's `security.labels` is session-semantic by
                    // design (monotonic accumulation). Plugins that need
                    // Message-scoped taints emit them via config-side
                    // `Step::Taint`/`Stage::Taint` for now.
                    scopes: vec![TaintScope::Session],
                })
                .collect()
        } else {
            Vec::new()
        };

        Ok(PluginOutcome {
            decision,
            taints,
            modified_value,
        })
    }

    fn fields_changed(&self, phase: DispatchPhase) -> &AtomicBool {
        let [pre, post] = &self.fields_changed;
        match phase {
            DispatchPhase::Pre => pre,
            DispatchPhase::Post => post,
        }
    }

    fn added(&self, phase: DispatchPhase) -> &[OnceLock<ResultIdentity>; 2] {
        let [pre, post] = &self.added;
        match phase {
            DispatchPhase::Pre => pre,
            DispatchPhase::Post => post,
        }
    }

    /// The part that the field rules of `phase` read.
    pub(crate) fn identity(&self, phase: DispatchPhase) -> &ResultIdentity {
        let added = self.added(phase).iter().rev();
        if let Some(added) = added.filter_map(OnceLock::get).next() {
            return added;
        }
        match (phase, self.projection) {
            (DispatchPhase::Pre, Projection::Resource) => &self.identities[0],
            (DispatchPhase::Post, Projection::Resource) => &self.identities[1],
            (DispatchPhase::Post, Projection::Prompt) => &self.identities[2],
            (DispatchPhase::Pre, Projection::Prompt) => &self.identities[3],
            (_, Projection::Tool) => {
                let [.., call, result, first] = &self.identities;
                let selected = match phase {
                    DispatchPhase::Pre => call,
                    DispatchPhase::Post => result,
                };
                // Calls and results without unique IDs stay in their order
                // until a plugin edits the message.
                if selected.is_ambiguous() && !self.payload_was_modified() {
                    first
                } else {
                    selected
                }
            },
        }
    }

    /// Take this phase's policy writes in evaluation order.
    pub(crate) async fn field_writes(&self, phase: DispatchPhase) -> Vec<FieldWrite> {
        let mut pending = self.written_fields.lock().await;
        let mut completed = Vec::new();
        for (written_phase, write) in std::mem::take(&mut *pending) {
            if written_phase == phase {
                completed.push(write);
            } else {
                pending.push((written_phase, write));
            }
        }
        completed
    }
}

#[async_trait]
impl<H: HookTypeDef> PluginInvoker for HookPluginInvoker<H>
where
    H::Payload: PayloadFields,
{
    async fn invoke(
        &self,
        name: &str,
        bag: &AttributeBag,
        invocation: PluginInvocation<'_>,
    ) -> Result<PluginOutcome, PluginError> {
        self.invoke_at(name, bag, invocation, None).await
    }

    async fn invoke_field_at(
        &self,
        name: &str,
        bag: &AttributeBag,
        invocation: PluginInvocation<'_>,
        location: FieldLocation<'_>,
    ) -> Result<PluginOutcome, PluginError> {
        let location =
            (!location.parents.is_empty() || location.path.is_empty()).then_some(location);
        self.invoke_at(name, bag, invocation, location).await
    }

    async fn record_field_write(
        &self,
        path: &[String],
        phase: DispatchPhase,
        value: Option<&serde_json::Value>,
        parents: &[FieldParent],
    ) {
        self.written_fields.lock().await.push((
            phase,
            FieldWrite {
                parents: parents.to_vec(),
                path: path.to_vec(),
                value: value.cloned(),
            },
        ));
    }

    async fn take_plugin_edits(
        &self,
        phase: DispatchPhase,
        added: AddedPart,
    ) -> Result<Option<serde_json::Value>, Decision> {
        let denial = |error| result_target_denial(error, phase);
        if !self.fields_changed(phase).swap(false, Ordering::AcqRel) {
            return Ok(None);
        }
        let writes = self.field_writes(phase).await;
        let fields = {
            let payload = self.payload.lock().await;
            let identity = self.identity(phase);
            let read = |identity| fields_for_identity(&*payload, phase, self.projection, identity);
            let part = added_part(&*payload, phase, self.projection, identity);
            // An edit in what the rules read so far would be lost.
            let edited = added == AddedPart::Refuse || !writes.is_empty();
            match part {
                Some(Err(names_another)) if added != AddedPart::Later => {
                    return Err(denial(names_another));
                },
                Some(Ok((part, error))) if added == AddedPart::Read && !edited => {
                    let fields = read(&part).map_err(denial)?;
                    let mut slots = self.added(phase).iter();
                    let slot = slots.find(|slot| slot.get().is_none());
                    if slot.is_none_or(|slot| slot.set(part).is_err()) {
                        return Err(denial(error));
                    }
                    fields
                },
                Some(Ok((_, error))) if added != AddedPart::Later => {
                    read(identity).map_err(denial)?;
                    return Err(denial(error));
                },
                part => {
                    // An added part is for the next rule, if there is one.
                    self.fields_changed(phase)
                        .store(part.is_some(), Ordering::Release);
                    // This also denies if what the rules read is gone.
                    read(identity).map_err(denial)?
                },
            }
        };
        let Some(fields) = fields else {
            return Ok(None);
        };
        // The policy's edits so far are made again from here, which must not
        // hide that a list they reached into has changed its length.
        if !writes.is_empty() {
            let mut merged = fields.clone();
            apply_written_paths(
                &mut merged,
                writes,
                self.projection,
                phase == DispatchPhase::Pre,
            )
            .map_err(denial)?;
        }
        Ok(Some(fields))
    }

    async fn field_after_plugins(
        &self,
        phase: DispatchPhase,
        location: FieldLocation<'_>,
    ) -> FieldAfterPlugins {
        // Without its parents, a path does not say where the field was.
        let is_placed = !location.parents.is_empty() || location.path.is_empty();
        if !is_placed || !self.payload_was_modified() {
            return FieldAfterPlugins::Unknown;
        }
        let payload = self.payload.lock().await;
        match field_value_for_identity(
            &*payload,
            &location.path.join("."),
            phase,
            self.projection,
            self.identity(phase),
            Some(location),
        ) {
            Ok(Some(value)) => FieldAfterPlugins::Holds(value),
            // The whole value cannot be removed, and may not be read this way.
            Ok(None) if !location.path.is_empty() && payload.as_any().is::<MessagePayload>() => {
                FieldAfterPlugins::Removed
            },
            Ok(None) | Err(_) => FieldAfterPlugins::Unknown,
        }
    }

    /// Dispatch one resolved source and publish its validated acquired facts.
    async fn fetch_metadata(
        &self,
        step: &FetchStep,
    ) -> Result<MetadataFetchOutcome, MetadataFetchError> {
        let entry = self
            .plan
            .metadata_entries
            .get(&step.plugin_name)
            .ok_or_else(|| PluginError::NotFound(step.plugin_name.clone()))?;
        let trusted = entry.plugin_ref.trusted_config();
        let source_kind = trusted.kind.clone();
        let on_error = trusted.on_error;
        let current_extensions = self.extensions.lock().await.clone();
        let (result, _background) = self
            .engine
            .invoke_entries::<MetadataFetchHook>(
                std::slice::from_ref(entry),
                MetadataFetchRequest::new(),
                current_extensions,
                None,
            )
            .await;

        if result.is_denied() {
            let message = result.violation.as_ref().map_or_else(
                || "source denied without a violation".to_owned(),
                |v| v.reason.clone(),
            );
            return Err(PluginError::Dispatch(message).into());
        }
        let facts = MetadataFetchRequest::from_pipeline_result(&result)
            .and_then(|request| request.facts())
            .cloned()
            .ok_or_else(|| {
                PluginError::Dispatch(format!(
                    "metadata source `{}` returned no AcquiredFacts record",
                    step.plugin_name
                ))
            })?;

        facts
            .validate()
            .map_err(|error| PluginError::Dispatch(error.to_string()))?;

        if facts.outcome() == MetadataOutcome::Error && on_error != OnError::Ignore {
            let Some(code) = facts.error_code() else {
                return Err(PluginError::Dispatch(
                    "validated metadata error record has no error code".to_owned(),
                )
                .into());
            };
            return Err(MetadataFetchError::Source {
                code: code.to_owned(),
            });
        }

        // Install into the latest shared state after the source returns. The
        // invocation snapshot may be stale if another writer ran while it was
        // awaited.
        let mut updated = self.extensions.lock().await;
        updated
            .install_metadata(&step.plugin_name, &source_kind, facts)
            .map_err(|error| PluginError::Dispatch(error.to_string()))?;
        let metadata_snapshot = updated.metadata.as_ref().map(Arc::clone);
        drop(updated);
        let mut attributes = AttributeBag::new();
        if let Some(metadata) = metadata_snapshot.as_deref() {
            praxis_policy_apl_cmf::extract_metadata(metadata, &mut attributes);
        }
        let (metadata, cedar_metadata, metadata_provenance) = if self.project_structured_metadata {
            praxis_policy_apl_cmf::project_structured_metadata(metadata_snapshot.as_deref())
        } else {
            (
                serde_json::json!({}),
                serde_json::json!({}),
                serde_json::json!({}),
            )
        };
        Ok(MetadataFetchOutcome {
            attributes,
            metadata,
            cedar_metadata,
            metadata_provenance,
        })
    }
}

/// Snapshot `extensions.security.labels` as an owned `HashSet<String>`.
/// Empty when security is absent.
fn snapshot_labels(extensions: &Extensions) -> HashSet<String> {
    extensions
        .security
        .as_ref()
        .map(|s| s.labels.iter().cloned().collect())
        .unwrap_or_default()
}

/// Add `labels` to `extensions.security.labels` (monotonic union).
/// Creates a security extension if absent. Used at hydration time —
/// merges the `SessionStore`'s accumulated labels into the request view
/// so the first plugin sees the full picture.
fn hydrate_labels(mut extensions: Extensions, labels: &[String]) -> Extensions {
    // Clone the Arc'd security into an owned struct so we can mutate.
    // Most slots stay refcount-shared; only security is materialized.
    let mut security = extensions
        .security
        .as_ref()
        .map(|s| (**s).clone())
        .unwrap_or_default();
    for l in labels {
        security.add_label(l.clone());
    }
    extensions.security = Some(Arc::new(security));
    extensions
}

/// A plugin cannot return a field value for a removed or ambiguous resource.
fn result_target_denial(error: EnvelopeReplaced, phase: DispatchPhase) -> Decision {
    Decision::Deny {
        reason: Some(envelope_reason(
            error,
            match phase {
                DispatchPhase::Pre => "args",
                DispatchPhase::Post => "result",
            },
        )),
        rule_source: ENVELOPE_REPLACED_CODE.to_owned(),
    }
}
