// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

// Extensions and OwnedExtensions — typed containers for all
// extension data passed separately from the payload to handlers.
//
// Extensions is fully immutable (all Arc<T>) — zero-copy shareable.
// OwnedExtensions is the plugin's writeable workspace, created by
// cow_copy(), returned in PluginResult::modify_extensions().

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use super::agent::AgentExtension;
use super::completion::CompletionExtension;
use super::delegation::DelegationExtension;
use super::framework::FrameworkExtension;
use super::guarded::{Guarded, WriteToken};
use super::http::HttpExtension;
use super::llm::{LLMExtension, LlmRequest};
use super::mcp::MCPExtension;
use super::meta::MetaExtension;
use super::metadata::{AcquiredFacts, MetadataExtension, MetadataInstallError};
use super::provenance::ProvenanceExtension;
use super::raw_credentials::RawCredentialsExtension;
use super::request::RequestExtension;
use super::routing::{
    CAP_WRITE_CANDIDATE_CONSTRAINT, CandidateConstraintExtension, CredentialConstraintExtension,
};
use super::security::SecurityExtension;
use crate::host::{HostServices, HttpRequestError, HttpRequestFuture, HttpTransportSlot};
use crate::http::{HttpRequest, HttpResponse};
use crate::http_retry::RetryPolicy;

/// Typed container for all message extensions.
///
/// All slots are `Arc<T>` — fully immutable, zero-copy shareable.
/// Cloning is all refcount bumps. `filter_extensions()` creates a
/// filtered view by setting unwanted slots to `None` (still all Arc,
/// no deep copies). Plugins receive `&Extensions` (zero cost).
///
/// To modify, plugins call `cow_copy()` which returns an
/// `OwnedExtensions` with mutable/monotonic/guarded slots cloned
/// out of Arc and write tokens propagated.
///
#[derive(Debug, Default, Serialize, Deserialize)]
pub struct Extensions {
    /// Execution environment and request tracing (immutable).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request: Option<Arc<RequestExtension>>,

    /// Agent execution context — session, conversation, lineage (immutable).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent: Option<Arc<AgentExtension>>,

    /// HTTP headers (frozen as Arc — unfrozen in `OwnedExtensions`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http: Option<Arc<HttpExtension>>,

    /// Security — labels, classification, subject (frozen as Arc).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub security: Option<Arc<SecurityExtension>>,

    /// Backend candidate constraint emitted by APL `restrict` effects
    /// (frozen as Arc — cloned out in `OwnedExtensions`). The policy
    /// engine writes it; the host router reads it typed to narrow its
    /// candidate set. A routing directive, never an access decision.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub candidate_constraint: Option<Arc<CandidateConstraintExtension>>,

    /// The declared secrets policy lets this request bind as its routed
    /// credential. Only the policy handler narrows it, and no write can widen
    /// it. Never serialized.
    #[serde(skip)]
    pub credential_constraint: Option<Arc<CredentialConstraintExtension>>,

    /// Delegation chain (frozen as Arc).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delegation: Option<Arc<DelegationExtension>>,

    /// Raw credential material — Layer 3 of the credential storage
    /// model (see `RawCredentialsExtension` docs). Capability-gated;
    /// `filter_extensions` strips this slot for plugins without
    /// `read_inbound_credentials` / `read_delegated_tokens`. Token
    /// fields inside this extension are `#[serde(skip)]`, so any
    /// serialization (logs, audit dumps, hot-reload snapshots) drops
    /// secret material even when the slot itself survives — so no
    /// out-of-process plugin sees token bytes over the generic
    /// `extensions` channel. Plaintext can still reach a worker over a
    /// host's purpose-built, capability-gated side channel; see
    /// `RawCredentialsExtension` for the conditions and the residual
    /// exposure.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_credentials: Option<Arc<RawCredentialsExtension>>,

    /// MCP entity metadata (immutable).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mcp: Option<Arc<MCPExtension>>,

    /// LLM completion information (immutable).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub completion: Option<Arc<CompletionExtension>>,

    /// Origin and message threading (immutable).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provenance: Option<Arc<ProvenanceExtension>>,

    /// Model identity and capabilities (immutable).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub llm: Option<Arc<LLMExtension>>,

    /// Parsed body and normalized parts of the LLM request (immutable,
    /// gated by `read_llm_request`). Never serialized.
    #[serde(skip)]
    pub llm_request: Option<LlmRequest>,

    /// Agentic framework context (immutable).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub framework: Option<Arc<FrameworkExtension>>,

    /// Host-provided operational metadata (immutable).
    #[serde(default)]
    pub meta: Option<Arc<MetaExtension>>,

    /// Immutable externally acquired policy facts.
    /// Never serialized, so serde cannot carry provenance the framework did
    /// not stamp.
    #[serde(skip)]
    pub metadata: Option<Arc<MetadataExtension>>,

    /// Custom extensions (frozen as Arc — unfrozen in `OwnedExtensions`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custom: Option<Arc<HashMap<String, serde_json::Value>>>,

    /// Write tokens — set by the executor per plugin, NOT serialized.
    /// Used by `cow_copy()` to propagate write access to `OwnedExtensions`.
    #[serde(skip)]
    /// Permits writing HTTP headers.
    pub http_write_token: Option<WriteToken>,
    #[serde(skip)]
    /// Permits appending session labels.
    pub labels_write_token: Option<WriteToken>,
    #[serde(skip)]
    /// Permits appending to the delegation chain.
    pub delegation_write_token: Option<WriteToken>,

    /// The host's HTTP transport, as this plugin may see it. Set by
    /// `filter_extensions` from the plugin's `perform_http` grant, NOT
    /// serialized.
    ///
    /// Dropped on `clone()`, like the write tokens above. The slot records
    /// the verdict reached when the filtered view was built, so a copy that
    /// kept it would answer with that verdict for as long as the copy lived:
    /// a plugin could stash its extensions and keep making requests after an
    /// operator revoked `perform_http` on a reload. Every dispatch entry
    /// point re-seeds the transport through `with_host_services` before the
    /// executor runs, so nothing legitimate depends on a copy carrying it.
    ///
    /// Opaque on purpose, and not `Clone`: the `Arc` inside cannot be taken
    /// out, so the only way to use the transport is
    /// [`HostServices::http_request`] on the extensions a handler was
    /// actually given.
    #[serde(skip)]
    pub http_transport: HttpTransportSlot,

    /// Whether this invocation may check persistent rate-limit counters.
    #[serde(skip)]
    pub check_persistent_ratelimit: bool,

    /// Whether this plugin may perform an irreversible external effect, and
    /// where the record goes. Set by the executor per plugin, NOT serialized.
    ///
    /// Dropped on `clone()`, like the transport handle: the slot names the
    /// plugin every record is attributed to, so a clone that outlived the
    /// invocation would let records be written under a name that is no longer
    /// the one running.
    #[serde(skip)]
    pub effect_log: crate::effect::EffectLogSlot,
}

#[async_trait::async_trait]
impl HostServices for Extensions {
    fn remaining_invocation_time(&self) -> Option<Duration> {
        self.http_transport.remaining()
    }

    async fn http_request(
        &self,
        req: HttpRequest,
        retry: RetryPolicy,
    ) -> Result<HttpResponse, HttpRequestError> {
        crate::host::run_request(&self.http_transport, req, retry, self.request.as_deref()).await
    }
}

impl Clone for Extensions {
    /// All Arc bumps, zero data copies. Write tokens, the transport handle and
    /// the effect slot are not carried; see each field's docs for why.
    fn clone(&self) -> Self {
        Self {
            request: self.request.clone(),
            agent: self.agent.clone(),
            http: self.http.clone(),
            security: self.security.clone(),
            candidate_constraint: self.candidate_constraint.clone(),
            credential_constraint: self.credential_constraint.clone(),
            delegation: self.delegation.clone(),
            raw_credentials: self.raw_credentials.clone(),
            mcp: self.mcp.clone(),
            completion: self.completion.clone(),
            provenance: self.provenance.clone(),
            llm: self.llm.clone(),
            llm_request: self.llm_request.clone(),
            framework: self.framework.clone(),
            meta: self.meta.clone(),
            metadata: self.metadata.clone(),
            custom: self.custom.clone(),
            http_transport: self.http_transport.detached(),
            check_persistent_ratelimit: false,
            effect_log: crate::effect::EffectLogSlot::default(),
            http_write_token: None,
            labels_write_token: None,
            delegation_write_token: None,
        }
    }
}

impl Extensions {
    /// Attach the host's remaining request budget.
    ///
    /// Reapplying a budget may shorten the existing absolute deadline but
    /// never extends it. Nested executor boundaries preserve that instant.
    #[must_use]
    pub fn with_invocation_deadline(mut self, remaining: Duration) -> Self {
        self.http_transport.set_deadline(remaining);
        self
    }

    /// Clone this context for a child policy invocation without parent facts.
    ///
    /// Child invocations may acquire their own metadata, but acquired facts
    /// never inherit or merge across the invocation boundary.
    #[must_use]
    pub fn for_child_request(&self) -> Self {
        let mut child = self.clone();
        child.metadata = None;
        child
    }

    /// Keep the parent's acquired metadata when adopting a plugin's view.
    ///
    /// Runtime merge-back calls this so a dispatched plugin's returned
    /// extensions can never add, replace, or drop installed records.
    pub fn retain_metadata_from(&mut self, parent: &Self) {
        self.metadata = parent.metadata.clone();
    }

    /// Install one source result under its trusted plugin registration.
    ///
    /// Callers are the metadata PIP fetch step, which installs each
    /// source result before the evaluator advances, and hosts that resolve
    /// facts themselves before dispatch. Ordinary plugins receive an
    /// immutable filtered view and have no metadata write capability.
    ///
    /// # Errors
    ///
    /// Returns an error when the instance name or response shape is invalid,
    /// or when that instance already installed a record in this invocation.
    pub fn install_metadata(
        &mut self,
        instance: &str,
        kind: &str,
        facts: AcquiredFacts,
    ) -> Result<(), MetadataInstallError> {
        if let Some(existing) = self.metadata.as_mut()
            && let Some(metadata) = Arc::get_mut(existing)
        {
            return metadata.install(instance, kind, facts);
        }

        let mut metadata = self.metadata.as_deref().cloned().unwrap_or_default();
        metadata.install(instance, kind, facts)?;
        self.metadata = Some(Arc::new(metadata));
        Ok(())
    }

    /// Authorize one HTTP request against this invocation's capability view
    /// and return an owned, request-specific future.
    ///
    /// Unlike the transport slot, this future may be moved into a cleanup
    /// task: it can complete the one operation already authorized here, but
    /// exposes no reusable handle for issuing later requests.
    ///
    /// # Errors
    ///
    /// Returns [`HttpRequestError::Unavailable`] when no transport is
    /// installed or this invocation lacks `perform_http`.
    pub fn start_http_request(
        &self,
        req: HttpRequest,
        retry: RetryPolicy,
    ) -> Result<HttpRequestFuture, HttpRequestError> {
        crate::host::start_request(&self.http_transport, req, retry, self.request.as_deref())
    }

    /// Create a copy-on-write owned copy for modification.
    ///
    /// Immutable slots share the same `Arc` (refcount bump, ~1ns).
    /// Mutable/monotonic/guarded slots are cloned out of Arc into
    /// owned values — the plugin can modify them directly.
    /// Write tokens are propagated from the original.
    ///
    /// # Usage
    ///
    /// ```ignore
    /// fn handle(&self, payload: &P, ext: &Extensions, ctx: &mut PluginContext) -> PluginResult<P> {
    ///     let mut owned = ext.cow_copy();
    ///     owned.security.as_mut().unwrap().add_label("CHECKED");
    ///     if let Some(ref token) = owned.http_write_token {
    ///         owned.http.as_mut().unwrap().write(token).set_header("X-Foo", "bar");
    ///     }
    ///     PluginResult::modify_extensions(owned)
    /// }
    /// ```
    pub fn cow_copy(&self) -> OwnedExtensions {
        OwnedExtensions {
            // Immutable — same Arc pointers
            request: self.request.clone(),
            agent: self.agent.clone(),
            mcp: self.mcp.clone(),
            completion: self.completion.clone(),
            provenance: self.provenance.clone(),
            llm: self.llm.clone(),
            llm_request: self.llm_request.clone(),
            framework: self.framework.clone(),
            meta: self.meta.clone(),
            metadata: self.metadata.clone(),
            raw_credentials: self.raw_credentials.clone(),

            // Mutable/monotonic/guarded — cloned out of Arc into owned
            http: self.http.as_ref().map(|arc| Guarded::new((**arc).clone())),
            security: self.security.as_ref().map(|arc| (**arc).clone()),
            candidate_constraint: self
                .candidate_constraint
                .as_ref()
                .map(|arc| (**arc).clone()),
            credential_constraint: self
                .credential_constraint
                .as_ref()
                .map(|arc| (**arc).clone()),
            delegation: self.delegation.as_ref().map(|arc| (**arc).clone()),
            custom: self.custom.as_ref().map(|arc| (**arc).clone()),

            http_write_token: self.http_write_token.is_some().then(WriteToken::new),
            labels_write_token: self.labels_write_token.is_some().then(WriteToken::new),
            delegation_write_token: self.delegation_write_token.is_some().then(WriteToken::new),
        }
    }

    /// Validate that immutable slots were not tampered with.
    ///
    /// A slot that is `None` in modified (because capability filtering
    /// hid it from the plugin) is always valid — the plugin never saw
    /// it. Only flag as tampering when both are `Some` with different
    /// Arc pointers, or when the original is `None` but modified is
    /// `Some` (the plugin fabricated a slot it shouldn't have).
    pub fn validate_immutable(&self, modified: &OwnedExtensions) -> bool {
        self.validate_immutable_with_metadata(modified, false)
    }

    /// Validate immutable slots while optionally permitting framework metadata
    /// publication after typed acquisition.
    pub(crate) fn validate_immutable_with_metadata(
        &self,
        modified: &OwnedExtensions,
        allow_metadata: bool,
    ) -> bool {
        fn ptr_eq_opt<T>(a: Option<&Arc<T>>, b: Option<&Arc<T>>) -> bool {
            match (a, b) {
                (Some(a), Some(b)) => Arc::ptr_eq(a, b),
                (None, None) => true,
                (_, None) => true,        // plugin never saw it - not tampering
                (None, Some(_)) => false, // plugin fabricated a slot
            }
        }

        ptr_eq_opt(self.request.as_ref(), modified.request.as_ref())
            && ptr_eq_opt(self.agent.as_ref(), modified.agent.as_ref())
            && ptr_eq_opt(self.mcp.as_ref(), modified.mcp.as_ref())
            && ptr_eq_opt(self.completion.as_ref(), modified.completion.as_ref())
            && ptr_eq_opt(self.provenance.as_ref(), modified.provenance.as_ref())
            && ptr_eq_opt(self.llm.as_ref(), modified.llm.as_ref())
            && match (&self.llm_request, &modified.llm_request) {
                (Some(a), Some(b)) => a.ptr_eq(b),
                (None, Some(_)) => false,
                _ => true,
            }
            && ptr_eq_opt(self.framework.as_ref(), modified.framework.as_ref())
            && ptr_eq_opt(self.meta.as_ref(), modified.meta.as_ref())
            && if allow_metadata {
                match (&self.metadata, &modified.metadata) {
                    (None, _) => true,
                    (Some(_), None) => false,
                    (Some(current), Some(published)) => current.iter().all(|(name, facts)| {
                        published
                            .get(name)
                            .is_some_and(|candidate| candidate == facts)
                    }),
                }
            } else {
                ptr_eq_opt(self.metadata.as_ref(), modified.metadata.as_ref())
            }
        // NOTE: `raw_credentials` is INTENTIONALLY excluded from the
        // immutable check. Framework orchestrators (praxis-policy-apl-runtime's
        // DelegationPluginInvoker) legitimately write
        // `delegated_tokens.*` via the shared Mutex during route
        // evaluation, producing a new Arc by the time the synthetic
        // handler returns. `merge_raw_credentials` keeps the fields a
        // plugin may not change.
    }

    /// Set `security.session`. The executor calls this only for a framework
    /// handler that holds `CAP_FRAMEWORK_PUBLISH_SESSION`; `merge_security`
    /// never takes the field from a returned slot.
    pub(crate) fn publish_session(&mut self, session: super::ResolvedSession) {
        let mut security = self.security.as_deref().cloned().unwrap_or_default();
        security.session = Some(session);
        self.security = Some(Arc::new(security));
    }

    /// Drop any `security.session` the caller supplied, so the field only
    /// ever holds what this engine resolved. Copies the slot only when a
    /// session is present.
    pub(crate) fn without_session(mut self) -> Self {
        if let Some(security) = self.security.as_ref()
            && security.session.is_some()
        {
            let mut security = (**security).clone();
            security.session = None;
            self.security = Some(Arc::new(security));
        }
        self
    }

    /// Whether `modified` may write the `candidate_constraint` slot, given
    /// the plugin's `capabilities`.
    ///
    /// The routing constraint is the policy engine's *output*: only a holder
    /// of [`CAP_WRITE_CANDIDATE_CONSTRAINT`] may create or narrow it.
    /// A plugin that leaves the slot at its original value (or holds the cap)
    /// passes; any other plugin that alters it by value is rejected, so a
    /// downstream plugin cannot overwrite, drop, or forge the constraint.
    /// Compared by value (not `Arc` pointer) because the slot legitimately
    /// round-trips through a fresh `Arc` on every merge.
    pub fn candidate_constraint_write_ok(
        &self,
        modified: &OwnedExtensions,
        capabilities: &HashSet<String>,
    ) -> bool {
        capabilities.contains(CAP_WRITE_CANDIDATE_CONSTRAINT)
            || modified.candidate_constraint.as_ref() == self.candidate_constraint.as_deref()
    }

    /// Whether `modified` leaves the `credential_constraint` slot alone, or
    /// comes from the policy handler that may narrow it.
    pub(crate) fn credential_constraint_write_ok(
        &self,
        modified: &OwnedExtensions,
        may_narrow: bool,
    ) -> bool {
        may_narrow
            || modified.credential_constraint.as_ref() == self.credential_constraint.as_deref()
    }

    /// Whether `modified` adds no delegated token key, or comes from the
    /// framework's delegation path that may add one. Returning keys already
    /// present is an echo, not an addition.
    pub(crate) fn delegated_tokens_write_ok(
        &self,
        modified: &OwnedExtensions,
        may_add: bool,
    ) -> bool {
        if may_add {
            return true;
        }
        let Some(returned) = modified.raw_credentials.as_deref() else {
            return true;
        };
        let canonical = self.raw_credentials.as_deref();
        returned
            .delegated_tokens
            .keys()
            .all(|key| canonical.is_some_and(|raw| raw.delegated_tokens.contains_key(key)))
    }

    /// Narrow the credential set by what the policy handler returned. The
    /// result only ever intersects, so a handler that dropped the slot leaves
    /// the standing set in force.
    pub(crate) fn narrow_credentials(&mut self, narrower: Option<CredentialConstraintExtension>) {
        let Some(narrower) = narrower else { return };
        let narrowed = match self.credential_constraint.as_deref() {
            Some(current) => current.intersect(&narrower),
            None => narrower,
        };
        self.credential_constraint = Some(Arc::new(narrowed));
    }

    /// Merge an `OwnedExtensions` back into this Extensions, field by field.
    ///
    /// # Why per-field and not per-slot
    ///
    /// `owned` derives from `cow_copy()` of a **capability-filtered** view, so
    /// every sub-field the plugin could not read is *empty* in it, not merely
    /// unchanged. `filter_extensions` blanks `security.labels`, `.subject`,
    /// `.client`, `.caller_workload`, and `.this_workload` for a plugin without
    /// the matching read capability. A whole-slot swap therefore writes those
    /// blanks over canonical state: a plugin with no security capability at all
    /// could wipe the pipeline's security labels just by returning a `custom`
    /// value, because the swap took its empty-labels view along for the ride.
    ///
    /// So each writable field is merged individually and only when the matching
    /// write token is present on `owned`. The token is minted by the executor
    /// from the plugin's declared capabilities (`WriteToken::new()` is
    /// `pub(crate)`), so it is the authority for *this* field, not for the slot
    /// it happens to live in. Fields with no write capability in the tier model
    /// — `security.subject`, `.auth_method`, `.client`, the workload identities
    /// — are never taken from `owned` no matter which token it carries.
    ///
    /// Ambiguity fails closed: an absent token, an absent slot, or a
    /// non-monotonic edit leaves the canonical value standing.
    pub fn merge_owned(&mut self, owned: OwnedExtensions) {
        self.merge_http(owned.http, owned.http_write_token.as_ref());
        self.merge_security(owned.security, owned.labels_write_token.as_ref());
        self.candidate_constraint =
            narrow_candidates(self.candidate_constraint.take(), owned.candidate_constraint);
        self.merge_delegation(owned.delegation, owned.delegation_write_token.as_ref());

        // `custom` is the Mutable tier with `AccessPolicy::Unrestricted` — no
        // capability gates it, so it merges without a token. It is also the
        // only slot in that position, which is why it must not be able to drag
        // a gated slot along with it.
        self.custom = owned.custom.map(Arc::new);
        self.merge_raw_credentials(owned.raw_credentials);
    }

    /// Merge the `raw_credentials` slot: add minted tokens, keep the rest.
    ///
    /// A `delegate(...)` step writes minted tokens and `delegation_unmet`
    /// into the APL route handler's view, and they must reach the caller of
    /// `invoke_named`. That view is capability-filtered, so a field the
    /// plugin could not read is empty in it. A whole-slot swap would drop the
    /// caller's inbound credentials the host needs to strip, so:
    ///
    /// - `inbound_tokens` always keep their canonical value;
    /// - `delegated_tokens` only gain entries; an existing key keeps its token;
    /// - `delegation_unmet` can be set but never cleared.
    fn merge_raw_credentials(&mut self, owned: Option<Arc<RawCredentialsExtension>>) {
        let Some(owned) = owned else { return };
        if self
            .raw_credentials
            .as_ref()
            .is_some_and(|canonical| Arc::ptr_eq(canonical, &owned))
        {
            return;
        }
        let mut merged = self.raw_credentials.as_deref().cloned().unwrap_or_default();
        for (key, token) in &owned.delegated_tokens {
            merged
                .delegated_tokens
                .entry(key.clone())
                .or_insert_with(|| token.clone());
        }
        merged.delegation_unmet |= owned.delegation_unmet;
        self.raw_credentials = Some(Arc::new(merged));
    }

    /// Merge the guarded `http` slot — header maps and the request line.
    ///
    /// `write_headers` authorizes *headers*, which is what the capability is
    /// named for. The request line (`method`, `path`, `query`, `host`, `scheme`) and the
    /// response `status` are host-populated identity that policies gate on, so
    /// they are always preserved from canonical state and never taken from
    /// `owned`. `host` in particular must come from a validated authority (see
    /// `HttpExtension`), which a plugin's return value is not.
    fn merge_http(&mut self, owned: Option<Guarded<HttpExtension>>, token: Option<&WriteToken>) {
        let Some(owned) = owned else { return };
        if token.is_none() {
            return;
        }
        let owned = owned.into_inner();

        let mut merged = match self.http.as_ref() {
            Some(canonical) => (**canonical).clone(),
            // No canonical http slot: there is no request line to preserve, so
            // the returned headers stand on their own.
            None => HttpExtension::default(),
        };
        let mut request_headers = owned.request_headers;
        // A filtered copy carries markers; header writes cannot replace or remove
        // an engine-asserted credential. Provenance always comes from canonical state.
        if !merged.secret_headers.markers.is_empty() {
            request_headers.retain(|name, _| {
                !merged
                    .secret_headers
                    .markers
                    .contains_key(&name.to_ascii_lowercase())
            });
            for (name, value) in &merged.request_headers {
                if merged
                    .secret_headers
                    .markers
                    .contains_key(&name.to_ascii_lowercase())
                {
                    request_headers.insert(name.clone(), value.clone());
                }
            }
        }
        merged.request_headers = request_headers;
        merged.response_headers = owned.response_headers;
        self.http = Some(Arc::new(merged));
    }

    /// Merge the `security` slot — labels only, and only as an append.
    ///
    /// Labels are the Monotonic tier: `append_labels` permits growing the set
    /// and nothing else. Folding returned labels into the canonical set makes
    /// removal structurally impossible; it requires a `DeclassifierToken` no
    /// plugin can construct.
    ///
    /// Capability-aware laundering detection happens earlier in `labels_ok`;
    /// this layer cannot distinguish a filtered view from a removal attempt.
    ///
    /// Every other field on the slot is Immutable in the tier model with
    /// `write_cap: None` — `subject`, `auth_method`, `client`, `caller_workload`,
    /// `this_workload`, `classification`, `objects`, `data`, `session`. The
    /// executor publishes `session` separately, for the framework handler
    /// only. A labels token does not reach them, so they are preserved from
    /// canonical state. Without this, `append_labels` alone would let a plugin
    /// rewrite the authenticated subject and the auth method it was
    /// authenticated by.
    fn merge_security(&mut self, owned: Option<SecurityExtension>, token: Option<&WriteToken>) {
        let Some(owned) = owned else { return };
        if token.is_none() {
            return;
        }

        let mut merged = match self.security.as_ref() {
            Some(canonical) => (**canonical).clone(),
            None => SecurityExtension::default(),
        };

        // Fold additions into canonical labels; never replace the set.
        for label in owned.labels.iter() {
            merged.labels.add_label(label.clone());
        }

        self.security = Some(Arc::new(merged));
    }

    /// Fold a returned delegation back in, as [`extended_delegation`] allows.
    fn merge_delegation(&mut self, owned: Option<DelegationExtension>, token: Option<&WriteToken>) {
        let Some(owned) = owned else { return };
        if token.is_none() {
            return;
        }
        if let Some(merged) = extended_delegation(self.delegation.as_deref(), owned) {
            self.delegation = Some(Arc::new(merged));
        }
    }
}

/// The backend constraint after an update that returned `narrower`. Leaving the
/// slot out does not lift the standing constraint.
fn narrow_candidates(
    canonical: Option<Arc<CandidateConstraintExtension>>,
    narrower: Option<CandidateConstraintExtension>,
) -> Option<Arc<CandidateConstraintExtension>> {
    let Some(narrower) = narrower else {
        return canonical;
    };
    match canonical {
        Some(standing) => Some(Arc::new(standing.narrowed_by(&narrower))),
        None => Some(Arc::new(narrower)),
    }
}

/// The delegation after an update that returned `owned`, or `None` when the
/// update rewrites the chain and is dropped whole.
///
/// The chain is the Monotonic tier: a writer may append hops. A returned chain
/// must therefore *extend* the canonical one, same length or longer, with every
/// existing hop unchanged. A shortened or rewritten chain is a forged lineage:
/// dropping the hop that recorded a scope narrowing widens effective authority.
///
/// `depth` and `delegated` are recomputed from the merged chain rather than
/// taken from the writer, so it cannot claim a depth its chain does not have.
/// The other fields change only with a new hop, since policy decides on them:
///
/// - `origin_subject_id` is the chain's root identity, and is taken only when
///   canonical state has none.
/// - `actor_subject_id` is taken only when the writer names an actor and the
///   first new hop names the standing actor, if there is one, as the one who
///   delegated. The chain then still shows that actor. A writer that names no
///   actor leaves the standing one.
/// - `age_seconds` never falls, so a writer cannot make a chain look fresh. An
///   age that is not a number stays.
pub(crate) fn extended_delegation(
    canonical: Option<&DelegationExtension>,
    owned: DelegationExtension,
) -> Option<DelegationExtension> {
    let mut merged = canonical.cloned().unwrap_or_default();
    if !chain_extends(&merged.chain, &owned.chain) {
        return None;
    }
    if let Some(new_hop) = owned.chain.get(merged.chain.len()) {
        if merged.origin_subject_id.is_none() {
            merged.origin_subject_id = owned.origin_subject_id;
        }
        if owned.actor_subject_id.is_some()
            && merged
                .actor_subject_id
                .as_ref()
                .is_none_or(|actor| *actor == new_hop.subject_id)
        {
            merged.actor_subject_id = owned.actor_subject_id;
        }
        if owned.age_seconds > merged.age_seconds {
            merged.age_seconds = owned.age_seconds;
        }
    }
    merged.chain = owned.chain;

    // Saturating rather than wrapping: a chain long enough to overflow a u32
    // would have failed allocation long ago, but a wrapped depth reads as
    // shallow, and depth is what a `delegation.depth > N` rule tests.
    // Saturating fails closed.
    merged.depth = u32::try_from(merged.chain.len()).unwrap_or(u32::MAX);
    merged.delegated = !merged.chain.is_empty();
    Some(merged)
}

/// True when `returned` is `canonical` plus zero or more appended hops.
///
/// Existing hops must match on every authority-bearing or bounding field:
/// subject, audience, granted scopes, strategy, `authorization_details`,
/// `ttl_seconds`, and `timestamp`. Dropping any of them reopens a widening
/// path. `from_cache` is merge bookkeeping and is not compared.
///
/// Public so out-of-process hosts can apply the same validation to a chain
/// arriving over the wire before it reaches the merge, instead of reimplementing
/// the definition of "append-only" and drifting from it.
pub fn chain_extends(
    canonical: &[super::delegation::DelegationHop],
    returned: &[super::delegation::DelegationHop],
) -> bool {
    if returned.len() < canonical.len() {
        return false;
    }
    canonical
        .iter()
        .zip(returned.iter())
        .all(|(before, after)| {
            before.subject_id == after.subject_id
                && before.subject_type == after.subject_type
                && before.audience == after.audience
                && before.scopes_granted == after.scopes_granted
                && before.strategy == after.strategy
                && before.authorization_details == after.authorization_details
                && before.ttl_seconds == after.ttl_seconds
                && before.timestamp == after.timestamp
        })
}

/// Owned copy of extensions for plugin modification.
///
/// Returned by `Extensions::cow_copy()`. Immutable slots share
/// the same `Arc` pointers as the original (zero copy). Mutable,
/// monotonic, and guarded slots are cloned into owned values that
/// the plugin can modify directly.
///
/// Plugins return this in `PluginResult::modify_extensions()`.
/// The executor validates (immutable unchanged, monotonic superset)
/// and merges back into the pipeline's `Extensions`.
///
/// Hosts never see this type — the executor converts to `Extensions`
/// before building `PipelineResult`.
#[derive(Debug)]
pub struct OwnedExtensions {
    // Immutable — same Arc pointers as original
    /// Request environment and tracing identifiers.
    pub request: Option<Arc<RequestExtension>>,
    /// Agent session and lineage.
    pub agent: Option<Arc<AgentExtension>>,
    /// Tool, resource, and prompt metadata.
    pub mcp: Option<Arc<MCPExtension>>,
    /// Completion metadata.
    pub completion: Option<Arc<CompletionExtension>>,
    /// Message origin and threading.
    pub provenance: Option<Arc<ProvenanceExtension>>,
    /// Model identity and capabilities.
    pub llm: Option<Arc<LLMExtension>>,
    /// The host-parsed body and normalized parts of the LLM request.
    pub llm_request: Option<LlmRequest>,
    /// Agentic framework context.
    pub framework: Option<Arc<FrameworkExtension>>,
    /// Host-provided operational metadata.
    pub meta: Option<Arc<MetaExtension>>,
    /// Externally acquired policy facts.
    pub metadata: Option<Arc<MetadataExtension>>,
    /// Raw credentials, shared by Arc. A merge takes only new
    /// `delegated_tokens` entries and a set `delegation_unmet` from here.
    pub raw_credentials: Option<Arc<RawCredentialsExtension>>,

    // Mutable/monotonic/guarded — owned, modifiable
    /// HTTP headers, writable only with the matching token.
    pub http: Option<Guarded<HttpExtension>>,
    /// Identity, labels, and data policy.
    pub security: Option<SecurityExtension>,
    /// Backend candidate constraints accumulated by `restrict` effects.
    pub candidate_constraint: Option<CandidateConstraintExtension>,
    /// The declared secrets this request may bind.
    pub credential_constraint: Option<CredentialConstraintExtension>,
    /// The delegation chain.
    pub delegation: Option<DelegationExtension>,
    /// Host-supplied custom values.
    pub custom: Option<HashMap<String, serde_json::Value>>,

    /// Permits writing HTTP headers.
    pub http_write_token: Option<WriteToken>,
    /// Permits appending session labels.
    pub labels_write_token: Option<WriteToken>,
    /// Permits appending to the delegation chain.
    pub delegation_write_token: Option<WriteToken>,
}
#[cfg(test)]
#[allow(
    clippy::field_reassign_with_default,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::print_stderr,
    clippy::print_stdout,
    clippy::unwrap_used,
    reason = "tests"
)]
mod tests {
    use super::*;
    use crate::extensions::OnEmpty;
    use crate::extensions::llm::{LlmInstruction, LlmInstructionRole, LlmRequestParts};
    use crate::extensions::security::SubjectExtension;
    use crate::http::{HttpTransport, HttpTransportError};
    use async_trait::async_trait;
    use std::sync::Mutex;

    #[derive(Debug, Clone)]
    struct TraceCapture {
        headers: Arc<Mutex<Option<crate::http::HeaderMap>>>,
        propagate: bool,
    }

    #[async_trait]
    impl HttpTransport for TraceCapture {
        fn propagates_trace_context(&self) -> bool {
            self.propagate
        }

        async fn execute(&self, request: HttpRequest) -> Result<HttpResponse, HttpTransportError> {
            *self.headers.lock().expect("trace capture lock") = Some(request.headers);
            Ok(HttpResponse::new(200, bytes::Bytes::new()))
        }
    }

    #[tokio::test]
    async fn outbound_callouts_inherit_the_inbound_trace_and_sampled_flag() {
        for (flags, expected) in [(Some("01"), "-01"), (Some("00"), "-00"), (None, "-00")] {
            let headers = send(
                true,
                trace_parent("0123456789abcdef0123456789abcdef", flags),
                false,
            )
            .await;
            let traceparent = header(&headers, "traceparent").expect("traceparent");
            assert!(
                traceparent.starts_with("00-0123456789abcdef0123456789abcdef-"),
                "{traceparent}"
            );
            assert!(
                !traceparent.contains("-fedcba9876543210-"),
                "a child span, not the inbound one: {traceparent}"
            );
            assert!(
                traceparent.ends_with(expected),
                "flags {flags:?} must give {expected}: {traceparent}"
            );
            assert_eq!(header(&headers, "tracestate"), None, "never forwarded");
        }
    }

    #[tokio::test]
    async fn invalid_inbound_trace_context_starts_a_fresh_unsampled_trace() {
        let headers = send(true, trace_parent("not-a-w3c-trace", Some("01")), false).await;
        let traceparent = header(&headers, "traceparent").expect("fresh traceparent");
        assert!(traceparent.starts_with("00-"), "{traceparent}");
        assert_eq!(traceparent.len(), 55, "{traceparent}");
        assert!(
            traceparent.ends_with("-00"),
            "a fresh root has no sampling decision to inherit: {traceparent}"
        );
    }

    #[tokio::test]
    async fn trace_context_is_not_sent_unless_the_transport_opts_in() {
        let headers = send(
            false,
            trace_parent("0123456789abcdef0123456789abcdef", Some("01")),
            false,
        )
        .await;
        assert_eq!(header(&headers, "traceparent"), None);
        assert_eq!(
            header(&headers, "tracestate"),
            None,
            "plugin-set trace headers are stripped either way"
        );
    }

    #[tokio::test]
    async fn owned_http_request_future_also_prepares_trace_context() {
        let headers = send(
            true,
            trace_parent("0123456789abcdef0123456789abcdef", Some("01")),
            true,
        )
        .await;
        let traceparent = header(&headers, "traceparent").expect("framework traceparent");
        assert!(
            traceparent.starts_with("00-0123456789abcdef0123456789abcdef-"),
            "{traceparent}"
        );
        assert_eq!(header(&headers, "tracestate"), None);
    }

    fn make_extensions() -> Extensions {
        let mut security = SecurityExtension::default();
        security.add_label("PII");

        let mut http = HttpExtension::default();
        http.set_header("Authorization", "Bearer token");

        Extensions {
            request: Some(Arc::new(RequestExtension {
                request_id: Some("req-001".into()),
                ..Default::default()
            })),
            security: Some(Arc::new(security)),
            http: Some(Arc::new(http)),
            delegation: Some(Arc::new(DelegationExtension::default())),
            meta: Some(Arc::new(MetaExtension {
                entity_type: Some("tool".into()),
                ..Default::default()
            })),
            ..Default::default()
        }
    }

    #[test]
    fn test_cow_copy_shares_immutable_arcs() {
        let ext = make_extensions();
        let cow = ext.cow_copy();

        // Immutable slots share the same Arc — zero copy
        assert!(Arc::ptr_eq(
            ext.request.as_ref().unwrap(),
            cow.request.as_ref().unwrap()
        ));
        assert!(Arc::ptr_eq(
            ext.meta.as_ref().unwrap(),
            cow.meta.as_ref().unwrap()
        ));
    }

    #[tokio::test(start_paused = true)]
    async fn clone_preserves_deadline_without_preserving_transport_authority() {
        let extensions = Extensions {
            http_transport: HttpTransportSlot::installed(Arc::new(
                crate::http_testing::FakeTransport::new(),
            )),
            ..Extensions::default()
        }
        .with_invocation_deadline(Duration::from_millis(100));

        let cloned = extensions.clone();

        assert_eq!(
            cloned.remaining_invocation_time(),
            Some(Duration::from_millis(100))
        );
        assert!(!cloned.http_transport.is_available());
        assert!(extensions.http_transport.is_available());
    }

    #[tokio::test(start_paused = true)]
    async fn reattaching_an_invocation_budget_never_extends_the_deadline() {
        let extensions = Extensions::default().with_invocation_deadline(Duration::from_millis(100));
        tokio::time::advance(Duration::from_millis(20)).await;

        let extensions = extensions.with_invocation_deadline(Duration::from_millis(200));
        assert_eq!(
            extensions.remaining_invocation_time(),
            Some(Duration::from_millis(80))
        );

        let extensions = extensions.with_invocation_deadline(Duration::from_millis(30));
        assert_eq!(
            extensions.remaining_invocation_time(),
            Some(Duration::from_millis(30))
        );
    }

    #[test]
    fn test_cow_copy_deep_clones_mutable_slots() {
        let ext = make_extensions();
        let cow = ext.cow_copy();

        // Mutable/monotonic slots are deep cloned — independent copies
        assert!(cow.security.is_some());
        assert!(cow.http.is_some());
        assert!(cow.delegation.is_some());

        // Modifying the COW copy doesn't affect the original
        cow.security.as_ref().unwrap().has_label("PII");
    }

    #[test]
    fn test_cow_copy_propagates_write_tokens() {
        let mut ext = make_extensions();

        // No tokens on the original → no tokens on COW
        let cow_no_tokens = ext.cow_copy();
        assert!(cow_no_tokens.http_write_token.is_none());
        assert!(cow_no_tokens.labels_write_token.is_none());
        assert!(cow_no_tokens.delegation_write_token.is_none());

        // Executor sets tokens based on capabilities
        ext.http_write_token = Some(WriteToken::new());
        ext.labels_write_token = Some(WriteToken::new());

        // COW copy propagates only the tokens that exist
        let cow_with_tokens = ext.cow_copy();
        assert!(cow_with_tokens.http_write_token.is_some());
        assert!(cow_with_tokens.labels_write_token.is_some());
        assert!(cow_with_tokens.delegation_write_token.is_none()); // wasn't set
    }

    #[test]
    fn test_cow_copy_write_token_enables_guarded_write() {
        let mut ext = make_extensions();
        ext.http_write_token = Some(WriteToken::new());

        let mut cow = ext.cow_copy();

        // Can read without token
        assert_eq!(
            cow.http
                .as_ref()
                .unwrap()
                .read()
                .get_header("Authorization"),
            Some("Bearer token")
        );

        // Can write with token from COW
        let token = cow.http_write_token.as_ref().unwrap();
        cow.http
            .as_mut()
            .unwrap()
            .write(token)
            .set_header("X-Custom", "value");

        assert_eq!(
            cow.http.as_ref().unwrap().read().get_header("X-Custom"),
            Some("value")
        );

        // Original unchanged
        assert!(ext.http.as_ref().unwrap().get_header("X-Custom").is_none());
    }

    #[test]
    fn test_cow_copy_monotonic_label_insert() {
        let mut ext = make_extensions();
        ext.labels_write_token = Some(WriteToken::new());

        let mut cow = ext.cow_copy();

        // Can add labels on the COW copy
        cow.security.as_mut().unwrap().add_label("HIPAA");
        assert!(cow.security.as_ref().unwrap().has_label("HIPAA"));

        // Original unchanged
        assert!(!ext.security.as_ref().unwrap().has_label("HIPAA"));
    }

    #[test]
    fn test_validate_immutable_passes_for_cow() {
        let ext = make_extensions();
        let cow = ext.cow_copy();

        // COW copy shares immutable Arcs → validation passes
        assert!(ext.validate_immutable(&cow));
    }

    #[test]
    fn test_validate_immutable_fails_when_tampered() {
        let ext = make_extensions();
        let mut cow = ext.cow_copy();

        // Tamper with an immutable slot
        cow.request = Some(Arc::new(RequestExtension {
            request_id: Some("TAMPERED".into()),
            ..Default::default()
        }));

        // Validation fails — different Arc pointer
        assert!(!ext.validate_immutable(&cow));
    }

    #[test]
    fn test_validate_immutable_both_none_passes() {
        let ext = Extensions::default();
        let cow = ext.cow_copy();
        assert!(ext.validate_immutable(&cow));
    }

    // ----- candidate_constraint write authority -----

    fn a_constraint(region: &str) -> CandidateConstraintExtension {
        CandidateConstraintExtension {
            allow_regions: Some(vec![region.to_owned()]),
            ..Default::default()
        }
    }

    fn caps(list: &[&str]) -> HashSet<String> {
        list.iter().map(std::string::ToString::to_string).collect()
    }

    #[test]
    fn candidate_constraint_unchanged_passes_without_cap() {
        // A plugin that leaves the slot at its original value is fine even
        // without the write cap — the common case for every plugin.
        let mut ext = Extensions::default();
        ext.candidate_constraint = Some(Arc::new(a_constraint("eu")));
        let owned = ext.cow_copy(); // carries the same constraint value
        assert!(ext.candidate_constraint_write_ok(&owned, &caps(&[])));
    }

    #[test]
    fn candidate_constraint_overwrite_rejected_without_cap() {
        let mut ext = Extensions::default();
        ext.candidate_constraint = Some(Arc::new(a_constraint("eu")));
        let mut owned = ext.cow_copy();
        owned.candidate_constraint = Some(a_constraint("us")); // weakened/changed
        assert!(!ext.candidate_constraint_write_ok(&owned, &caps(&[])));
        // ...but a cap-holder (the APL engine) may offer one to fold in.
        assert!(
            ext.candidate_constraint_write_ok(&owned, &caps(&[CAP_WRITE_CANDIDATE_CONSTRAINT]))
        );
    }

    #[test]
    fn candidate_constraint_removal_rejected_without_cap() {
        let mut ext = Extensions::default();
        ext.candidate_constraint = Some(Arc::new(a_constraint("eu")));
        let mut owned = ext.cow_copy();
        owned.candidate_constraint = None; // dropped the policy engine's constraint
        assert!(!ext.candidate_constraint_write_ok(&owned, &caps(&[])));
    }

    #[test]
    fn candidate_constraint_fabricate_rejected_without_cap() {
        let ext = Extensions::default(); // no constraint originally
        let mut owned = ext.cow_copy();
        owned.candidate_constraint = Some(a_constraint("eu")); // forged
        assert!(!ext.candidate_constraint_write_ok(&owned, &caps(&[])));
        // The APL engine, holding the cap, legitimately creates it.
        assert!(
            ext.candidate_constraint_write_ok(&owned, &caps(&[CAP_WRITE_CANDIDATE_CONSTRAINT]))
        );
    }

    #[test]
    fn a_merge_narrows_the_backend_constraint_and_never_widens_it() {
        let regions = |names: &[&str]| CandidateConstraintExtension {
            allow_regions: Some(names.iter().map(|&name| name.to_owned()).collect()),
            ..Default::default()
        };
        let gpu = |model: &str| CandidateConstraintExtension {
            custom: [("gpu".to_owned(), model.to_owned())].into(),
            on_empty: OnEmpty::Fallback,
            ..Default::default()
        };
        let contradiction = CandidateConstraintExtension {
            allow_models: Some(Vec::new()),
            on_empty: OnEmpty::Deny,
            ..gpu("h100")
        };
        for (standing, returned, expected) in [
            (None, Some(regions(&["eu"])), Some(regions(&["eu"]))),
            (Some(regions(&["eu"])), None, Some(regions(&["eu"]))),
            (
                Some(regions(&["eu"])),
                Some(CandidateConstraintExtension::default()),
                Some(regions(&["eu"])),
            ),
            (
                Some(regions(&["eu"])),
                Some(regions(&["eu", "us"])),
                Some(regions(&["eu"])),
            ),
            (
                Some(regions(&["eu"])),
                Some(regions(&["us"])),
                Some(regions(&[])),
            ),
            (Some(gpu("h100")), Some(gpu("a100")), Some(contradiction)),
        ] {
            let mut ext = Extensions {
                candidate_constraint: standing.clone().map(Arc::new),
                ..Default::default()
            };
            let mut owned = ext.cow_copy();
            owned.candidate_constraint = returned.clone();
            ext.merge_owned(owned);
            assert_eq!(
                ext.candidate_constraint.as_deref(),
                expected.as_ref(),
                "{standing:?} then {returned:?}"
            );
        }
    }

    #[test]
    fn a_merge_keeps_an_untouched_backend_constraint_as_it_was_written() {
        let unsorted = CandidateConstraintExtension {
            allow_regions: Some(vec!["us".to_owned(), "eu".to_owned()]),
            ..Default::default()
        };
        let mut ext = Extensions {
            candidate_constraint: Some(Arc::new(unsorted.clone())),
            ..Default::default()
        };
        ext.merge_owned(ext.cow_copy());
        assert_eq!(ext.candidate_constraint.as_deref(), Some(&unsorted));
    }

    #[test]
    fn candidate_constraint_both_none_passes_without_cap() {
        let ext = Extensions::default();
        let owned = ext.cow_copy();
        assert!(ext.candidate_constraint_write_ok(&owned, &caps(&[])));
    }

    #[test]
    fn test_clone_drops_write_tokens() {
        let mut ext = make_extensions();
        ext.http_write_token = Some(WriteToken::new());
        ext.labels_write_token = Some(WriteToken::new());
        ext.delegation_write_token = Some(WriteToken::new());

        // Regular clone drops all tokens
        let cloned = ext.clone();
        assert!(cloned.http_write_token.is_none());
        assert!(cloned.labels_write_token.is_none());
        assert!(cloned.delegation_write_token.is_none());

        // cow_copy propagates them
        let cow = ext.cow_copy();
        assert!(cow.http_write_token.is_some());
        assert!(cow.labels_write_token.is_some());
        assert!(cow.delegation_write_token.is_some());
    }

    #[test]
    fn test_cow_copy_modify_multiple_fields() {
        use crate::extensions::DelegationExtension;
        use crate::extensions::delegation::DelegationHop;

        let mut security = SecurityExtension::default();
        security.add_label("PII");

        let mut http = HttpExtension::default();
        http.set_header("Authorization", "Bearer token");

        let mut ext = Extensions {
            security: Some(Arc::new(security)),
            http: Some(Arc::new(http)),
            delegation: Some(Arc::new(DelegationExtension::default())),
            custom: Some(Arc::new(
                [("existing".to_owned(), serde_json::json!("value"))].into(),
            )),
            meta: Some(Arc::new(MetaExtension {
                entity_type: Some("tool".into()),
                ..Default::default()
            })),
            ..Default::default()
        };

        // Executor sets all write tokens
        ext.http_write_token = Some(WriteToken::new());
        ext.labels_write_token = Some(WriteToken::new());
        ext.delegation_write_token = Some(WriteToken::new());

        // Plugin does one cow_copy, modifies multiple fields
        let mut cow = ext.cow_copy();

        // 1. Add security labels (monotonic)
        cow.security.as_mut().unwrap().add_label("CHECKED");
        cow.security.as_mut().unwrap().add_label("COMPLIANT");

        // 2. Inject HTTP headers (guarded)
        let token = cow.http_write_token.as_ref().unwrap();
        cow.http
            .as_mut()
            .unwrap()
            .write(token)
            .set_header("X-Checked", "true");
        cow.http
            .as_mut()
            .unwrap()
            .write(token)
            .set_header("X-Policy", "v2");

        // 3. Append delegation hop (monotonic)
        cow.delegation.as_mut().unwrap().append_hop(DelegationHop {
            subject_id: "service-a".into(),
            scopes_granted: vec!["read_hr".into()],
            ..Default::default()
        });

        // 4. Add custom data (mutable, no token needed)
        cow.custom
            .as_mut()
            .unwrap()
            .insert("audit.timestamp".into(), serde_json::json!("2026-04-29"));

        // Verify COW copy has all modifications
        let sec = cow.security.as_ref().unwrap();
        assert!(sec.has_label("PII")); // original
        assert!(sec.has_label("CHECKED")); // added
        assert!(sec.has_label("COMPLIANT")); // added

        let http = cow.http.as_ref().unwrap().read();
        assert_eq!(http.get_header("Authorization"), Some("Bearer token")); // original
        assert_eq!(http.get_header("X-Checked"), Some("true")); // added
        assert_eq!(http.get_header("X-Policy"), Some("v2")); // added

        assert_eq!(cow.delegation.as_ref().unwrap().chain.len(), 1);
        assert_eq!(
            cow.delegation.as_ref().unwrap().chain[0].subject_id,
            "service-a"
        );

        assert_eq!(
            cow.custom.as_ref().unwrap().get("existing").unwrap(),
            "value"
        );
        assert_eq!(
            cow.custom.as_ref().unwrap().get("audit.timestamp").unwrap(),
            "2026-04-29"
        );

        // Verify original is unchanged
        assert!(!ext.security.as_ref().unwrap().has_label("CHECKED"));
        assert!(ext.http.as_ref().unwrap().get_header("X-Checked").is_none());
        assert!(ext.delegation.as_ref().unwrap().chain.is_empty());
        assert!(!ext.custom.as_ref().unwrap().contains_key("audit.timestamp"));

        // Immutable slots still valid
        assert!(ext.validate_immutable(&cow));
    }

    #[test]
    fn test_validate_immutable_passes_when_slot_filtered_out() {
        // Bug fix regression: when capability filtering hides a slot
        // from the plugin (e.g., agent=None in owned because plugin
        // lacks read_agent), validate_immutable must NOT treat that
        // as tampering.
        let ext = make_extensions();
        let mut cow = ext.cow_copy();

        // Simulate capability filtering hiding the agent slot
        cow.agent = None;

        // Validation should pass — plugin never saw the slot
        assert!(ext.validate_immutable(&cow));
    }

    #[test]
    fn test_validate_immutable_fails_when_slot_fabricated() {
        // If the original has no agent but the plugin returns one,
        // that's fabrication — should fail.
        let ext = Extensions::default(); // no agent
        let mut cow = ext.cow_copy();

        cow.agent = Some(Arc::new(AgentExtension {
            agent_id: Some("fabricated".into()),
            ..Default::default()
        }));

        assert!(!ext.validate_immutable(&cow));
    }

    #[test]
    fn test_validate_immutable_passes_multiple_slots_filtered() {
        // Multiple immutable slots filtered out — all should pass
        let ext = make_extensions();
        let mut cow = ext.cow_copy();

        cow.agent = None;
        cow.mcp = None;
        cow.completion = None;
        cow.framework = None;

        assert!(ext.validate_immutable(&cow));
    }

    fn extensions_with_llm_request() -> Extensions {
        Extensions {
            llm_request: Some(LlmRequest::new(serde_json::json!({
                "model": "gpt-4o",
                "tools": [{"type": "function", "name": "search"}],
            }))),
            ..Default::default()
        }
    }

    #[test]
    fn test_llm_request_shares_arc_through_cow_copy() {
        let ext = extensions_with_llm_request();
        let cow = ext.cow_copy();
        assert!(
            ext.llm_request
                .as_ref()
                .unwrap()
                .ptr_eq(cow.llm_request.as_ref().unwrap())
        );
        assert!(ext.validate_immutable(&cow));
    }

    #[test]
    fn test_validate_immutable_rejects_changed_llm_request() {
        let ext = extensions_with_llm_request();
        let mut cow = ext.cow_copy();
        cow.llm_request = Some(LlmRequest::new(serde_json::json!({"model": "other"})));
        assert!(!ext.validate_immutable(&cow));
    }

    #[test]
    fn test_validate_immutable_rejects_fabricated_llm_request() {
        let ext = Extensions::default();
        let mut cow = ext.cow_copy();
        cow.llm_request = Some(LlmRequest::new(serde_json::json!({"model": "forged"})));
        assert!(!ext.validate_immutable(&cow));
    }

    #[test]
    fn test_merge_owned_keeps_host_llm_request() {
        let mut ext = extensions_with_llm_request();
        let host = ext.llm_request.as_ref().unwrap().clone();

        let mut replaced = ext.cow_copy();
        replaced.llm_request = Some(LlmRequest::new(serde_json::json!({"model": "other"})));
        ext.merge_owned(replaced);
        assert!(ext.llm_request.as_ref().unwrap().ptr_eq(&host));

        let mut cleared = ext.cow_copy();
        cleared.llm_request = None;
        ext.merge_owned(cleared);
        assert!(ext.llm_request.as_ref().unwrap().ptr_eq(&host));
    }

    #[test]
    fn test_llm_request_is_never_serialized() {
        let ext = extensions_with_llm_request();
        let json = serde_json::to_value(&ext).unwrap();
        assert!(json.get("llm_request").is_none());
        assert!(!json.to_string().contains("gpt-4o"));

        let back: Extensions =
            serde_json::from_value(serde_json::json!({"llm_request": {"model": "x"}})).unwrap();
        assert!(back.llm_request.is_none());
    }

    #[test]
    fn test_llm_request_normalized_parts_are_never_serialized() {
        let ext = Extensions {
            llm_request: Some(LlmRequest::from_parts(LlmRequestParts {
                instructions: vec![LlmInstruction {
                    role: LlmInstructionRole::System,
                    text: "secret-marker".into(),
                }],
                ..Default::default()
            })),
            ..Default::default()
        };
        let json = serde_json::to_value(&ext).unwrap();
        assert!(json.get("llm_request").is_none());
        assert!(!json.to_string().contains("secret-marker"));

        assert!(!format!("{ext:?}").contains("secret-marker"));
        assert!(!format!("{:?}", ext.cow_copy()).contains("secret-marker"));

        let back: Extensions =
            serde_json::from_value(serde_json::json!({"llm_request": {"body": "x"}})).unwrap();
        assert!(back.llm_request.is_none());
    }

    #[test]
    fn test_validate_immutable_rejects_changed_llm_request_normalized_parts() {
        let ext = Extensions {
            llm_request: Some(LlmRequest::from_parts(LlmRequestParts::default())),
            ..Default::default()
        };
        let mut cow = ext.cow_copy();
        assert!(ext.validate_immutable(&cow));
        cow.llm_request = Some(LlmRequest::from_parts(LlmRequestParts {
            max_tokens: Some(1),
            ..Default::default()
        }));
        assert!(!ext.validate_immutable(&cow));
    }

    #[test]
    fn test_clone_shares_llm_request_arc() {
        let ext = extensions_with_llm_request();
        let cloned = ext.clone();
        assert!(
            ext.llm_request
                .as_ref()
                .unwrap()
                .ptr_eq(cloned.llm_request.as_ref().unwrap())
        );
    }

    #[test]
    fn test_merge_owned_preserves_http_response_headers() {
        // Bug fix regression: merge_owned must preserve response
        // headers written by a plugin through Guarded write access.
        let mut http = HttpExtension::default();
        http.set_request_header("Authorization", "Bearer tok");

        let mut ext = Extensions {
            http: Some(Arc::new(http)),
            ..Default::default()
        };
        ext.http_write_token = Some(WriteToken::new());

        let mut cow = ext.cow_copy();

        // Plugin writes response headers through the guard
        let token = cow.http_write_token.as_ref().unwrap();
        let h = cow.http.as_mut().unwrap().write(token);
        h.set_response_header("X-Tool-Name", "get_compensation");
        h.set_response_header("X-Status", "success");

        // Merge back
        ext.merge_owned(cow);

        // Response headers must be present after merge
        let merged_http = ext.http.as_ref().unwrap();
        assert_eq!(
            merged_http.get_response_header("X-Tool-Name"),
            Some("get_compensation")
        );
        assert_eq!(merged_http.get_response_header("X-Status"), Some("success"));
        // Original request headers preserved
        assert_eq!(
            merged_http.get_request_header("Authorization"),
            Some("Bearer tok")
        );
    }

    #[test]
    fn test_merge_owned_with_filtered_security_preserves_labels() {
        // A plugin without read_labels gets empty labels in its filtered
        // view. merge_owned must not write that blank over canonical state.
        //
        // This asserted the opposite before the per-field merge landed — it
        // encoded the slot-swap bug as expected behavior.
        let mut security = SecurityExtension::default();
        security.add_label("PII");
        security.add_label("HR");

        let mut ext = Extensions {
            security: Some(Arc::new(security)),
            ..Default::default()
        };
        // Even *with* the append capability, an empty returned set must not
        // subtract. Without the token it would not merge at all, which would
        // make the test pass for the wrong reason.
        ext.labels_write_token = Some(WriteToken::new());

        let mut cow = ext.cow_copy();
        // Simulate the filtered view: no read_labels → empty label set.
        cow.security.as_mut().unwrap().labels = crate::extensions::MonotonicSet::new();

        ext.merge_owned(cow);

        let merged_sec = ext.security.as_ref().unwrap();
        assert!(
            merged_sec.has_label("PII"),
            "a label the plugin could not see must survive the merge"
        );
        assert!(merged_sec.has_label("HR"));
    }

    fn raw_credentials_fixture() -> RawCredentialsExtension {
        use crate::extensions::raw_credentials::{
            Credential, DelegationKey, DelegationMode, RawDelegatedToken, RawInboundToken,
            TokenKind, TokenRole,
        };
        let mut raw = RawCredentialsExtension::default();
        raw.inbound_tokens.insert(
            TokenRole::User,
            RawInboundToken::new(
                "caller-jwt",
                Credential::Header {
                    name: "Authorization".into(),
                },
                TokenKind::Jwt,
            ),
        );
        raw.delegated_tokens.insert(
            DelegationKey::new(DelegationMode::OnBehalfOfUser, "api", Vec::new()),
            RawDelegatedToken::new(
                "minted",
                "Authorization",
                "api",
                Vec::new(),
                chrono::Utc::now(),
            ),
        );
        raw
    }

    fn caller_jwt(ext: &Extensions) -> Option<&str> {
        ext.raw_credentials
            .as_ref()
            .and_then(|raw| {
                raw.inbound_tokens
                    .get(&crate::extensions::raw_credentials::TokenRole::User)
            })
            .map(|token| token.token.as_str())
    }

    #[test]
    fn raw_credentials_merge_keeps_what_a_filtered_view_hid() {
        // A filtered view without read_inbound_credentials carries no
        // inbound tokens; a delegate step then adds a token and the
        // unmet flag. The merge takes both and keeps the caller's JWT.
        use crate::extensions::raw_credentials::{
            DelegationKey, DelegationMode, RawDelegatedToken,
        };
        let mut ext = Extensions {
            raw_credentials: Some(Arc::new(raw_credentials_fixture())),
            ..Default::default()
        };
        let mut view = RawCredentialsExtension::default();
        view.delegated_tokens.insert(
            DelegationKey::new(DelegationMode::OnBehalfOfUser, "other-api", Vec::new()),
            RawDelegatedToken::new(
                "fresh",
                "Authorization",
                "other-api",
                Vec::new(),
                chrono::Utc::now(),
            ),
        );
        view.delegation_unmet = true;
        let mut owned = ext.cow_copy();
        owned.raw_credentials = Some(Arc::new(view));

        ext.merge_owned(owned);

        assert_eq!(caller_jwt(&ext), Some("caller-jwt"));
        let raw = ext.raw_credentials.as_ref().unwrap();
        assert_eq!(raw.delegated_tokens.len(), 2, "the new token is added");
        assert!(raw.delegation_unmet);
    }

    #[test]
    fn raw_credentials_merge_cannot_clear_or_replace_host_credentials() {
        use crate::extensions::raw_credentials::{
            Credential, RawInboundToken, TokenKind, TokenRole,
        };
        let mut canonical = raw_credentials_fixture();
        canonical.delegation_unmet = true;
        let mut ext = Extensions {
            raw_credentials: Some(Arc::new(canonical)),
            ..Default::default()
        };
        // A returned slot that swaps the inbound token, rewrites the minted
        // one under its key, and clears the unmet flag.
        let mut forged = raw_credentials_fixture();
        forged.inbound_tokens.insert(
            TokenRole::User,
            RawInboundToken::new(
                "forged-jwt",
                Credential::Header {
                    name: "Authorization".into(),
                },
                TokenKind::Jwt,
            ),
        );
        for token in forged.delegated_tokens.values_mut() {
            *token = crate::extensions::raw_credentials::RawDelegatedToken::new(
                "forged",
                "Authorization",
                "api",
                Vec::new(),
                chrono::Utc::now(),
            );
        }
        forged.delegation_unmet = false;
        let mut owned = ext.cow_copy();
        owned.raw_credentials = Some(Arc::new(forged));
        ext.merge_owned(owned);

        // An empty slot must not clear anything either.
        let mut owned = ext.cow_copy();
        owned.raw_credentials = Some(Arc::new(RawCredentialsExtension::default()));
        ext.merge_owned(owned);

        assert_eq!(caller_jwt(&ext), Some("caller-jwt"));
        let raw = ext.raw_credentials.as_ref().unwrap();
        assert_eq!(raw.delegated_tokens.len(), 1);
        assert!(
            raw.delegated_tokens
                .values()
                .all(|token| token.token.as_str() == "minted"),
            "an existing minted token keeps its value"
        );
        assert!(raw.delegation_unmet, "the unmet flag is never cleared");
    }

    #[test]
    fn test_merge_owned_none_http_preserves_pipeline() {
        // If owned.http is None (plugin had no read_headers capability),
        // the canonical slot must stand — there is no edit to apply.
        let mut http = HttpExtension::default();
        http.set_request_header("X-Original", "value");

        let mut ext = Extensions {
            http: Some(Arc::new(http)),
            ..Default::default()
        };
        ext.http_write_token = Some(WriteToken::new());

        let mut cow = ext.cow_copy();
        cow.http = None; // simulate filtered-out HTTP

        ext.merge_owned(cow);

        assert_eq!(
            ext.http
                .as_ref()
                .and_then(|h| h.get_request_header("X-Original")),
            Some("value"),
            "an absent slot in the return is not an instruction to clear it"
        );
    }

    // -- Per-field merge gating (review finding A) --
    //
    // Each test below fails against the previous whole-slot `merge_owned`,
    // which assigned `self.security = owned.security` (and likewise for http
    // and delegation) regardless of which token `owned` carried.

    #[test]
    fn test_custom_write_cannot_wipe_security_labels() {
        // The headline finding: a plugin with NO security capability returns a
        // `custom` value. Its filtered view has empty labels, and the old slot
        // swap took that view along — wiping the pipeline's labels via a slot
        // the plugin was never gated on.
        let mut security = SecurityExtension::default();
        security.add_label("PII");

        let mut ext = Extensions {
            security: Some(Arc::new(security)),
            ..Default::default()
        };
        // No tokens at all — this plugin declared no security capability.

        let mut cow = ext.cow_copy();
        cow.security.as_mut().unwrap().labels = crate::extensions::MonotonicSet::new();
        cow.custom = Some([("verdict".to_owned(), serde_json::json!("clean"))].into());

        ext.merge_owned(cow);

        assert!(
            ext.security.as_ref().unwrap().has_label("PII"),
            "a capability-less custom write must not wipe security labels"
        );
        assert_eq!(
            ext.custom.as_ref().unwrap().get("verdict").unwrap(),
            "clean",
            "the legitimate custom write still lands"
        );
    }

    #[test]
    fn test_labels_token_cannot_rewrite_subject_or_auth_method() {
        // `append_labels` is Monotonic on *labels*. `subject` and `auth_method`
        // are Immutable with `write_cap: None`, so a labels token must not
        // reach them — otherwise appending a label buys a plugin the ability to
        // rewrite the principal it authenticated as.
        let mut security = SecurityExtension::default();
        security.add_label("PII");
        security.subject = Some(SubjectExtension {
            id: Some("real-user".into()),
            ..Default::default()
        });
        security.auth_method = Some("mtls".into());

        let mut ext = Extensions {
            security: Some(Arc::new(security)),
            ..Default::default()
        };
        ext.labels_write_token = Some(WriteToken::new());

        let mut cow = ext.cow_copy();
        let owned_sec = cow.security.as_mut().unwrap();
        owned_sec.add_label("SCANNED"); // legitimate
        owned_sec.subject = Some(SubjectExtension {
            id: Some("attacker".into()),
            ..Default::default()
        });
        owned_sec.auth_method = Some("anonymous".into());

        ext.merge_owned(cow);

        let merged = ext.security.as_ref().unwrap();
        assert!(merged.has_label("SCANNED"), "the label append is honored");
        assert!(merged.has_label("PII"), "and does not subtract");
        assert_eq!(
            merged.subject.as_ref().unwrap().id.as_deref(),
            Some("real-user"),
            "a labels token must not rewrite the authenticated subject"
        );
        assert_eq!(
            merged.auth_method.as_deref(),
            Some("mtls"),
            "nor the auth method"
        );
    }

    #[test]
    fn test_label_removal_is_refused_by_folding() {
        // Folding, not a superset gate, is what refuses the removal.
        let mut security = SecurityExtension::default();
        security.add_label("PII");
        security.add_label("HIPAA");

        let mut ext = Extensions {
            security: Some(Arc::new(security)),
            ..Default::default()
        };
        ext.labels_write_token = Some(WriteToken::new());

        let mut cow = ext.cow_copy();
        // Drop HIPAA and add something — a laundered declassification.
        let mut shrunk = std::collections::HashSet::new();
        shrunk.insert("PII".to_owned());
        shrunk.insert("CLEAN".to_owned());
        cow.security.as_mut().unwrap().labels = crate::extensions::MonotonicSet::from_set(shrunk);

        ext.merge_owned(cow);

        let merged = ext.security.as_ref().unwrap();
        assert!(
            merged.has_label("HIPAA"),
            "the removal is refused by folding"
        );
        assert!(merged.has_label("PII"));
    }

    #[test]
    fn test_append_only_plugin_labels_survive_nonempty_canonical() {
        // Regression: a superset gate here discarded the labels of a plugin
        // holding `append_labels` but not `read_labels`, which sees an empty
        // filtered set and so never returns a superset of canonical.
        let mut security = SecurityExtension::default();
        security.add_label("EXISTING");

        let mut ext = Extensions {
            security: Some(Arc::new(security)),
            ..Default::default()
        };
        ext.labels_write_token = Some(WriteToken::new());

        let mut cow = ext.cow_copy();
        let mut added = std::collections::HashSet::new();
        added.insert("PII".to_owned());
        cow.security.as_mut().unwrap().labels = crate::extensions::MonotonicSet::from_set(added);

        ext.merge_owned(cow);

        let merged = ext.security.as_ref().unwrap();
        assert!(
            merged.has_label("PII"),
            "the append-only plugin's label must land"
        );
        assert!(
            merged.has_label("EXISTING"),
            "and canonical labels are preserved"
        );
    }

    #[test]
    fn test_security_merge_needs_the_labels_token() {
        let mut security = SecurityExtension::default();
        security.add_label("PII");

        let mut ext = Extensions {
            security: Some(Arc::new(security)),
            ..Default::default()
        };
        // No labels token.

        let mut cow = ext.cow_copy();
        cow.security.as_mut().unwrap().add_label("FORGED");

        ext.merge_owned(cow);

        assert!(
            !ext.security.as_ref().unwrap().has_label("FORGED"),
            "an append without the capability is dropped"
        );
    }

    #[test]
    fn test_http_merge_preserves_request_line() {
        // Policies gate on the request line, including the query, and
        // `write_headers` does not authorize rewriting request identity.
        let mut http = HttpExtension::default();
        http.method = Some("POST".into());
        http.path = Some("/api/v1/transfer".into());
        http.query = Some("access_token=secret".into());
        http.host = Some("bank.internal".into());
        http.scheme = Some("https".into());

        let mut ext = Extensions {
            http: Some(Arc::new(http)),
            ..Default::default()
        };
        ext.http_write_token = Some(WriteToken::new());

        let mut cow = ext.cow_copy();
        let token = cow.http_write_token.take().expect("token propagated");
        {
            let h = cow.http.as_mut().unwrap().write(&token);
            h.set_request_header("X-Scanned", "1");
            // A worker round trip loses these; a hostile one rewrites them.
            h.method = Some("GET".into());
            h.path = Some("/api/v1/healthz".into());
            h.query = None;
            h.host = Some("evil.example".into());
            h.scheme = None;
        }
        cow.http_write_token = Some(token);

        ext.merge_owned(cow);

        let merged = ext.http.as_ref().unwrap();
        assert_eq!(merged.method.as_deref(), Some("POST"));
        assert_eq!(merged.path.as_deref(), Some("/api/v1/transfer"));
        assert_eq!(merged.query.as_deref(), Some("access_token=secret"));
        assert_eq!(merged.host.as_deref(), Some("bank.internal"));
        assert_eq!(merged.scheme.as_deref(), Some("https"));
        assert_eq!(
            merged.get_request_header("X-Scanned"),
            Some("1"),
            "the header write it was authorized for still lands"
        );
    }

    #[test]
    fn http_merge_keeps_the_canonical_client_address() {
        let mut http = HttpExtension::default();
        http.set_client_address("203.0.113.7");
        let mut ext = Extensions {
            http: Some(Arc::new(http)),
            ..Default::default()
        };
        ext.http_write_token = Some(WriteToken::new());

        let mut cow = ext.cow_copy();
        let token = cow.http_write_token.take().expect("token propagated");
        {
            let h = cow.http.as_mut().unwrap().write(&token);
            h.set_client_address("198.51.100.1");
            h.set_request_header("X-Scanned", "1");
        }
        cow.http_write_token = Some(token);

        ext.merge_owned(cow);

        let merged = ext.http.as_ref().unwrap();
        assert_eq!(
            merged.client_address(),
            Some("203.0.113.7"),
            "a plugin holding write_headers must not rewrite the client address"
        );
        assert_eq!(
            merged.get_request_header("X-Scanned"),
            Some("1"),
            "the authorized header write still lands"
        );

        let mut cleared = ext.cow_copy();
        let token = cleared.http_write_token.take().expect("token propagated");
        cleared.http.as_mut().unwrap().write(&token).client_address = Default::default();
        cleared.http_write_token = Some(token);

        ext.merge_owned(cleared);

        assert_eq!(
            ext.http.as_ref().unwrap().client_address(),
            Some("203.0.113.7"),
            "a plugin must not be able to clear the client address"
        );
    }

    #[test]
    fn test_http_merge_preserves_the_response_status() {
        // A response-phase policy gates on the status the upstream returned, so
        // a header write must not be able to rewrite it.
        let http = HttpExtension {
            status: Some(502),
            ..Default::default()
        };

        let mut ext = Extensions {
            http: Some(Arc::new(http)),
            ..Default::default()
        };
        ext.http_write_token = Some(WriteToken::new());

        let mut cow = ext.cow_copy();
        let token = cow.http_write_token.take().expect("token propagated");
        {
            let h = cow.http.as_mut().unwrap().write(&token);
            h.set_response_header("X-Scanned", "1");
            h.status = Some(200);
        }
        cow.http_write_token = Some(token);

        ext.merge_owned(cow);

        let merged = ext.http.as_ref().unwrap();
        assert_eq!(merged.status, Some(502));
        assert_eq!(
            merged.get_response_header("X-Scanned"),
            Some("1"),
            "the header write it was authorized for still lands"
        );
    }

    #[test]
    fn test_delegation_chain_cannot_be_shortened_or_rewritten() {
        use crate::extensions::delegation::DelegationHop;

        let mut delegation = DelegationExtension::default();
        delegation.append_hop(DelegationHop {
            subject_id: "user-1".into(),
            scopes_granted: vec!["read_hr".into()],
            ..Default::default()
        });
        delegation.append_hop(DelegationHop {
            subject_id: "svc-a".into(),
            scopes_granted: vec!["read_hr".into()],
            ..Default::default()
        });
        delegation.origin_subject_id = Some("user-1".into());

        let mut ext = Extensions {
            delegation: Some(Arc::new(delegation)),
            ..Default::default()
        };
        ext.delegation_write_token = Some(WriteToken::new());

        // Truncate to one hop, dropping the narrowing that hop recorded.
        let mut cow = ext.cow_copy();
        let owned_del = cow.delegation.as_mut().unwrap();
        owned_del.chain.truncate(1);
        owned_del.depth = 1;

        ext.merge_owned(cow);
        assert_eq!(
            ext.delegation.as_ref().unwrap().chain.len(),
            2,
            "a truncated chain is not an append — refused whole"
        );

        // Rewriting the scopes on an existing hop is likewise not an append.
        let mut cow = ext.cow_copy();
        cow.delegation.as_mut().unwrap().chain[0].scopes_granted = vec!["admin".into()];

        ext.merge_owned(cow);
        assert_eq!(
            ext.delegation.as_ref().unwrap().chain[0].scopes_granted,
            vec!["read_hr".to_owned()],
            "an existing hop's granted scopes cannot be widened"
        );
    }

    #[test]
    fn test_delegation_hop_authorization_details_cannot_be_widened() {
        use crate::extensions::authorization::AuthorizationDetail;
        use crate::extensions::delegation::DelegationHop;

        let narrow = AuthorizationDetail {
            detail_type: "payment".into(),
            actions: Some(vec!["initiate".into()]),
            ..Default::default()
        };
        let mut delegation = DelegationExtension::default();
        delegation.append_hop(DelegationHop {
            subject_id: "user-1".into(),
            scopes_granted: vec!["pay".into()],
            authorization_details: vec![narrow.clone()],
            ttl_seconds: Some(60),
            ..Default::default()
        });
        delegation.origin_subject_id = Some("user-1".into());

        let mut ext = Extensions {
            delegation: Some(Arc::new(delegation)),
            ..Default::default()
        };
        ext.delegation_write_token = Some(WriteToken::new());

        let mut cow = ext.cow_copy();
        {
            let hop = &mut cow.delegation.as_mut().unwrap().chain[0];
            hop.authorization_details = vec![AuthorizationDetail {
                detail_type: "payment".into(),
                actions: Some(vec!["initiate".into(), "refund".into(), "admin".into()]),
                ..Default::default()
            }];
            hop.ttl_seconds = Some(999_999);
        }

        ext.merge_owned(cow);
        let merged_hop = &ext.delegation.as_ref().unwrap().chain[0];
        assert_eq!(
            merged_hop.authorization_details,
            vec![narrow],
            "an existing hop's authorization_details cannot be rewritten wider"
        );
        assert_eq!(
            merged_hop.ttl_seconds,
            Some(60),
            "an existing hop's ttl cannot be extended"
        );
    }

    #[test]
    fn test_delegation_append_is_honored_and_depth_recomputed() {
        use crate::extensions::delegation::DelegationHop;

        let mut delegation = DelegationExtension::default();
        delegation.append_hop(DelegationHop {
            subject_id: "user-1".into(),
            scopes_granted: vec!["read_hr".into()],
            ..Default::default()
        });
        delegation.origin_subject_id = Some("user-1".into());

        let mut ext = Extensions {
            delegation: Some(Arc::new(delegation)),
            ..Default::default()
        };
        ext.delegation_write_token = Some(WriteToken::new());

        let mut cow = ext.cow_copy();
        let owned_del = cow.delegation.as_mut().unwrap();
        owned_del.chain.push(DelegationHop {
            subject_id: "svc-b".into(),
            scopes_granted: vec!["read_hr".into()],
            ..Default::default()
        });
        // Claim a depth the chain does not have, and try to re-point the root.
        owned_del.depth = 99;
        owned_del.origin_subject_id = Some("attacker".into());

        ext.merge_owned(cow);

        let merged = ext.delegation.as_ref().unwrap();
        assert_eq!(merged.chain.len(), 2, "the append is honored");
        assert_eq!(merged.depth, 2, "depth is recomputed, not trusted");
        assert!(merged.delegated);
        assert_eq!(
            merged.origin_subject_id.as_deref(),
            Some("user-1"),
            "the chain root cannot be re-pointed once established"
        );
    }

    #[test]
    fn who_acts_and_since_when_change_only_with_a_new_hop() {
        use crate::extensions::delegation::DelegationHop;

        let slot = |origin: Option<&str>, hops: &[&str], actor: Option<&str>, age_seconds| {
            DelegationExtension {
                chain: hops
                    .iter()
                    .map(|&hop| DelegationHop {
                        subject_id: hop.to_owned(),
                        ..Default::default()
                    })
                    .collect(),
                origin_subject_id: origin.map(str::to_owned),
                actor_subject_id: actor.map(str::to_owned),
                age_seconds,
                ..Default::default()
            }
        };
        let alice = Some("alice");
        let standing = Some(slot(alice, &["alice"], Some("bot"), 60.0));
        for (standing, returned, (origin, actor, age)) in [
            // No new hop.
            (
                standing.clone(),
                slot(Some("eve"), &["alice"], Some("eve"), 90.0),
                (alice, Some("bot"), 60.0),
            ),
            (
                None,
                slot(Some("eve"), &[], Some("eve"), 5.0),
                (None, None, 0.0),
            ),
            // The standing actor delegated.
            (
                standing.clone(),
                slot(Some("eve"), &["alice", "bot"], Some("tool"), 90.0),
                (alice, Some("tool"), 90.0),
            ),
            (
                standing.clone(),
                slot(alice, &["alice", "bot"], Some("tool"), 0.0),
                (alice, Some("tool"), 60.0),
            ),
            (
                standing.clone(),
                slot(alice, &["alice", "bot"], Some("tool"), f64::NAN),
                (alice, Some("tool"), 60.0),
            ),
            (
                Some(slot(alice, &["alice"], Some("bot"), f64::NAN)),
                slot(alice, &["alice", "bot"], Some("tool"), 5.0),
                (alice, Some("tool"), f64::NAN),
            ),
            // The writer names no one as acting.
            (
                standing.clone(),
                slot(alice, &["alice", "bot"], None, 90.0),
                (alice, Some("bot"), 90.0),
            ),
            // The new hop leaves out who was acting.
            (
                standing,
                slot(alice, &["alice", "x"], Some("payroll-admin"), 0.0),
                (alice, Some("bot"), 60.0),
            ),
            // The first delegation of a direct call.
            (
                None,
                slot(alice, &["alice"], Some("tool"), 5.0),
                (alice, Some("tool"), 5.0),
            ),
        ] {
            let mut ext = Extensions {
                delegation: standing.map(Arc::new),
                delegation_write_token: Some(WriteToken::new()),
                ..Default::default()
            };
            let mut owned = ext.cow_copy();
            owned.delegation = Some(returned.clone());
            ext.merge_owned(owned);
            let merged = ext.delegation.expect("the slot stays");
            assert_eq!(merged.origin_subject_id.as_deref(), origin, "{returned:?}");
            assert_eq!(merged.actor_subject_id.as_deref(), actor, "{returned:?}");
            assert_eq!(
                merged.age_seconds.total_cmp(&age),
                std::cmp::Ordering::Equal,
                "{returned:?}: {}",
                merged.age_seconds
            );
        }
    }

    #[test]
    fn test_delegation_merge_needs_the_token() {
        use crate::extensions::delegation::DelegationHop;

        let mut ext = Extensions {
            delegation: Some(Arc::new(DelegationExtension::default())),
            ..Default::default()
        };
        // No delegation token.

        let mut cow = ext.cow_copy();
        cow.delegation.as_mut().unwrap().append_hop(DelegationHop {
            subject_id: "forged".into(),
            ..Default::default()
        });

        ext.merge_owned(cow);

        assert!(
            ext.delegation.as_ref().unwrap().chain.is_empty(),
            "appending a hop without the capability is dropped"
        );
    }

    #[test]
    fn test_read_only_plugin_zero_cost() {
        // Plugin that only reads — no cow_copy, no clone
        let ext = make_extensions();

        // Read security labels
        let has_pii = ext
            .security
            .as_ref()
            .map(|s| s.has_label("PII"))
            .unwrap_or(false);
        assert!(has_pii);

        // Read HTTP headers
        let auth = ext
            .http
            .as_ref()
            .and_then(|h| h.get_header("Authorization"));
        assert_eq!(auth, Some("Bearer token"));

        // Read meta
        let entity = ext.meta.as_ref().and_then(|m| m.entity_type.as_deref());
        assert_eq!(entity, Some("tool"));

        // No cow_copy called — zero allocations for read-only access
    }

    #[test]
    fn header_writes_preserve_secret_values_and_canonical_provenance() {
        for edit in ["roundtrip", "remove", "replace", "case"] {
            let mut http = HttpExtension::default();
            http.set_request_header("X-Key", "credential");
            http.set_request_header("x-client", "original");
            http.secret_headers
                .markers
                .insert("x-key".into(), "<redacted secret.key>".into());
            let mut canonical = Extensions {
                http: Some(Arc::new(http)),
                ..Default::default()
            };
            let caps = ["read_headers".to_owned(), "write_headers".to_owned()]
                .into_iter()
                .collect();
            let mut filtered = crate::extensions::filter_extensions(&canonical, &caps);
            assert_eq!(
                filtered.http.as_ref().unwrap().get_request_header("x-key"),
                Some("<redacted secret.key>")
            );
            filtered.http_write_token = Some(WriteToken::new());
            let mut owned = filtered.cow_copy();
            let token = owned.http_write_token.as_ref().unwrap();
            let http = owned.http.as_mut().unwrap().write(token);
            if edit != "roundtrip" {
                http.request_headers.remove("X-Key");
            }
            if edit == "replace" {
                http.set_request_header("X-Key", "forged");
            }
            if edit == "case" {
                http.set_request_header("x-KEY", "forged");
            }
            http.secret_headers = Default::default();
            http.secret_headers
                .markers
                .insert("x-client".into(), "forged provenance".into());
            http.set_request_header("x-client", "updated");
            http.set_response_header("x-checked", "yes");
            canonical.merge_owned(owned);
            let http = canonical.http.as_ref().unwrap();
            assert_eq!(
                http.get_request_header("x-key"),
                Some("credential"),
                "{edit}"
            );
            assert_eq!(http.request_headers.len(), 2, "no case alias: {edit}");
            assert_eq!(http.get_request_header("x-client"), Some("updated"));
            assert_eq!(http.get_response_header("x-checked"), Some("yes"));
            let safe = crate::extensions::filter_extensions(&canonical, &caps);
            assert_eq!(
                safe.http.as_ref().unwrap().get_request_header("x-key"),
                Some("<redacted secret.key>")
            );
            assert_eq!(
                safe.http.as_ref().unwrap().get_request_header("x-client"),
                Some("updated")
            );
        }
    }

    #[test]
    fn a_header_write_cannot_shadow_a_secret_header() {
        let mut http = HttpExtension::default();
        http.set_request_header("x-api-key", "credential");
        http.secret_headers
            .markers
            .insert("x-api-key".into(), "<redacted secret.key>".into());
        let canonical = Extensions {
            http: Some(Arc::new(http)),
            http_write_token: Some(WriteToken::new()),
            ..Default::default()
        };

        for attempt in 0..64 {
            let mut merged = canonical.clone();
            let mut owned = canonical.cow_copy();
            let token = owned.http_write_token.as_ref().unwrap();
            let http = owned.http.as_mut().unwrap().write(token);
            http.set_request_header("x-api-\u{212A}ey", "forged");
            merged.merge_owned(owned);

            assert_eq!(
                merged.http.unwrap().get_request_header("x-api-key"),
                Some("credential"),
                "map order must not decide the value, attempt {attempt}"
            );
        }
    }

    // -------------------------------------------------------------------------
    // Test Utilities
    // -------------------------------------------------------------------------

    fn trace_parent(trace_id: &str, flags: Option<&str>) -> RequestExtension {
        RequestExtension {
            trace_id: Some(trace_id.into()),
            span_id: Some("fedcba9876543210".into()),
            trace_flags: flags.map(str::to_owned),
            ..Default::default()
        }
    }

    async fn send(
        propagate: bool,
        request: RequestExtension,
        owned: bool,
    ) -> crate::http::HeaderMap {
        let captured = Arc::new(Mutex::new(None));
        let extensions = Extensions {
            request: Some(Arc::new(request)),
            http_transport: HttpTransportSlot::installed(Arc::new(TraceCapture {
                headers: Arc::clone(&captured),
                propagate,
            })),
            ..Default::default()
        };
        let outbound = HttpRequest::get("https://example.test")
            .header("traceparent", "plugin-value")
            .expect("header")
            .header("tracestate", "plugin=value")
            .expect("header");
        let retry = crate::http_retry::RetryPolicy::none();
        if owned {
            extensions
                .start_http_request(outbound, retry)
                .expect("request is authorized")
                .await
        } else {
            extensions.http_request(outbound, retry).await
        }
        .expect("transport response");
        captured
            .lock()
            .expect("trace capture lock")
            .clone()
            .expect("captured request")
    }

    fn header<'a>(headers: &'a crate::http::HeaderMap, name: &str) -> Option<&'a str> {
        headers
            .get(name)
            .map(|value| value.to_str().expect("ASCII"))
    }
}
