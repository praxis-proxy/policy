// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

// Binding a routed provider credential.
//
// An allow on a route that opted in returns a sealed plan. Once the host knows
// which candidate its router chose, it hands the plan back with that choice
// and receives the headers to change, or a coded denial. The plan pins the
// configuration it was decided on, so a reload in between changes neither the
// table nor the `credential_bind:` steps.

use std::collections::{BTreeSet, HashMap};
use std::fmt;
use std::sync::Arc;

use serde::Serialize;
use zeroize::Zeroizing;

use crate::assertions::credential::{CredentialMapping, CredentialReference, ResolvedCredential};
use crate::assertions::{Presentation, render};
use crate::context::PluginContextTable;
use crate::decision::{DecisionWarning, PluginAction};
use crate::engine::RuntimeSnapshot;
use crate::error::PluginViolation;
use crate::executor::PipelineResult;
use crate::extensions::Extensions;
use crate::hooks::trait_def::PluginResult;
use crate::plugin::PluginMode;
use crate::sigv4::RequestSigner;

// -----------------------------------------------------------------------------
// Constants
// -----------------------------------------------------------------------------

/// Violation code for a selected `credential_bind:` step that failed or did
/// not run.
pub const CREDENTIAL_BIND_UNAVAILABLE_CODE: &str = "credential.bind_unavailable";

/// Violation code for a request whose router published no decision, or one
/// that requires no credential on a route that does not allow that.
pub const CREDENTIAL_DECISION_MISSING_CODE: &str = "credential.decision_missing";

/// Violation code a host raises when the router's cluster and the one the
/// request will be sent to differ. The engine never raises it; Praxis's
/// `policy` filter does.
pub const CREDENTIAL_CLUSTER_MISMATCH_CODE: &str = "credential.cluster_mismatch";

/// Violation code a host raises when the router requires a credential but the
/// matched route did not opt in, so the decision carries no plan. The engine
/// never raises it; Praxis's `policy` filter does.
pub const CREDENTIAL_ROUTE_NOT_ENABLED_CODE: &str = "credential.route_not_enabled";

/// Violation code for a destination the mapped credential may not be sent to.
pub const CREDENTIAL_DESTINATION_NOT_ALLOWED_CODE: &str = "credential.destination_not_allowed";

/// Violation code for a reference that still stands for more than one secret.
pub const CREDENTIAL_REFERENCE_AMBIGUOUS_CODE: &str = "credential.reference_ambiguous";

/// Violation code for a declared reference this request may not use.
pub const CREDENTIAL_REFERENCE_NOT_ALLOWED_CODE: &str = "credential.reference_not_allowed";

/// Violation code for a reference no table row declares.
pub const CREDENTIAL_REFERENCE_UNDECLARED_CODE: &str = "credential.reference_undeclared";

/// Violation code for a secret whose current value cannot be sent.
pub const CREDENTIAL_SECRET_UNAVAILABLE_CODE: &str = "credential.secret_unavailable";

/// Violation code for a request a [`RequestSigner`] could not sign.
///
/// [`RequestSigner`]: crate::sigv4::RequestSigner
pub const CREDENTIAL_SIGNING_FAILED_CODE: &str = "credential.signing_failed";

/// Violation code for a router and a table that disagree on the presentation.
pub const CREDENTIAL_STRATEGY_MISMATCH_CODE: &str = "credential.strategy_mismatch";

/// The audit outcome of a bound credential.
pub const CREDENTIAL_BOUND: &str = "credential.bound";

/// The audit outcome of a request that proceeds with no credential.
pub const CREDENTIAL_NOT_REQUIRED: &str = "credential.not_required";

/// The caller-facing reason for every bind denial. Fixed, so a denial names no
/// reference, secret or plugin diagnostic.
const REFUSED_REASON: &str = "the upstream credential could not be bound";

/// Violation `details` key a host reads the HTTP status from.
const DETAIL_HTTP_STATUS: &str = "http.status";

/// Provider kinds whose references locate a value and never embed one.
const REFERENCE_SAFE_PROVIDERS: [&str; 3] = ["env", "file", "vault"];

const FORBIDDEN: i64 = 403;
const UNAVAILABLE: i64 = 503;

// -----------------------------------------------------------------------------
// Hook
// -----------------------------------------------------------------------------

crate::define_hooks! {
    /// The credential family's row in the built-in hook metadata table.
    CREDENTIAL_HOOK_METADATA;

    /// Hook name for credential-bind steps. Unphased: the engine calls it from
    /// bind, after routing, and it is no wire boundary.
    HOOK_CREDENTIAL_BIND: "credential.bind" =>
        family: CredentialBindHook, entity: None, phase: Unphased;
}

crate::define_hook! {
    /// A provider credential is about to be bound for the chosen upstream.
    ///
    /// Runs the `credential_bind:` steps of the request's route. A
    /// `concurrent` step may deny; `audit` and `fire_and_forget` steps
    /// observe. None can change the payload, and none sees the credential.
    ///
    /// A denial reaches the client as the plugin's code and `http.status` with
    /// a fixed reason. The rest goes to the [`CredentialAudit`].
    ///
    /// [`CredentialAudit`]: crate::credential_plan::CredentialAudit
    CredentialBindHook, "credential.bind" => {
        payload: CredentialBindRequest,
        result: PluginResult<CredentialBindRequest>,
    }
}

/// What a `credential.bind` step is told: the names, never the value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CredentialBindRequest {
    destination: String,
    presentation: Presentation,
    reference: CredentialReference,
    secret: String,
}

impl CredentialBindRequest {
    /// The cluster the request was routed to.
    #[must_use]
    pub fn destination(&self) -> &str {
        &self.destination
    }

    /// How the credential will be written.
    #[must_use]
    pub fn presentation(&self) -> &Presentation {
        &self.presentation
    }

    /// The reference the router named.
    #[must_use]
    pub fn reference(&self) -> &CredentialReference {
        &self.reference
    }

    /// The declared secret the reference stands for.
    #[must_use]
    pub fn secret(&self) -> &str {
        &self.secret
    }
}

crate::impl_plugin_payload!(CredentialBindRequest);

// -----------------------------------------------------------------------------
// Selector
// -----------------------------------------------------------------------------

/// How a router expects its candidate's credential to be written.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum CredentialStrategy {
    /// The bare key under a vendor header.
    ApiKey,
    /// `Authorization: Bearer <key>`, as [RFC 6750 section 2.1] defines it.
    ///
    /// [RFC 6750 section 2.1]: https://www.rfc-editor.org/rfc/rfc6750#section-2.1
    Bearer,
    /// An AWS Signature Version 4 over the final request.
    SigV4,
}

impl CredentialStrategy {
    fn agrees_with(self, presentation: &Presentation) -> bool {
        match presentation {
            Presentation::ApiKey(_) => self == Self::ApiKey,
            Presentation::Bearer => self == Self::Bearer,
            Presentation::SigV4(_) => self == Self::SigV4,
        }
    }
}

/// What the host's router decided about the upstream credential.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum CredentialSelector {
    /// The chosen candidate needs this credential.
    Credential(RoutedCredential),
    /// No routing decision was published.
    NoDecision,
    /// The chosen candidate needs no credential.
    NotRequired,
}

impl CredentialSelector {
    /// The candidate in cluster `destination` needs the credential `reference`
    /// names, written as `strategy`.
    ///
    /// ```
    /// use praxis_policy_core::assertions::CredentialReference;
    /// use praxis_policy_core::credential_plan::{CredentialSelector, CredentialStrategy};
    ///
    /// let selector = CredentialSelector::credential(
    ///     CredentialReference::kubernetes_secret("openai-provider", "grid", "token")?,
    ///     CredentialStrategy::Bearer,
    ///     "openai",
    /// );
    /// assert!(matches!(selector, CredentialSelector::Credential(_)));
    /// # Ok::<(), praxis_policy_core::assertions::CredentialReferenceError>(())
    /// ```
    #[must_use]
    pub fn credential(
        reference: CredentialReference,
        strategy: CredentialStrategy,
        destination: impl Into<String>,
    ) -> Self {
        Self::Credential(RoutedCredential {
            destination: destination.into(),
            reference,
            strategy,
        })
    }
}

/// The credential a routing decision requires, and where it will be sent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoutedCredential {
    destination: String,
    reference: CredentialReference,
    strategy: CredentialStrategy,
}

// -----------------------------------------------------------------------------
// Plan
// -----------------------------------------------------------------------------

/// What an allowed request may bind once its upstream is known.
///
/// Returned on [`PipelineResult::credential_plan`] for a route that opted in,
/// and consumed by [`PolicyEngine::bind_credential`]. A host can only pass it
/// back: it has no constructor, cannot be copied, and shows nothing of itself.
///
/// [`PolicyEngine::bind_credential`]: crate::engine::PolicyEngine::bind_credential
pub struct CredentialPlan(Box<PlanState>);

/// The route selected by the request before assertions can remove match headers.
///
/// "No route matched" is pinned too: a plugin that adds a selector header must
/// not move a request that matched nothing onto a route that matches it now.
#[derive(Clone)]
pub(crate) struct RoutePin(Option<PinnedRoute>);

#[derive(Clone)]
struct PinnedRoute {
    name: String,
    route_index: usize,
}

impl RoutePin {
    pub(crate) fn from_matched(
        snapshot: &RuntimeSnapshot,
        matched: &crate::config::MatchedRoute<'_>,
    ) -> Option<Self> {
        let config = snapshot.policy_config.as_ref()?;
        let route_index = config
            .routes
            .iter()
            .position(|route| std::ptr::eq(route, matched.route))?;
        crate::config::route_entity_identity(matched.route)?;
        Some(Self(Some(PinnedRoute {
            name: matched.name.clone(),
            route_index,
        })))
    }

    /// A pin recording that resolution ran and matched no route.
    pub(crate) fn no_route() -> Self {
        Self(None)
    }

    /// What the pin holds in `snapshot`, or `None` when the snapshot no longer
    /// holds the pinned route.
    pub(crate) fn resolve<'a>(&self, snapshot: &'a RuntimeSnapshot) -> Option<PinnedMatch<'a>> {
        let Some(pinned) = &self.0 else {
            return Some(PinnedMatch::NoRoute);
        };
        let route = snapshot
            .policy_config
            .as_ref()?
            .routes
            .get(pinned.route_index)?;
        Some(PinnedMatch::Route(crate::config::MatchedRoute {
            route,
            name: pinned.name.clone(),
        }))
    }
}

/// A resolved [`RoutePin`]: the route the request matched, or none.
#[derive(Clone)]
pub(crate) enum PinnedMatch<'a> {
    NoRoute,
    Route(crate::config::MatchedRoute<'a>),
}

impl<'a> PinnedMatch<'a> {
    pub(crate) fn route(&self) -> Option<&crate::config::MatchedRoute<'a>> {
        match self {
            Self::NoRoute => None,
            Self::Route(matched) => Some(matched),
        }
    }

    pub(crate) fn into_route(self) -> Option<crate::config::MatchedRoute<'a>> {
        match self {
            Self::NoRoute => None,
            Self::Route(matched) => Some(matched),
        }
    }
}

/// What the decision pinned.
pub(crate) struct PlanState {
    credential: ResolvedCredential,
    pub(crate) extensions: Extensions,
    pub(crate) route_pin: Option<RoutePin>,
    pub(crate) snapshot: Arc<RuntimeSnapshot>,
}

impl CredentialPlan {
    /// Pin a decision's credential contract, extensions and configuration.
    pub(crate) fn new(
        credential: ResolvedCredential,
        extensions: Extensions,
        route_pin: Option<RoutePin>,
        snapshot: Arc<RuntimeSnapshot>,
    ) -> Self {
        Self(Box::new(PlanState {
            credential,
            extensions,
            route_pin,
            snapshot,
        }))
    }

    /// Report the credentials this decision authorized to the audit sinks.
    pub(crate) fn decision_warning(&self) -> DecisionWarning {
        let secrets: BTreeSet<&str> = self.0.selectable().map(|row| row.secret.as_str()).collect();
        DecisionWarning::new(
            "routed_credential_authorized",
            [(
                "secrets".to_owned(),
                secrets.into_iter().collect::<Vec<_>>().join(", "),
            )],
        )
    }

    pub(crate) fn into_state(self) -> PlanState {
        *self.0
    }
}

impl fmt::Debug for CredentialPlan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CredentialPlan").finish_non_exhaustive()
    }
}

/// What a selector resolves to on one plan.
#[derive(Debug)]
pub(crate) enum Selection {
    /// Remove the caller's credentials and set none.
    NotRequired,
    /// Bind this row for this destination.
    Row {
        destination: String,
        row: Arc<CredentialMapping>,
    },
}

/// Why a selector resolves to nothing, with what it did resolve.
#[derive(Debug)]
pub(crate) struct Refusal {
    code: &'static str,
    reference: Option<CredentialReference>,
    row: Option<Arc<CredentialMapping>>,
}

impl PlanState {
    /// The rows configuration and policy both let this request bind.
    fn selectable(&self) -> impl Iterator<Item = &Arc<CredentialMapping>> {
        let narrowed = self.extensions.credential_constraint.as_deref();
        self.credential
            .selectable()
            .filter(move |row| narrowed.is_none_or(|narrowed| narrowed.allows(&row.secret)))
    }

    /// Map the router's choice to one table row.
    pub(crate) fn select(&self, selector: CredentialSelector) -> Result<Selection, Box<Refusal>> {
        let routed = match selector {
            CredentialSelector::Credential(routed) => routed,
            CredentialSelector::NotRequired if self.credential.allow_uncredentialed() => {
                return Ok(Selection::NotRequired);
            },
            CredentialSelector::NoDecision | CredentialSelector::NotRequired => {
                return Err(Box::new(Refusal {
                    code: CREDENTIAL_DECISION_MISSING_CODE,
                    reference: None,
                    row: None,
                }));
            },
        };
        let RoutedCredential {
            destination,
            reference,
            strategy,
        } = routed;
        let mut matching = self.selectable().filter(|row| row.reference == reference);
        let (code, row) = match (matching.next(), matching.next()) {
            (None, _) => {
                let declared = self
                    .credential
                    .table()
                    .iter()
                    .any(|row| row.reference == reference);
                let code = if declared {
                    CREDENTIAL_REFERENCE_NOT_ALLOWED_CODE
                } else {
                    CREDENTIAL_REFERENCE_UNDECLARED_CODE
                };
                (code, None)
            },
            (Some(_), Some(_)) => (CREDENTIAL_REFERENCE_AMBIGUOUS_CODE, None),
            (Some(row), None) if !row.clusters.contains(&destination) => {
                (CREDENTIAL_DESTINATION_NOT_ALLOWED_CODE, Some(row))
            },
            (Some(row), None) if !strategy.agrees_with(&row.present) => {
                (CREDENTIAL_STRATEGY_MISMATCH_CODE, Some(row))
            },
            (Some(row), None) => {
                return Ok(Selection::Row {
                    destination,
                    row: Arc::clone(row),
                });
            },
        };
        Err(Box::new(Refusal {
            code,
            reference: Some(reference),
            row: row.cloned(),
        }))
    }

    /// The question to put to the route's `credential_bind:` steps.
    pub(crate) fn request(row: &CredentialMapping, destination: String) -> CredentialBindRequest {
        CredentialBindRequest {
            destination,
            presentation: row.present.clone(),
            reference: row.reference.clone(),
            secret: row.secret.clone(),
        }
    }

    /// The binding for a row, or `None` when a secret's current value cannot
    /// be sent.
    pub(crate) fn binding(&self, row: &CredentialMapping) -> Option<CredentialBinding> {
        let secret = self.snapshot.secret(&row.secret)?;
        let presentation = match &row.present {
            Presentation::SigV4(sigv4) => {
                let session_token = match &sigv4.session_token {
                    Some(name) => Some(self.snapshot.secret(name)?),
                    None => None,
                };
                let signer = RequestSigner::new(
                    sigv4.clone(),
                    self.snapshot.secret(&sigv4.access_key_id)?,
                    secret,
                    session_token,
                );
                signer
                    .can_sign()
                    .then_some(BoundPresentation::Signer(signer))?
            },
            Presentation::Bearer | Presentation::ApiKey(_) => BoundPresentation::Header(
                row.present.header().to_owned(),
                render::present_secret(&row.present, &secret.get())?,
            ),
        };
        Some(CredentialBinding {
            presentation,
            removals: self.credential.removals().clone(),
        })
    }

    /// Remove the caller's credentials and set none.
    pub(crate) fn removals_only(&self) -> CredentialBinding {
        CredentialBinding {
            presentation: BoundPresentation::None,
            removals: self.credential.removals().clone(),
        }
    }

    /// The audit record of an outcome on this plan.
    pub(crate) fn audit(
        &self,
        outcome: &str,
        reference: Option<&CredentialReference>,
        row: Option<&CredentialMapping>,
    ) -> CredentialAudit {
        let source = row.and_then(|row| self.snapshot.secret_source(&row.secret));
        CredentialAudit {
            generation: self.snapshot.generation(),
            outcome: outcome.to_owned(),
            provider_kind: source.map(|(kind, _)| kind.to_owned()),
            provider_ref: source.and_then(|(kind, reference)| audited_ref(kind, reference)),
            reference: row
                .map(|row| &row.reference)
                .or(reference)
                .map(ToString::to_string),
            refused_by: None,
            secret: row.map(|row| row.secret.clone()),
        }
    }

    /// The denial and audit record of a selector that mapped to nothing.
    pub(crate) fn refuse(&self, refusal: &Refusal) -> (PluginViolation, CredentialAudit) {
        (
            refused(refusal.code),
            self.audit(
                refusal.code,
                refusal.reference.as_ref(),
                refusal.row.as_deref(),
            ),
        )
    }
}

// -----------------------------------------------------------------------------
// Outcome
// -----------------------------------------------------------------------------

/// The result of binding one request's credential.
///
/// A host must check `outcome`: on a denial nothing may be forwarded.
#[derive(Debug)]
#[must_use = "`outcome` may be a denial"]
#[non_exhaustive]
pub struct CredentialBindResult {
    /// What was bound or refused. The engine does not log it; the host does.
    pub audit: CredentialAudit,

    /// The request's plugin contexts, on a denial too. A host must thread them
    /// into its next hook.
    pub context_table: PluginContextTable,

    /// The header changes, or the denial to render. A denial's reason and
    /// details are safe to show a client.
    pub outcome: Result<CredentialBinding, PluginViolation>,
}

/// What binds a credential: the caller headers to remove, and how the chosen
/// candidate's credential reaches the request.
///
/// Apply every removal first, then the [`BoundPresentation`].
#[must_use = "the credential is sent only if the host applies it"]
pub struct CredentialBinding {
    presentation: BoundPresentation,
    removals: BTreeSet<String>,
}

impl CredentialBinding {
    /// Take the presentation, once the removals are applied.
    pub fn into_presentation(self) -> BoundPresentation {
        self.presentation
    }

    /// How the credential reaches the request.
    #[must_use]
    pub fn presentation(&self) -> &BoundPresentation {
        &self.presentation
    }

    /// The request headers to remove first, lowercase.
    #[must_use]
    pub fn removals(&self) -> &BTreeSet<String> {
        &self.removals
    }
}

impl fmt::Debug for CredentialBinding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CredentialBinding")
            .field("presentation", &self.presentation)
            .field("removals", &self.removals)
            .finish()
    }
}

/// How a bound credential reaches the request.
///
/// A host that does not handle a variant must refuse the request: forwarding
/// it would send no credential, or one the provider rejects.
#[non_exhaustive]
pub enum BoundPresentation {
    /// The chosen candidate needs no credential.
    None,

    /// Set this header, name then value. The value is wiped on drop.
    Header(String, Zeroizing<String>),

    /// Sign the final request with this, before each send.
    Signer(RequestSigner),
}

impl fmt::Debug for BoundPresentation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::None => f.write_str("None"),
            Self::Header(name, _) => f.debug_tuple("Header").field(name).finish_non_exhaustive(),
            Self::Signer(signer) => f.debug_tuple("Signer").field(signer).finish(),
        }
    }
}

/// What one bind did, by name. Never holds a credential's value.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[non_exhaustive]
pub struct CredentialAudit {
    /// The configuration generation the request was decided on. A secrets-only
    /// reload keeps it, so two records with the same generation can name
    /// different `provider_ref`s for one secret.
    pub generation: u64,

    /// [`CREDENTIAL_BOUND`], [`CREDENTIAL_NOT_REQUIRED`], or the denial's code.
    pub outcome: String,

    /// The `kind:` of the provider the secret is read from.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provider_kind: Option<String>,

    /// Where that provider reads it: the configured `ref:` for `env`, `file`
    /// and `vault`, and its SHA-256 for any other kind, whose references can
    /// embed a token.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provider_ref: Option<String>,

    /// The credential reference the router named.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reference: Option<String>,

    /// The violation a `credential_bind:` step raised, as it raised it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refused_by: Option<PluginViolation>,

    /// The declared secret the reference stands for.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub secret: Option<String>,
}

// -----------------------------------------------------------------------------
// Step Verdict
// -----------------------------------------------------------------------------

/// Refuse an allowed bind that did not execute every selected enforcing step.
pub(crate) fn skipped_steps(
    selected: &[crate::registry::HookEntry],
    result: &PipelineResult,
) -> Option<PluginViolation> {
    if result.is_denied() {
        return None;
    }
    let enforcing = selected
        .iter()
        .filter(|entry| entry.plugin_ref.trusted_config().mode == PluginMode::Concurrent)
        .count();
    let executed = result
        .decision_log
        .steps()
        .iter()
        .filter(|step| step.phase == PluginMode::Concurrent)
        .count();
    (executed < enforcing).then(unavailable)
}

/// The denial a client sees for the steps' verdict, and the violation behind
/// it. `None` when every step allowed.
pub(crate) fn verdict(result: &mut PipelineResult) -> Option<(PluginViolation, PluginViolation)> {
    let raised = result.violation.take()?;
    // Only an enforcing step's own answer keeps its code. An error, a timeout,
    // a panic and the engine's refusals all mean no answer was obtained. The
    // violation is compared, not the plugin: one plugin may run as two steps.
    let answered = result.decision_log.steps().iter().any(|step| {
        step.phase == PluginMode::Concurrent
            && matches!(&step.action, PluginAction::Denied(answer) if **answer == raised)
    });
    let shown = if answered {
        let status = raised
            .details
            .get(DETAIL_HTTP_STATUS)
            .and_then(serde_json::Value::as_i64)
            .filter(|status| (400..600).contains(status));
        violation(raised.code.clone(), status.unwrap_or(FORBIDDEN))
    } else {
        unavailable()
    };
    Some((shown, raised))
}

/// The denial for a bind whose steps could not all answer.
pub(crate) fn unavailable() -> PluginViolation {
    refused(CREDENTIAL_BIND_UNAVAILABLE_CODE)
}

// -----------------------------------------------------------------------------
// Utilities
// -----------------------------------------------------------------------------

/// A denial raised by bind itself.
pub(crate) fn refused(code: &'static str) -> PluginViolation {
    let status = if code == CREDENTIAL_REFERENCE_NOT_ALLOWED_CODE {
        FORBIDDEN
    } else {
        UNAVAILABLE
    };
    violation(code, status)
}

/// A denial carrying only what a client may see. It sets no
/// `proto_error_code`, which a host may read as a retryable answer.
fn violation(code: impl Into<String>, status: i64) -> PluginViolation {
    PluginViolation::new(code, REFUSED_REASON).with_details(HashMap::from([(
        DETAIL_HTTP_STATUS.to_owned(),
        serde_json::json!(status),
    )]))
}

/// A provider reference as the audit record may carry it.
fn audited_ref(kind: &str, reference: &str) -> Option<String> {
    use std::fmt::Write as _;

    if REFERENCE_SAFE_PROVIDERS.contains(&kind) {
        return Some(reference.to_owned());
    }
    let digest = crate::crypto::sha256(reference.as_bytes()).ok()?;
    let mut fingerprint = String::from("sha256:");
    for byte in digest {
        write!(fingerprint, "{byte:02x}").ok()?;
    }
    Some(fingerprint)
}

#[cfg(test)]
#[allow(clippy::expect_used, reason = "tests")]
mod tests {
    use super::*;

    #[test]
    fn a_custom_providers_reference_is_fingerprinted() {
        assert_eq!(
            audited_ref("file", "openai/token").as_deref(),
            Some("openai/token")
        );
        let fingerprint = audited_ref("corp", "https://x/?sig=abc").expect("a fingerprint");
        assert!(fingerprint.starts_with("sha256:") && !fingerprint.contains("sig"));
        assert_eq!(fingerprint.len(), "sha256:".len() + 64);
    }

    #[test]
    fn a_binding_shows_names_and_not_the_value() {
        let binding = CredentialBinding {
            presentation: BoundPresentation::Header(
                "authorization".to_owned(),
                Zeroizing::new("Bearer sk-live".to_owned()),
            ),
            removals: BTreeSet::from(["x-api-key".to_owned()]),
        };
        let shown = format!("{binding:?}");
        assert!(
            shown.contains("authorization") && shown.contains("x-api-key"),
            "{shown}"
        );
        assert!(!shown.contains("sk-live"), "{shown}");
    }

    #[test]
    fn a_refusal_carries_a_status_and_no_protocol_code() {
        for (code, status) in [
            (CREDENTIAL_REFERENCE_NOT_ALLOWED_CODE, FORBIDDEN),
            (CREDENTIAL_SECRET_UNAVAILABLE_CODE, UNAVAILABLE),
        ] {
            let violation = refused(code);
            assert_eq!(violation.code, code);
            assert_eq!(violation.proto_error_code, None);
            assert_eq!(
                violation.details,
                HashMap::from([(DETAIL_HTTP_STATUS.to_owned(), serde_json::json!(status))])
            );
        }
    }
}
