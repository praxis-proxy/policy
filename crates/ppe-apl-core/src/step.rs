// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

// Policy-phase Step IR and async dispatch traits.
//
// The DSL allows pre_invocation:/post_invocation: lists to contain three kinds of
// entries beyond predicate-and-action rules:
//
//   - PDP calls: `cedar:(...)`, `opa(...)`, `authzen(...)`, `nemo(...)`,
//     `cel:(...)` with optional `on_deny:` / `on_allow:` reaction blocks
//   - Plugin invocations: `run(name)`
//   - Taint effects: `taint(label[, scope])`
//
// `Step` is the union over these forms plus the existing `Rule`. The async
// `evaluate_steps` function walks a Step list, dispatching PDP calls via
// `PdpResolver` and plugin calls via `PluginInvoker`. Taint dispatch is
// recognized but no-op in praxis-policy-apl-core — actual SessionStore writes happen in
// `praxis-policy-apl-runtime`, which has access to that machinery.
//
// Covers effects, PDP integration, and the PdpResolver seam.

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::evaluator::Decision;
use crate::pipeline::{TaintEvent, TaintScope};
use crate::rules::Rule;

/// Parser-internal intermediate IR. After the parser builds a Step
/// tree, `parser::step_to_top_level_effect` converts it into the
/// unified [`crate::rules::Effect`] used by the evaluator + every
/// public entry point.
///
/// `Step` exists only because `parse_step` builds its nodes
/// incrementally and the conversion to `Effect::When` /
/// `Effect::Pdp` happens at the top of `compile_apl_blocks` once
/// the source position is known. Not part of the public API —
/// external code dispatches on `Effect` everywhere.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Step {
    /// Predicate-and-action rule.
    Rule(Rule),

    /// A `when:`/`do:` rule whose condition a decision point evaluates.
    WhenPdp {
        call: PdpCall,
        effects: Vec<crate::rules::Effect>,
        source: String,
    },

    /// External PDP call. `on_deny` / `on_allow` are reaction Step lists
    /// that fire based on the PDP's decision.
    Pdp {
        call: PdpCall,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        on_deny: Vec<Step>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        on_allow: Vec<Step>,
    },

    /// `run(name)` — invoke a PPE-registered plugin. The plugin's
    /// `PluginResult` decision becomes the step's outcome.
    Plugin { name: String },

    /// `fetch(name)` — acquire and publish one named metadata record.
    Fetch(FetchStep),

    /// `delegate: { plugin: ..., ... }` — mint a downstream delegation
    /// token via a `TokenDelegateHook` plugin. Populates
    /// `delegation.granted_*` attributes in the bag so subsequent
    /// rules in the same step list can read them.
    Delegate(DelegateStep),

    /// `taint(label[, scope])` — apply a taint label. Always succeeds;
    /// never produces a Deny. `SessionStore` dispatch happens in praxis-policy-apl-runtime.
    Taint {
        label: String,
        scopes: Vec<TaintScope>,
    },

    /// `restrict: { ... }` — narrow the backend candidate set. Always
    /// succeeds; never produces a Deny (accumulating, same family as
    /// `Taint`). The evaluator collects the emitted constraint; a higher
    /// layer (praxis-policy-apl-runtime) folds it into a `CandidateConstraintExtension`
    /// the host serializes to its router.
    Restrict {
        spec: crate::constraint::RestrictSpec,
    },

    /// `require_approval(...)` / `confirm(...)` / … — dispatch an
    /// elicitation to a human and resume once resolved. The elicitation
    /// analogue of `Delegate`; resolution is dispatched to an
    /// `ElicitationHandler` plugin via praxis-policy-apl-runtime.
    Elicit(ElicitStep),
}

/// One named metadata acquisition in `authorization.pre_invocation`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FetchStep {
    /// Metadata source instance registered under `metadata.fetch`.
    pub plugin_name: String,
    /// Human-readable policy position used for failure attribution.
    pub source: String,
}

/// One delegation invocation inside `pre_invocation:` or `post_invocation:`.
///
/// At runtime the praxis-policy-apl-runtime `DelegationInvoker` constructs a
/// `praxis_policy_core::delegation::DelegationPayload` from
///   * the inbound bearer token (pulled from
///     `Extensions.raw_credentials.inbound_tokens`),
///   * this step's `args` (target / audience / permissions / mode /
///     attenuation, layered over the plugin's configured defaults),
///   * extensions-derived context (subject, prior delegation chain),
///
/// then calls `engine.invoke_entries::<TokenDelegateHook>(...)`. On
/// success the resulting `delegated_token` is written into
/// `Extensions.raw_credentials.delegated_tokens.*` and the granted
/// scopes / audience surface as `delegation.granted.*` attributes
/// in the policy bag for downstream rules to inspect.
///
/// `args` is a free-form map because each delegation backend has its
/// own typed config shape; praxis-policy-apl-core treats it as opaque and hands it
/// to the plugin via the existing per-call config-override pathway.
///
/// # Multiple `delegate(...)` in one phase (most-recent-wins)
///
/// Multiple `delegate(...)` steps in the same phase are supported —
/// each fires independently, each contributes to `Extensions`
/// (`raw_credentials.delegated_tokens` is a `HashMap` keyed on delegator,
/// target, audience, scope, mode, and principal identity so tokens accumulate;
/// `delegation.chain`
/// grows with each hop). But the `delegation.granted.*` bag keys
/// are **overwritten** on each call — only the most recent
/// delegate's grants are queryable from downstream `require(...)`
/// rules.
///
/// For fan-out flows that need multiple independently-queryable
/// grants, split into `pre_invocation:` + `post_invocation:`. There is
/// no per-step alias for naming an individual delegate's grants.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DelegateStep {
    /// Plugin name — must reference an entry in the top-level
    /// `plugins:` block that registers under the `token.delegate`
    /// hook.
    pub plugin_name: String,

    /// Per-call arguments for this delegation only: `target`,
    /// `audience`, `permissions`, `subject`, `actor`, `target_type`,
    /// `auth_enforced_by`, `attenuation`. The runtime refuses any
    /// other key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_override: Option<serde_yaml::Value>,

    /// `deny | continue` — what to do when the plugin returns a
    /// deny (e.g. `IdP` refusal, network error). `None` defaults to
    /// `"deny"` (fail-closed; matches PDP step semantics).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub on_error: Option<String>,

    /// Human-readable source path (e.g.
    /// `"route.get_compensation.pre_invocation[2]"`) used in audit and
    /// `Decision::Deny.rule_source` when the step denies.
    pub source: String,
}

/// The kind of elicitation — selects which validation contract the
/// runtime applies to the human's response. A single AST node
/// (`Step::Elicit`) covers every kind; the DSL exposes each via a
/// sugar verb (`require_approval` → `Approval`, `confirm` → `Confirm`,
/// …) that all parse to the same node.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ElicitKind {
    /// Yes/no decision from a designated approver (engine approval).
    /// The approver MAY differ from the request subject; the response is
    /// bound to the request's args via `scope`.
    Approval,
    /// Cheap yes/no from the originating user ("yes, really do this").
    Confirm,
    /// Re-auth / second factor by the originating user (fresh token,
    /// elevated `acr`).
    StepUp,
    /// Signed statement from a designated party ("I confirm I reviewed X").
    Attestation,
    /// Free-form clarification from the originating user.
    Info,
    /// Peer review of an action by a colleague.
    Review,
}

impl ElicitKind {
    /// The `snake_case` wire name (matches the serde representation). Used
    /// by the praxis-policy-apl-runtime bridge to pass `kind` to channel plugins as a
    /// string, since praxis-policy-core can't depend on this enum.
    pub fn as_str(&self) -> &'static str {
        match self {
            ElicitKind::Approval => "approval",
            ElicitKind::Confirm => "confirm",
            ElicitKind::StepUp => "step_up",
            ElicitKind::Attestation => "attestation",
            ElicitKind::Info => "info",
            ElicitKind::Review => "review",
        }
    }
}

/// One elicitation invocation inside `pre_invocation:` or `post_invocation:`, the
/// runtime dispatches a question to a human (approval, confirmation,
/// step-up, …) through a channel plugin, holds a pending state across
/// the agent's retries, validates the response, and resumes.
///
/// Structurally the elicitation analogue of [`DelegateStep`]: the DSL
/// carries the verb; praxis-policy-apl-runtime dispatches resolution to the named
/// `ElicitationHandler` plugin (`plugin_name`, resolved exactly like
/// `delegate(...)`). The key
/// difference from delegation — which completes within one request — is
/// that an elicitation spans the gap between *dispatch* (the first
/// request that hits this step) and *resolution* (a later retry). That
/// gap is owned by the channel (e.g. Keycloak CIBA), never by a plugin
/// call: each of dispatch/check/validate is short and synchronous to the
/// request it runs in.
///
/// # First arrival vs. retry
///
/// On the first request that reaches this step, the runtime *dispatches*
/// the elicitation and the phase yields a pending entry (the host emits
/// JSON-RPC `-32120`). On a later retry carrying the elicitation id, the
/// runtime *checks* status and, once resolved, *validates* the response
/// against `scope` before the phase may proceed.
///
/// `config_override` is a free-form map for channel-specific params
/// (e.g. CIBA `details_link`, Slack block-kit options); praxis-policy-apl-core treats
/// it as opaque and hands it to the plugin via the same per-call
/// config-override pathway delegation uses.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ElicitStep {
    /// Which elicitation contract applies (selects runtime validation).
    pub kind: ElicitKind,

    /// Name of the `ElicitationHandler` plugin to invoke — the routing
    /// key, resolved `name → entry` exactly like `delegate(...)` resolves
    /// its plugin. The first positional argument of the sugar verb (e.g.
    /// `require_approval(manager-approver, ...)`). Which backend it speaks
    /// (CIBA / Slack / in-band) is the plugin's own opaque config, not
    /// something praxis-policy-apl-core interprets.
    pub plugin_name: String,

    /// Optional channel label for audit/observability only (e.g.
    /// `"ciba"`, `"slack"`). NOT a routing key — the framework never
    /// dispatches on it. Surfaced into the bag as `elicitation.channel`
    /// so the audit record can show how the human was reached. `None`
    /// when the author doesn't declare one (a Phase 2 plugin may report
    /// its own channel instead).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channel: Option<String>,

    /// Who is being asked — an attribute reference resolved against the
    /// policy bag at dispatch (e.g. `"user.manager"`, `"user.sub"`). For
    /// CIBA this becomes `login_hint`; the resolved identity is
    /// cross-checked against the responder at `validate()`.
    pub from: String,

    /// Canonical, human-readable description of what's being asked, with
    /// request-arg substitution. Audited verbatim and shown to the
    /// responder (CIBA `binding_message`) — the source of truth for
    /// "what was approved," never an LLM summary. `None` for kinds that
    /// carry their prompt elsewhere.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub purpose: Option<String>,

    /// APL boolean expression the runtime evaluates against the actual
    /// request args at `validate()` to confirm the response covers what
    /// was requested (e.g. `"args.amount <= 25000"`). This is the
    /// args-binding layer — kept in APL because Keycloak does not support
    /// RFC 9396 RAR. `None` for kinds without arg binding (e.g. a bare
    /// `confirm`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,

    /// How long the elicitation stays valid before expiring (e.g.
    /// `"24h"`). Surfaces as CIBA `requested_expiry`. `None` defers to
    /// the channel plugin's configured default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout: Option<String>,

    /// Per-call config overrides for channel-specific params, layered on
    /// the plugin's default config. Opaque to praxis-policy-apl-core.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_override: Option<serde_yaml::Value>,

    /// `deny | continue` — what to do when dispatch or validation fails
    /// (channel error, invalid response). `None` defaults to `"deny"`
    /// (fail-closed; matches delegation/PDP step semantics).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub on_error: Option<String>,

    /// Human-readable source path (e.g.
    /// `"route.payroll_adjust.pre_invocation[0]"`) used in audit and
    /// `Decision::Deny.rule_source` when the step denies.
    pub source: String,
}

/// A PDP invocation, opaque-args style. Resolvers parse `args` based on
/// the dialect they handle — praxis-policy-apl-core doesn't impose a Cedar/OPA/AuthZen
/// schema on `args`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PdpCall {
    /// Which decision point handles this call.
    pub dialect: PdpDialect,
    /// Dialect-specific call arguments — typically a map for Cedar
    /// (`action`, `resource`, …) or a string for OPA/AuthZen/NeMo
    /// (a path or query). Resolvers parse this; praxis-policy-apl-core treats it
    /// as opaque.
    pub args: serde_yaml::Value,
}

impl PdpCall {
    /// Whether the authored call arguments contain a metadata namespace
    /// reference.
    ///
    /// This is a conservative fallback for resolvers that cannot expose
    /// parsed dependency information. It recognizes dotted, whole-namespace,
    /// and bracketed evaluator forms while ignoring quoted literals and
    /// comments.
    pub fn references_metadata(&self) -> bool {
        yaml_references_metadata(&self.args)
    }

    /// Whether the step requires a host-supplied LLM request document.
    pub fn requires_llm_request(&self) -> bool {
        self.args
            .as_mapping()
            .and_then(|map| map.get(serde_yaml::Value::String("require_llm_request".to_owned())))
            .and_then(serde_yaml::Value::as_bool)
            .unwrap_or(false)
    }

    /// Validate generic structured-input options on this call.
    ///
    /// # Errors
    ///
    /// Returns an error when an option has the wrong type.
    pub fn validate_input_options(&self) -> Result<(), String> {
        let Some(value) = self
            .args
            .as_mapping()
            .and_then(|map| map.get(serde_yaml::Value::String("require_llm_request".to_owned())))
        else {
            return Ok(());
        };
        if value.is_bool() {
            Ok(())
        } else {
            Err("`require_llm_request` must be a bool".to_owned())
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
/// Which decision point a `Pdp` step routes to.
pub enum PdpDialect {
    /// Bare Cedar policy evaluation.
    Cedar,
    /// Open Policy Agent, queried by path.
    Opa,
    /// An `AuthZen` authorization endpoint.
    AuthZen,
    /// `NeMo` Guardrails.
    NeMo,
    /// CEL (Common Expression Language) evaluation.
    /// The `cel:` step carries an `expr:` string that must evaluate to a
    /// boolean against the policy `AttributeBag` (exposed to CEL as nested
    /// namespaces: `subject.id`, `delegation.depth`, `session.labels`, …).
    /// A small, safe, non-Turing-complete predicate language — distinct
    /// from the full PDPs (Cedar/OPA) so all can coexist on one
    /// `PdpRouter`. The canonical route-YAML form is the block map
    /// `cel: { expr: "..." }`; the `cel:(...)` call form is also accepted.
    Cel,
    /// A host-registered dialect, named by its config key.
    #[serde(untagged)]
    Custom(String),
}

impl PdpDialect {
    /// The dialect a built-in key names, or `None` when the key names none.
    ///
    /// The closed half of the key set. A step-map key resolves through this and
    /// takes `pdp(name)` for a custom dialect, so a misspelling is a load error
    /// rather than a `Custom` no resolver will ever answer for.
    pub fn from_builtin_key(key: &str) -> Option<Self> {
        match key {
            "cedar" => Some(Self::Cedar),
            "opa" => Some(Self::Opa),
            "authzen" => Some(Self::AuthZen),
            "nemo" => Some(Self::NeMo),
            "cel" => Some(Self::Cel),
            _ => None,
        }
    }

    /// The key that names the dialect: the inverse of
    /// [`Self::from_builtin_key`], or a custom dialect's name.
    pub fn key(&self) -> &str {
        match self {
            Self::Cedar => "cedar",
            Self::Opa => "opa",
            Self::AuthZen => "authzen",
            Self::NeMo => "nemo",
            Self::Cel => "cel",
            Self::Custom(name) => name,
        }
    }
}

/// External policy-decision dispatch. Implemented by Cedar, OPA HTTP
/// clients, `AuthZen` clients, `NeMo` Guardrails — anything that can answer
/// "given this call, allow or deny?" against a request context.
///
/// `praxis-policy-apl-runtime` provides the bridge from PPE plugins (e.g. `cedar-direct`)
/// to this trait so the host doesn't have to know about the plugin types.
#[async_trait]
pub trait PdpResolver: Send + Sync {
    /// What dialect this resolver handles. The evaluator routes PDP steps
    /// to the resolver whose `dialect()` matches `Step::Pdp.call.dialect`.
    fn dialect(&self) -> PdpDialect;

    /// Whether evaluating `call` may read acquired metadata from the policy
    /// bag.
    ///
    /// The conservative default preserves metadata for host-defined and
    /// remote resolvers whose policy dependencies are opaque to APL. Resolvers
    /// that can inspect their compiled policy should override this so routes
    /// that do not use metadata retain least privilege.
    fn requires_metadata(&self, _call: &PdpCall) -> bool {
        true
    }

    /// Evaluate a call against the bag and return its decision.
    ///
    /// # Errors
    ///
    /// Returns `PdpError` when the call's arguments are malformed for this
    /// dialect, or the backend cannot be reached.
    async fn evaluate(
        &self,
        call: &PdpCall,
        bag: &crate::attributes::AttributeBag,
    ) -> Result<PdpDecision, PdpError>;

    /// Evaluate a call against the bag plus structured request JSON.
    ///
    /// The evaluator always calls this method. The default ignores
    /// `structured` and calls [`Self::evaluate`], so only a resolver that
    /// overrides it sees the structured input.
    ///
    /// # Errors
    ///
    /// Same as [`Self::evaluate`].
    async fn evaluate_structured(
        &self,
        call: &PdpCall,
        bag: &crate::attributes::AttributeBag,
        structured: &crate::route::StructuredInput,
    ) -> Result<PdpDecision, PdpError> {
        let _ = structured;
        self.evaluate(call, bag).await
    }

    /// Check a compiled call at config load, before any request reaches it.
    ///
    /// The default accepts every call. A resolver overrides this to reject
    /// arguments it can never evaluate, so the fault fails the load instead
    /// of denying each request.
    ///
    /// # Errors
    ///
    /// Returns why the call is invalid. The caller names the step.
    fn validate_call(&self, call: &PdpCall) -> Result<(), String> {
        call.validate_input_options()
    }

    /// Check a call with the structured input its route can supply.
    ///
    /// The default retains the route-independent validation contract.
    ///
    /// # Errors
    ///
    /// Returns why the call is invalid for the route.
    fn validate_call_with_input(
        &self,
        call: &PdpCall,
        input: StructuredInputAvailability,
    ) -> Result<(), String> {
        self.validate_call(call)?;
        if call.requires_llm_request() && !input.llm_request {
            return Err("`require_llm_request: true` requires a route that can carry a host request document".to_owned());
        }
        Ok(())
    }

    /// Check a `when:` condition at config load and name the top-level
    /// variables it reads, such as `http`.
    ///
    /// A block that limits what its conditions may read checks the names, so
    /// a resolver need not know which block the condition is in. The default
    /// refuses: a resolver that does not evaluate conditions cannot be used in
    /// `when:`.
    ///
    /// # Errors
    ///
    /// Returns why the condition is invalid. The caller names the step.
    fn condition_variables(&self, call: &PdpCall) -> Result<Vec<String>, String> {
        Err(conditions_unsupported(&call.dialect))
    }

    /// Evaluate a `when:` condition: `true`, `false`, or an error.
    ///
    /// Unlike [`Self::evaluate`], a condition that cannot be evaluated or is
    /// not a boolean is an error, whatever the resolver is configured to
    /// decide on one. Read as a decision, it would silently choose a branch.
    ///
    /// # Errors
    ///
    /// Returns `PdpError` when the condition has no boolean result, and by
    /// default, when the resolver does not evaluate conditions.
    async fn evaluate_condition(
        &self,
        call: &PdpCall,
        bag: &crate::attributes::AttributeBag,
        structured: &crate::route::StructuredInput,
    ) -> Result<bool, PdpError> {
        let _ = (bag, structured);
        Err(PdpError::Dispatch(conditions_unsupported(&call.dialect)))
    }
}

/// Why a resolver that does not evaluate conditions refuses one.
fn conditions_unsupported(dialect: &PdpDialect) -> String {
    format!(
        "the `{}` decision point does not evaluate `when:` conditions",
        dialect.key()
    )
}

fn yaml_references_metadata(value: &serde_yaml::Value) -> bool {
    match value {
        serde_yaml::Value::String(source) => source_references_metadata(source),
        serde_yaml::Value::Sequence(values) => values.iter().any(yaml_references_metadata),
        serde_yaml::Value::Mapping(values) => values
            .iter()
            .any(|(key, value)| yaml_references_metadata(key) || yaml_references_metadata(value)),
        serde_yaml::Value::Tagged(tagged) => yaml_references_metadata(&tagged.value),
        _ => false,
    }
}

/// Whether evaluator source refers to the acquired `metadata` namespace.
///
/// The scanner intentionally understands only identifier, quoting, comment,
/// and bracket-access boundaries common to CEL, Rego, and Cedar. Resolver
/// implementations should prefer their parsed representation when available.
pub fn source_references_metadata(source: &str) -> bool {
    source_has_reference(source, |identifier, bytes, index| {
        identifier == "metadata" || bracketed_metadata_after(bytes, index)
    })
}

/// Whether evaluator source refers to `metadata` below `root`.
///
/// This is used when a resolver has a fixed policy input root, such as
/// `input.metadata` in Rego or `context.metadata` in Cedar. It avoids treating
/// an unrelated `data.metadata` or resource property as acquired metadata.
pub fn source_references_metadata_under(source: &str, root: &str) -> bool {
    source_has_reference(source, |identifier, bytes, index| {
        identifier == root && metadata_accessor_after(bytes, index)
    })
}

fn source_has_reference(
    source: &str,
    mut is_reference: impl FnMut(&str, &[u8], usize) -> bool,
) -> bool {
    let bytes = source.as_bytes();
    let mut index = 0;
    while let Some(&byte) = bytes.get(index) {
        match byte {
            b'\'' | b'"' | b'`' => index = skip_quoted(bytes, index),
            b'#' => index = skip_line(bytes, index),
            b'/' if bytes.get(index + 1) == Some(&b'/') => {
                index = skip_line(bytes, index + 2);
            },
            b'/' if bytes.get(index + 1) == Some(&b'*') => {
                index = skip_block_comment(bytes, index + 2);
            },
            byte if is_identifier_start(byte) => {
                let start = index;
                index = identifier_end(bytes, index);
                if source
                    .get(start..index)
                    .is_some_and(|identifier| is_reference(identifier, bytes, index))
                {
                    return true;
                }
            },
            _ => index += 1,
        }
    }
    false
}

fn identifier_end(bytes: &[u8], mut index: usize) -> usize {
    index += 1;
    while bytes
        .get(index)
        .is_some_and(|byte| is_identifier_continue(*byte))
    {
        index += 1;
    }
    index
}

fn metadata_accessor_after(bytes: &[u8], index: usize) -> bool {
    if bracketed_named_after(bytes, index, "metadata")
        || bracketed_named_after(bytes, index, "metadata_provenance")
    {
        return true;
    }
    let mut index = skip_whitespace(bytes, index);
    if bytes.get(index) != Some(&b'.') {
        return false;
    }
    index = skip_whitespace(bytes, index + 1);
    ["metadata", "metadata_provenance"].iter().any(|name| {
        index.checked_add(name.len()).is_some_and(|end| {
            bytes.get(index..end) == Some(name.as_bytes())
                && bytes
                    .get(end)
                    .is_none_or(|byte| !is_identifier_continue(*byte))
        })
    })
}

fn bracketed_metadata_after(bytes: &[u8], index: usize) -> bool {
    bracketed_named_after(bytes, index, "metadata")
}

fn bracketed_named_after(bytes: &[u8], mut index: usize, name: &str) -> bool {
    index = skip_whitespace(bytes, index);
    if bytes.get(index) != Some(&b'[') {
        return false;
    }
    index += 1;
    index = skip_whitespace(bytes, index);
    let Some(quote @ (b'\'' | b'"' | b'`')) = bytes.get(index).copied() else {
        return false;
    };
    index += 1;
    let Some(end) = index.checked_add(name.len()) else {
        return false;
    };
    if bytes.get(index..end) != Some(name.as_bytes()) || bytes.get(end) != Some(&quote) {
        return false;
    }
    index = end + 1;
    index = skip_whitespace(bytes, index);
    bytes.get(index) == Some(&b']')
}

fn skip_whitespace(bytes: &[u8], mut index: usize) -> usize {
    while bytes.get(index).is_some_and(u8::is_ascii_whitespace) {
        index += 1;
    }
    index
}

fn skip_quoted(bytes: &[u8], start: usize) -> usize {
    let Some(&quote) = bytes.get(start) else {
        return bytes.len();
    };
    let mut index = start + 1;
    while let Some(&byte) = bytes.get(index) {
        if byte == b'\\' {
            index = index.saturating_add(2);
        } else if byte == quote {
            return index + 1;
        } else {
            index += 1;
        }
    }
    bytes.len()
}

fn skip_line(bytes: &[u8], start: usize) -> usize {
    let Some(tail) = bytes.get(start..) else {
        return bytes.len();
    };
    tail.iter()
        .position(|byte| *byte == b'\n')
        .map_or(bytes.len(), |offset| start + offset + 1)
}

fn skip_block_comment(bytes: &[u8], start: usize) -> usize {
    bytes
        .get(start..)
        .and_then(|tail| tail.windows(2).position(|window| window == b"*/"))
        .map_or(bytes.len(), |offset| start + offset + 2)
}

const fn is_identifier_start(byte: u8) -> bool {
    byte.is_ascii_alphabetic() || byte == b'_'
}

const fn is_identifier_continue(byte: u8) -> bool {
    is_identifier_start(byte) || byte.is_ascii_digit()
}

/// Structured values an APL route can supply to a PDP step.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct StructuredInputAvailability {
    /// The route can carry the host-parsed inference request.
    pub llm_request: bool,
    /// The route carries native tool arguments.
    pub args: bool,
}

/// Where in the request lifecycle a plugin dispatch is happening.
/// Threads through `PluginInvocation` so the invoker can select the
/// right hook entry from a plugin that registered for both pre and
/// post phases (e.g. `cmf.tool_pre_invoke` AND `cmf.tool_post_invoke`).
///
/// APL's four phases map to two dispatch phases:
///   * `args:` field stages          → `Pre`
///   * `pre_invocation:` steps        → `Pre`
///   * `result:` field stages        → `Post`
///   * `post_invocation:` steps       → `Post`
///
/// The hook-routing layer does not slice phase finer than Pre/Post, and
/// `PluginContext` carries no hook name, so a handler cannot tell an `args`
/// field stage from a `pre_invocation` step from the inside. A plugin that
/// needs the distinction registers for one hook name per behavior.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DispatchPhase {
    /// Before the call, addressing arguments.
    Pre,
    /// After the call, addressing the result.
    Post,
}

/// What to do about a part that a plugin added to the message, and that the next
/// field rule would read if it had been there from the start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddedPart {
    /// No rule is about to run, so keep to the part that the rules have read.
    Later,
    /// Read the added part from now on.
    Read,
    /// Deny, since a rule has hidden a value in the part that the rules have read,
    /// and plugins could still write that value there.
    Refuse,
}

/// Context for one plugin invocation: tells the invoker the *intent* of
/// the call so it can dispatch to the right PPE hook contract.
///
/// `Step` is the `pre_invocation` / `post_invocation` case; the invoker
/// (praxis-policy-apl-runtime side)
/// already holds a typed payload reference; APL doesn't need to pass one.
///
/// `Field` is the pipe-chain case — APL is focused on a specific field
/// value mid-transform and the plugin may rewrite that value via
/// `PluginOutcome.modified_value`.
///
/// Both variants carry a `DispatchPhase` so the invoker can resolve the
/// right hook entry against the praxis-policy-core hook routing table when the
/// plugin registered for multiple hooks.
#[derive(Debug, Clone, Copy)]
pub enum PluginInvocation<'a> {
    /// Called from a `pre_invocation:` or `post_invocation:` step. The plugin operates
    /// on whatever typed payload the invoker was bound to.
    Step {
        /// Which side of the call this dispatch is on.
        phase: DispatchPhase,
    },
    /// Called inside an `args:` / `result:` pipe chain on one field.
    Field {
        /// Dotted path to the field, relative to the args or result root
        /// — `city`, `user.ssn`, never `args.city`. The phase says which
        /// root it hangs off: Pre addresses args, Post addresses result.
        /// Every call site uses this convention, so an invoker can read
        /// the field back out of a payload without guessing.
        name: &'a str,
        /// The field's current value.
        value: &'a serde_json::Value,
        /// Which side of the call this dispatch is on.
        phase: DispatchPhase,
    },
}

impl<'a> PluginInvocation<'a> {
    /// Convenience: the dispatch phase carried by this invocation.
    pub fn phase(&self) -> DispatchPhase {
        match self {
            PluginInvocation::Step { phase } => *phase,
            PluginInvocation::Field { phase, .. } => *phase,
        }
    }
}

/// A parent container addressed by a concrete field-path segment.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FieldParent {
    /// An array whose indexes refer to this many elements.
    Array {
        /// Number of elements at evaluation time.
        len: usize,
    },
    /// An object addressed by a literal key.
    Object,
}

/// What stands in a field after plugins have run.
#[derive(Clone, Debug, PartialEq)]
pub enum FieldAfterPlugins {
    /// No plugin has changed the message, or the invoker cannot tell.
    Unknown,
    /// The field is gone.
    Removed,
    /// The field holds this value.
    Holds(serde_json::Value),
}

/// The concrete location of one field-stage invocation.
#[derive(Clone, Copy, Debug)]
pub struct FieldLocation<'a> {
    /// Parent containers, one for each path segment. A nonempty path with
    /// no parents uses legacy field dispatch.
    pub parents: &'a [FieldParent],
    /// Object keys and array indexes, with literal key boundaries retained.
    pub path: &'a [String],
}

/// Plugin invocation dispatch. praxis-policy-apl-runtime wraps the PPE `PolicyEngine`
/// behind this trait so the praxis-policy-apl-core evaluator stays free of praxis-policy-core
/// dependencies.
#[async_trait]
pub trait PluginInvoker: Send + Sync {
    /// Invoke the named plugin against the current request context. The
    /// `invocation` discriminates step vs pipe-chain call.
    async fn invoke(
        &self,
        name: &str,
        bag: &crate::attributes::AttributeBag,
        invocation: PluginInvocation<'_>,
    ) -> Result<PluginOutcome, PluginError>;

    /// Invoke a field stage at its expanded path. Segments retain object-key
    /// boundaries and include array indexes. The default uses [`Self::invoke`].
    ///
    /// [`Self::invoke`]: Self::invoke
    async fn invoke_field_at(
        &self,
        name: &str,
        bag: &crate::attributes::AttributeBag,
        invocation: PluginInvocation<'_>,
        _location: FieldLocation<'_>,
    ) -> Result<PluginOutcome, PluginError> {
        self.invoke(name, bag, invocation).await
    }

    /// Record a successful policy write, including one that leaves the value
    /// equal to its input. Hosts use this to reconcile independent plugin edits.
    /// `value` is the replacement; `None` records an omission. `parents`
    /// describes the containers before the write. The default does nothing, so
    /// an invoker that wraps another one has to forward the call, or the inner
    /// one does not learn what the policy wrote.
    async fn record_field_write(
        &self,
        _path: &[String],
        _phase: DispatchPhase,
        _value: Option<&serde_json::Value>,
        _parents: &[FieldParent],
    ) {
    }

    /// Take the value whose fields the rules of `phase` read, if a plugin has
    /// changed the message since the last call. The policy's edits are not in it,
    /// and the invoker forgets those recorded so far: the caller records again
    /// the ones that it keeps.
    ///
    /// `added` says whether the fields may come from a part that a plugin added.
    ///
    /// `Ok(None)` means that no plugin has changed the message, and so the rules
    /// keep the values that they have. An invoker that wraps another one has to
    /// forward the call. Without it, a value that a plugin writes over a hidden one
    /// could leave.
    ///
    /// # Errors
    ///
    /// The denial, if the part that holds the fields is gone or ambiguous, or if
    /// a recorded edit no longer fits, or if a rule needs an added part that it
    /// cannot read.
    async fn take_plugin_edits(
        &self,
        phase: DispatchPhase,
        added: AddedPart,
    ) -> Result<Option<serde_json::Value>, Decision>;

    /// What plugins have left at `location`, without the policy's edits. An
    /// invoker that wraps another one has to forward the call.
    async fn field_after_plugins(
        &self,
        phase: DispatchPhase,
        location: FieldLocation<'_>,
    ) -> FieldAfterPlugins;

    /// Acquire one named metadata record and return its APL projection.
    async fn fetch_metadata(
        &self,
        step: &FetchStep,
    ) -> Result<MetadataFetchOutcome, MetadataFetchError> {
        Err(PluginError::NotFound(step.plugin_name.clone()).into())
    }
}

/// Attributes published by one completed metadata acquisition.
#[derive(Debug, Clone)]
pub struct MetadataFetchOutcome {
    /// Fresh `metadata.<instance>.*` attributes for subsequent effects.
    pub attributes: crate::attributes::AttributeBag,
    /// Complete CEL/OPA projection after this acquisition.
    pub metadata: serde_json::Value,
    /// Complete Cedar value projection after this acquisition.
    pub cedar_metadata: serde_json::Value,
    /// Complete identifier-safe Cedar provenance projection.
    pub metadata_provenance: serde_json::Value,
}

impl Default for MetadataFetchOutcome {
    fn default() -> Self {
        Self {
            attributes: crate::attributes::AttributeBag::new(),
            metadata: serde_json::json!({}),
            cedar_metadata: serde_json::json!({}),
            metadata_provenance: serde_json::json!({}),
        }
    }
}

/// Why one metadata acquisition did not publish a record.
#[non_exhaustive]
#[derive(Debug, Error)]
pub enum MetadataFetchError {
    /// The source completed normally with a normalized error outcome.
    #[error("metadata source returned `{code}`")]
    Source {
        /// Stable source-owned error code used as the policy denial code.
        code: String,
    },
    /// Dispatch or result validation failed before a trusted source outcome
    /// could be applied.
    #[error(transparent)]
    Framework(#[from] PluginError),
}

impl MetadataFetchError {
    /// Return the stable policy denial code for a normalized source error.
    #[must_use]
    pub fn source_code(&self) -> Option<&str> {
        match self {
            Self::Source { code } => Some(code),
            Self::Framework(_) => None,
        }
    }
}

/// Delegation dispatch — invokes a `TokenDelegateHook` plugin to mint
/// a downstream credential. praxis-policy-apl-runtime implements this against
/// `praxis_policy_core::PolicyEngine::invoke_entries::<TokenDelegateHook>`.
///
/// The invoker holds the request-scoped `Extensions` internally
/// (same pattern as `CmfPluginInvoker`), so the trait method doesn't
/// need to pass them — the invoker uses its own snapshot to construct
/// the `DelegationPayload` (inbound bearer token, subject, prior
/// delegation chain).
#[async_trait]
pub trait DelegationInvoker: Send + Sync {
    /// Run one delegation step. Returns a `DelegationOutcome` carrying
    /// the granted permissions / audience / expiry the `IdP` issued; the
    /// evaluator writes those into the bag as `delegation.granted_*`
    /// attributes so subsequent rules in the same step list can
    /// inspect them via `require(delegation.granted_permissions
    /// contains "X")` etc.
    ///
    /// `step.config_override` is layered on top of the plugin's
    /// default config and threaded through the standard per-call
    /// override pathway.
    async fn delegate(&self, step: &DelegateStep) -> Result<DelegationOutcome, DelegationError>;
}

/// What a delegation invocation returned.
///
/// On success, `decision` is `Allow` and the granted_* fields reflect
/// what the `IdP` actually issued (which may be narrower than what the
/// route asked for — `granted_permissions` is the source of truth for
/// what the downstream tool will accept). The evaluator surfaces these
/// into the bag under the `delegation.granted.*` sub-namespace plus a
/// `delegation.granted = true` flag.
///
/// On `Deny`, granted_* fields are empty / `None` and the
/// `delegation.granted` flag is not set (absent → falsy).
#[derive(Debug, Clone)]
pub struct DelegationOutcome {
    /// Whether the exchange was permitted. An `Allow` with no
    /// `granted_audience` minted nothing, so the evaluator treats it as a
    /// failed delegation.
    pub decision: Decision,
    /// Permissions the `IdP` actually granted on the minted token. Empty
    /// when the call failed or the plugin returned no token.
    pub granted_permissions: Vec<String>,
    /// Audience the minted token is valid for. `None` when no token
    /// was produced.
    pub granted_audience: Option<String>,
    /// Token expiry (RFC 3339 string for bag-friendly representation).
    /// `None` when no token was produced.
    pub granted_expires_at: Option<String>,
}

impl DelegationOutcome {
    /// Convenience for the "deny, nothing granted" case.
    pub fn deny(decision: Decision) -> Self {
        Self {
            decision,
            granted_permissions: Vec::new(),
            granted_audience: None,
            granted_expires_at: None,
        }
    }
}

#[derive(Debug, Error)]
/// Why a delegation invocation could not complete.
pub enum DelegationError {
    #[error("no delegation invoker available for plugin `{0}`")]
    /// No handler is registered under the named plugin.
    NotFound(String),

    #[error("delegation dispatch failed: {0}")]
    /// The handler was reached but failed.
    Dispatch(String),

    /// A delegation step key was present but held an invalid value — a
    /// typo'd `subject:` / `actor:`, say. Distinct from an absent key
    /// (whose documented default applies): a present-but-wrong value must
    /// fail rather than silently exchange a different credential shape.
    #[error("invalid delegation config: {0}")]
    InvalidConfig(String),
}

/// `DelegationInvoker` impl that returns `NotFound` for every call.
/// Useful as the default for evaluator callers that don't run any
/// `delegate(...)` steps — they need to pass *something* implementing
/// the trait, but the noop never actually gets invoked. Tests and
/// hosts that haven't wired a real delegation backend pass this.
pub struct NoopDelegationInvoker;

#[async_trait]
impl DelegationInvoker for NoopDelegationInvoker {
    async fn delegate(&self, step: &DelegateStep) -> Result<DelegationOutcome, DelegationError> {
        Err(DelegationError::NotFound(step.plugin_name.clone()))
    }
}

/// Elicitation dispatch — drives a human-in-the-loop step (approval,
/// confirmation, step-up, …) through a channel plugin. praxis-policy-apl-runtime
/// implements this against the named `ElicitationHandler` plugin
/// (`step.plugin_name`, resolved `name → entry` like delegation); tests
/// and un-wired hosts pass [`NoopElicitationInvoker`].
///
/// Three short, synchronous touchpoints span the human's (possibly
/// hours-long) decision. The wait itself lives in the channel (e.g.
/// Keycloak CIBA), never inside a trait call:
///
/// * [`dispatch`](ElicitationInvoker::dispatch) — once, on the first
///   request that reaches the step: register the intent, open the
///   backchannel, and return the id the agent echoes on retry.
/// * [`check`](ElicitationInvoker::check) — on every retry: read the
///   current status (pending / resolved / expired) without blocking.
/// * [`validate`](ElicitationInvoker::validate) — once status is
///   resolved: confirm the response is *genuine* (signature, intent
///   binding, responder identity). The *sufficiency* check —
///   [`ElicitStep::scope`] against the live request args — is the
///   runtime's job, not the plugin's, because `scope` is an APL
///   expression the plugin cannot evaluate.
///
/// Like [`DelegationInvoker`], the invoker holds the request-scoped
/// `Extensions` internally, so the trait methods take only the step / id
/// and never the request context.
#[async_trait]
pub trait ElicitationInvoker: Send + Sync {
    /// First arrival. Register the intent and open the channel
    /// backchannel for `step`, returning the correlation id plus the
    /// pending metadata the evaluator writes into the bag
    /// (`elicitation.id` / `.approver` / `.intent_id`). Short and
    /// synchronous — the human's decision happens *after* this returns,
    /// inside the channel.
    ///
    /// `resolved_from` is `step.from` already resolved against the request
    /// bag by the runtime (e.g. `claim.manager` → the manager's actual
    /// identity), or the literal `step.from` when it isn't a bag key. The
    /// attribute vocabulary lives in the runtime, so the invoker receives
    /// the resolved identity rather than re-resolving it — for CIBA this
    /// becomes the `login_hint`.
    async fn dispatch(
        &self,
        step: &ElicitStep,
        resolved_from: &str,
    ) -> Result<ElicitationDispatch, ElicitationError>;

    /// Retry. Read the current status of a dispatched elicitation by
    /// `id` without blocking — `Pending` until the human acts, then
    /// `Resolved` (carrying approved/denied) or `Expired`. `step` is
    /// passed (the same step that dispatched) so the invoker can resolve
    /// which handler plugin owns this elicitation — on a retry only the
    /// id is in the bag, but the step is still in scope.
    ///
    /// `resolved_from` is the approver the live request selects, resolved
    /// as for [`dispatch`]. A channel may refuse an id dispatched to a
    /// different approver before it polls or spends the approval.
    ///
    /// [`dispatch`]: ElicitationInvoker::dispatch
    async fn check(
        &self,
        step: &ElicitStep,
        id: &str,
        resolved_from: &str,
    ) -> Result<ElicitationStatus, ElicitationError>;

    /// Resolution. Verify that the resolved response is *genuine* — the
    /// signed token validates, its intent binding matches this `id`, and
    /// the responder is the resolved approver. Returns the verdict plus
    /// the facts the evaluator records for audit. The runtime applies the
    /// `scope`-over-args check separately before honoring an approval.
    /// `step` resolves the owning handler plugin and `resolved_from` is the
    /// live approver (see [`check`]).
    ///
    /// The returned [`ElicitationValidation::approver`] must name the
    /// approver bound to `id` when it was dispatched, not echo
    /// `resolved_from`. The runtime denies the call unless the two match.
    ///
    /// [`check`]: ElicitationInvoker::check
    async fn validate(
        &self,
        step: &ElicitStep,
        id: &str,
        resolved_from: &str,
    ) -> Result<ElicitationValidation, ElicitationError>;
}

/// What [`ElicitationInvoker::dispatch`] returns — the correlation id
/// plus the pending metadata the evaluator surfaces into the bag
/// (`elicitation.*`) and the host echoes in the JSON-RPC `-32120`
/// pending entry.
#[derive(Debug, Clone)]
pub struct ElicitationDispatch {
    /// Server-side id the agent echoes on retry. Keys the
    /// `{requester, args, scope, original_request_id}` record.
    pub id: String,
    /// Resolved approver identity (the `from` attr resolved at dispatch,
    /// e.g. the engine's `sub`). `None` when the channel resolves the
    /// responder only at validation time. Surfaced as
    /// `elicitation.approver`.
    pub approver: Option<String>,
    /// Registered intent id (lodging-intent binding) when the channel
    /// supports it. Surfaced as `elicitation.intent_id`.
    pub intent_id: Option<String>,
    /// When the elicitation expires (RFC 3339). `None` defers to the
    /// channel plugin's configured default.
    pub expires_at: Option<String>,
}

/// Current state of a dispatched elicitation, read by
/// [`ElicitationInvoker::check`] on each retry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ElicitationStatus {
    /// The human has not responded yet — the phase stays pending and the
    /// host re-emits `-32120`.
    Pending,
    /// The human responded. `outcome` carries approved/denied; the
    /// runtime still calls `validate` before honoring an `Approved`.
    Resolved {
        /// Whether the human approved or declined.
        outcome: ElicitationOutcome,
    },
    /// The elicitation timed out before a response — the runtime fails
    /// closed (subject to the step's `on_error`).
    Expired,
}

/// The human's decision once an elicitation resolves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ElicitationOutcome {
    /// The human approved.
    Approved,
    /// The human declined.
    Denied,
}

/// What [`ElicitationInvoker::validate`] returns — the *genuineness*
/// verdict plus the resolved facts the runtime records for audit. The
/// runtime layers the `scope`-over-args check on top before allowing the
/// phase to proceed.
#[derive(Debug, Clone)]
pub struct ElicitationValidation {
    /// `true` when the response is genuine: the signed token validates,
    /// its intent binding matches this elicitation, and the responder is
    /// the resolved approver.
    pub valid: bool,
    /// Who actually consented — cross-checked against the dispatch-time
    /// approver. Recorded as `elicitation.approver`. The runtime denies
    /// unless it equals the approver the live request selects. `None`
    /// falls back to the approver a dispatch in the same request
    /// reported, and denies without one.
    pub approver: Option<String>,
    /// Intent id carried in the signed response, for audit
    /// reconciliation against the registered intent.
    pub intent_id: Option<String>,
    /// Why validation failed, when `valid` is `false`. `None` on success.
    pub reason: Option<String>,
}

/// The "ask again later" bundle — produced when an elicitation has been
/// dispatched but the human hasn't responded yet. It carries everything
/// the host needs to emit a JSON-RPC `-32120` ("request not complete,
/// retry echoing this id") to the agent instead of forwarding the call.
///
/// This is the tri-state channel that lets `Decision` stay binary: a
/// suspended phase reports `Decision::Allow` (nothing was *denied*) with a
/// `Some(PendingElicitation)` alongside it. The host rule is one clause —
/// **forward iff `Allow` AND `pending.is_none()`**; otherwise emit
/// `-32120`. The agent re-sends with `elicitation.id`, the runtime takes
/// the "id present → check, don't re-dispatch" path, and once the human
/// resolves, the phase proceeds past the elicitation.
///
/// Pending **short-circuits** the phase (sequential elicitation): at most
/// one pending per pass. Multiple concurrent pendings are deferred (would
/// turn this into a `Vec` on `StepsEvaluation`).
#[derive(Debug, Clone, PartialEq)]
pub struct PendingElicitation {
    /// Server-side id the agent echoes on retry (`elicitation.id`).
    pub id: String,
    /// Which `ElicitationHandler` plugin owns this elicitation.
    pub plugin_name: String,
    /// Resolved approver identity, when known at dispatch.
    pub approver: Option<String>,
    /// Registered intent id (lodging-intent binding), when the channel
    /// supports it.
    pub intent_id: Option<String>,
    /// Optional channel label for the agent-facing `-32120` / audit.
    pub channel: Option<String>,
    /// When the elicitation expires (RFC 3339), when known.
    pub expires_at: Option<String>,
    /// Rule source path of the originating `Elicit` step, for audit.
    pub source: String,
}

#[derive(Debug, Error)]
/// Why an elicitation invocation could not complete.
pub enum ElicitationError {
    #[error("no elicitation invoker available for plugin `{0}`")]
    /// No handler is registered under the named plugin.
    NotFound(String),

    /// The handler failed to service an operation (dispatch / check /
    /// validate) — a channel error, a handler deny, or a malformed
    /// response. The message names the operation; the evaluator routes
    /// this through the step's `on_error`.
    #[error("elicitation handler error: {0}")]
    Handler(String),

    /// A handler denied with a stable plugin violation code.
    #[error("elicitation handler error {code}: {reason}")]
    HandlerViolation {
        /// Stable code from the plugin violation.
        code: String,
        /// Human-readable failure detail.
        reason: String,
    },

    /// The presented id did not validate: the channel does not know it, or
    /// it belongs to another route, tool, or requester. The id comes from
    /// the caller, so this always halts, even with `on_error: continue`.
    #[error("elicitation id rejected {code}: {reason}")]
    Rejected {
        /// Stable violation code supplied by the runtime bridge.
        code: String,
        /// Human-readable failure detail.
        reason: String,
    },

    /// Approval state is unknown. This always halts, even when the step sets
    /// `on_error: continue`.
    #[error("elicitation storage unavailable {code}: {reason}")]
    StoreUnavailable {
        /// Stable violation code supplied by the runtime bridge.
        code: String,
        /// Human-readable failure detail.
        reason: String,
    },
}

impl ElicitationError {
    /// Stable plugin code, when the failure came from a handler denial.
    pub fn code(&self) -> Option<&str> {
        match self {
            Self::HandlerViolation { code, .. }
            | Self::Rejected { code, .. }
            | Self::StoreUnavailable { code, .. } => Some(code),
            _ => None,
        }
    }
}

/// [`ElicitationInvoker`] impl that returns `NotFound` for every call.
/// The default for evaluator callers that run no elicitation steps —
/// they must pass *something* implementing the trait, but the noop never
/// actually gets invoked. Mirrors [`NoopDelegationInvoker`]; tests and
/// hosts that haven't wired a real channel backend pass this.
pub struct NoopElicitationInvoker;

#[async_trait]
impl ElicitationInvoker for NoopElicitationInvoker {
    async fn dispatch(
        &self,
        step: &ElicitStep,
        _resolved_from: &str,
    ) -> Result<ElicitationDispatch, ElicitationError> {
        Err(ElicitationError::NotFound(step.plugin_name.clone()))
    }

    async fn check(
        &self,
        _step: &ElicitStep,
        id: &str,
        _resolved_from: &str,
    ) -> Result<ElicitationStatus, ElicitationError> {
        Err(ElicitationError::NotFound(id.to_owned()))
    }

    async fn validate(
        &self,
        _step: &ElicitStep,
        id: &str,
        _resolved_from: &str,
    ) -> Result<ElicitationValidation, ElicitationError> {
        Err(ElicitationError::NotFound(id.to_owned()))
    }
}

/// `ElicitationInvoker` that immediately approves every elicitation:
/// `dispatch` returns a synthetic id (echoing the requested `from` as the
/// resolved approver), `check` reports `Resolved { Approved }` on the
/// first pass, and `validate` returns a genuine verdict. This lets a
/// single request flow dispatch → check → validate → allow without a real
/// channel — for evaluator tests and offline demos.
///
/// NOT for production: it makes no actual approval decision. Hosts wire a
/// real channel invoker (e.g. the praxis-policy-apl-runtime `ElicitationHandler` bridge).
#[derive(Default)]
pub struct AutoApprovingElicitor;

#[async_trait]
impl ElicitationInvoker for AutoApprovingElicitor {
    async fn dispatch(
        &self,
        step: &ElicitStep,
        resolved_from: &str,
    ) -> Result<ElicitationDispatch, ElicitationError> {
        Ok(ElicitationDispatch {
            id: format!("auto-{}", step.plugin_name),
            // Echo the *resolved* approver, as a real channel would.
            approver: Some(resolved_from.to_owned()),
            intent_id: Some("auto-intent".to_owned()),
            expires_at: None,
        })
    }

    async fn check(
        &self,
        _step: &ElicitStep,
        _id: &str,
        _resolved_from: &str,
    ) -> Result<ElicitationStatus, ElicitationError> {
        Ok(ElicitationStatus::Resolved {
            outcome: ElicitationOutcome::Approved,
        })
    }

    async fn validate(
        &self,
        _step: &ElicitStep,
        _id: &str,
        _resolved_from: &str,
    ) -> Result<ElicitationValidation, ElicitationError> {
        Ok(ElicitationValidation {
            valid: true,
            // Leave approver/intent unset — the dispatch-time values
            // already recorded in the bag stand.
            approver: None,
            intent_id: Some("auto-intent".to_owned()),
            reason: None,
        })
    }
}

/// What a PDP returned.
///
/// ```
/// use praxis_policy_apl_core::{Decision, PdpDecision};
///
/// let fallback = PdpDecision {
///     cacheable: false,
///     decision: Decision::Allow,
///     diagnostics: vec!["authorizer unavailable".to_owned()],
/// };
/// assert!(!fallback.cacheable);
/// ```
#[derive(Clone, Debug, PartialEq)]
pub struct PdpDecision {
    /// Whether an enabled decision cache may reuse this result.
    /// Set to `false` for transient fallback decisions that require a fresh
    /// evaluation on the next request.
    pub cacheable: bool,
    /// Whether the plugin permitted the call.
    pub decision: Decision,
    /// Optional diagnostic info: matched policy IDs, error codes, etc.
    /// Surfaces in audit logs; not used for control flow.
    pub diagnostics: Vec<String>,
}

impl PdpDecision {
    /// Deny for a PDP step whose input nests deeper than
    /// [`MAX_STRUCTURED_DEPTH`](crate::route::MAX_STRUCTURED_DEPTH), with
    /// [`INPUT_TOO_DEEP_CODE`](crate::route::INPUT_TOO_DEEP_CODE). The reason
    /// names no value from the input.
    pub fn input_too_deep() -> Self {
        Self {
            cacheable: true,
            decision: Decision::Deny {
                reason: Some(format!(
                    "PDP step denied: input nests deeper than {} levels",
                    crate::route::MAX_STRUCTURED_DEPTH
                )),
                rule_source: crate::route::INPUT_TOO_DEEP_CODE.to_owned(),
            },
            diagnostics: Vec::new(),
        }
    }

    /// Deny for a PDP step whose evaluation ran past its iteration or time
    /// budget, with
    /// [`EVALUATION_BUDGET_EXCEEDED_CODE`](crate::route::EVALUATION_BUDGET_EXCEEDED_CODE).
    /// Not cacheable, since a time budget depends on load.
    pub fn evaluation_budget_exceeded() -> Self {
        Self::not_evaluated(
            "PDP step denied: evaluation exceeded its budget",
            crate::route::EVALUATION_BUDGET_EXCEEDED_CODE,
        )
    }

    /// Deny for a PDP step refused because its decision point already runs as
    /// many evaluations as it allows, with
    /// [`EVALUATION_CAPACITY_EXCEEDED_CODE`](crate::route::EVALUATION_CAPACITY_EXCEEDED_CODE).
    /// Not cacheable, since capacity frees up.
    pub fn evaluation_capacity_exceeded() -> Self {
        Self::not_evaluated(
            "PDP step denied: too many evaluations in progress",
            crate::route::EVALUATION_CAPACITY_EXCEEDED_CODE,
        )
    }

    /// Deny for a PDP step on a request that gives an attribute more than one
    /// value, with
    /// [`AMBIGUOUS_ATTRIBUTE_CODE`](crate::route::AMBIGUOUS_ATTRIBUTE_CODE). The
    /// reason does not name the attribute, whose name the client may have chosen.
    pub(crate) fn ambiguous_attribute() -> Self {
        Self::not_evaluated(
            "PDP step denied: an attribute, such as a header sent under two spellings, has \
             more than one value",
            crate::route::AMBIGUOUS_ATTRIBUTE_CODE,
        )
    }

    fn not_evaluated(reason: &str, code: &str) -> Self {
        Self {
            cacheable: false,
            decision: Decision::Deny {
                reason: Some(reason.to_owned()),
                rule_source: code.to_owned(),
            },
            diagnostics: Vec::new(),
        }
    }
}

/// What a plugin returned.
#[derive(Debug, Clone)]
pub struct PluginOutcome {
    /// Whether the decision point permitted the call.
    pub decision: Decision,
    /// Plugins may apply taint labels as a side effect. Same shape as
    /// config-emitted taints (`Step::Taint` / `Stage::Taint`) so the
    /// downstream evaluator can append both into a single
    /// `Vec<TaintEvent>` without converting. Each event may carry
    /// multiple scopes — `CmfPluginInvoker` uses single-scope
    /// (`Session`) for v0 but future invokers and plugins that emit
    /// directly are free to span scopes.
    pub taints: Vec<TaintEvent>,
    /// Pipe-context return: when a plugin runs as a stage inside an
    /// args/result chain, it may rewrite the field value (e.g., a PII
    /// scrubber producing a redacted string). `None` means "leave value
    /// unchanged"; always `None` for `pre_invocation` / `post_invocation`
    /// invocations.
    ///
    /// Scoped to the field named in [`PluginInvocation::Field`] and
    /// nothing else. A plugin that rewrote some other part of the
    /// payload reports `None` here — that mutation travels with the
    /// payload instead, so it isn't lost.
    pub modified_value: Option<serde_json::Value>,
}

impl PluginOutcome {
    /// Convenience for the common "allow, no taints, no value change" case.
    pub fn allow() -> Self {
        Self {
            decision: Decision::Allow,
            taints: vec![],
            modified_value: None,
        }
    }
}

#[derive(Debug, Error)]
/// Why a decision point call could not complete.
pub enum PdpError {
    #[error("no PDP resolver registered for dialect {0:?}")]
    /// No resolver is registered for the requested dialect.
    NoResolver(PdpDialect),

    #[error("PDP dispatch failed: {0}")]
    /// The resolver was reached but failed.
    Dispatch(String),
}

#[derive(Debug, Error)]
/// Why a plugin step could not complete.
pub enum PluginError {
    #[error("no plugin invoker available for `{0}`")]
    /// No handler is registered under the named plugin.
    NotFound(String),

    #[error("plugin dispatch failed: {0}")]
    /// The handler was reached but failed.
    Dispatch(String),
}

/// Bag keys the delegation step writes after a successful dispatch.
/// Centralized here so the evaluator (writer) and policy authors
/// (readers, via `require(delegation.granted.*)`) agree on the
/// canonical names — typos in either place silently break the
/// IdP-as-PDP pattern.
///
/// # Namespace
///
/// The `delegation.*` namespace at the top level carries INBOUND
/// chain attributes (`delegation.depth`, `delegation.origin`,
/// `delegation.chain`, ...) populated by identity resolver plugins
/// via `IdentityPayload.delegation` + apply-to-extensions, then
/// surfaced through praxis-policy-apl-cmf's `BagBuilder`.
///
/// The `delegation.granted.*` sub-namespace defined here is for
/// OUTBOUND results — what came back from a `delegate(...)` step
/// the framework just ran. Two writers (identity plugin for inbound,
/// `delegate(...)` for outbound), distinct sub-trees, no collision.
pub mod delegation_bag_keys {
    /// `StringSet` — permissions actually granted by the `IdP` on the
    /// minted token. May be narrower than `required_permissions`.
    pub const GRANTED_PERMISSIONS: &str = "delegation.granted.permissions";
    /// `String` — audience the minted token is valid for.
    pub const GRANTED_AUDIENCE: &str = "delegation.granted.audience";
    /// `String` — token expiry as RFC 3339.
    pub const GRANTED_EXPIRES_AT: &str = "delegation.granted.expires_at";
    /// `Bool` — set to `true` after a `delegate(...)` step that minted a
    /// credential. Lets policy branch on success without inspecting the
    /// `granted_permissions` set: `require(delegation.granted)`. Absent
    /// (i.e. evaluates to false) when no delegate step has run OR
    /// when the most recent one minted nothing. Each step clears all
    /// `delegation.granted*` keys before it runs.
    pub const GRANTED: &str = "delegation.granted";
}

/// Bag keys an elicitation step writes so downstream rules in the same
/// phase — and the audit plugin — can read its state. Centralized here
/// (like [`delegation_bag_keys`]) so the evaluator/invoker (writers) and
/// policy authors (readers, via `require(elicitation.*)`) agree on the
/// canonical names.
///
/// On *dispatch* the runtime writes `id` + `status = "pending"` (plus
/// `approver` / `intent_id` when known). On *resolution* it updates
/// `status` and sets `outcome`. A phase with a pending elicitation does
/// not forward.
pub mod elicitation_bag_keys {
    /// `String` — the elicitation id the agent echoes on retry. Server-side
    /// key into `{requester, args, scope, original_request_id}`.
    pub const ID: &str = "elicitation.id";
    /// `String` — `pending | resolved | expired`.
    pub const STATUS: &str = "elicitation.status";
    /// `String` — resolved approver identity, cross-checked against `from`.
    pub const APPROVER: &str = "elicitation.approver";
    /// `String` — `approved | denied` once resolved.
    pub const OUTCOME: &str = "elicitation.outcome";
    /// `String` — registered intent id (lodging-intent binding), echoed in
    /// the OP-signed token for `validate()` and audit reconciliation.
    pub const INTENT_ID: &str = "elicitation.intent_id";
    /// `String` — optional channel label (`ciba` / `slack` / …) for
    /// audit/observability. Not a routing key.
    pub const CHANNEL: &str = "elicitation.channel";
    /// `String` — when the elicitation expires (RFC 3339), when the
    /// channel reported one at dispatch.
    pub const EXPIRES_AT: &str = "elicitation.expires_at";
}

/// Violation codes for an approval that did not hold for this call. These
/// always deny, whatever the step's `on_error` says: `on_error` covers
/// channel failures, not a caller presenting an id that does not apply.
pub mod elicitation_codes {
    /// The approval expired before anyone answered.
    pub const EXPIRED: &str = "elicitation.expired";
    /// The channel judged the response not genuine.
    pub const INVALID: &str = "elicitation.invalid";
    /// The approval's `scope` does not cover the live request.
    pub const SCOPE_NOT_SATISFIED: &str = "elicitation.scope_not_satisfied";
    /// The approval was given by someone other than the approver the live
    /// request's `from` selects, or `from` does not resolve for it.
    pub const APPROVER_MISMATCH: &str = "elicitation.approver_mismatch";
}

#[cfg(test)]
#[allow(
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

    #[test]
    fn from_builtin_key_maps_known_dialects() {
        assert_eq!(
            PdpDialect::from_builtin_key("cedar"),
            Some(PdpDialect::Cedar)
        );
        assert_eq!(PdpDialect::from_builtin_key("opa"), Some(PdpDialect::Opa));
        assert_eq!(
            PdpDialect::from_builtin_key("authzen"),
            Some(PdpDialect::AuthZen)
        );
        assert_eq!(PdpDialect::from_builtin_key("nemo"), Some(PdpDialect::NeMo));
        assert_eq!(PdpDialect::from_builtin_key("cel"), Some(PdpDialect::Cel));
    }

    #[test]
    fn key_is_the_inverse_of_from_builtin_key() {
        for key in ["cedar", "opa", "authzen", "nemo", "cel"] {
            assert_eq!(
                PdpDialect::from_builtin_key(key)
                    .as_ref()
                    .map(PdpDialect::key),
                Some(key)
            );
        }
        assert_eq!(PdpDialect::Custom("workload".to_owned()).key(), "workload");
    }

    // An unknown key is `None`, so a caller has to decide rather than be handed a
    // `Custom` no resolver answers for. `pdp(name)` is the only route to a custom
    // dialect.
    #[test]
    fn from_builtin_key_unknown_is_none() {
        assert_eq!(PdpDialect::from_builtin_key("rego-remote"), None);
    }

    #[tokio::test]
    async fn noop_elicitation_invoker_is_not_found_for_every_method() {
        // The noop must never silently succeed — every method reports
        // NotFound so an un-wired host fails closed rather than treating
        // an elicitation step as approved.
        let inv = NoopElicitationInvoker;
        let step = ElicitStep {
            kind: ElicitKind::Approval,
            plugin_name: "manager-approver".to_owned(),
            channel: Some("ciba".to_owned()),
            from: "user.manager".to_owned(),
            purpose: None,
            scope: None,
            timeout: None,
            config_override: None,
            on_error: None,
            source: "route.test.policy[0]".to_owned(),
        };

        let d = inv.dispatch(&step, "alice@example.com").await;
        assert!(matches!(d, Err(ElicitationError::NotFound(c)) if c == "manager-approver"));

        let c = inv.check(&step, "elic-123", "alice@example.com").await;
        assert!(matches!(c, Err(ElicitationError::NotFound(id)) if id == "elic-123"));

        let v = inv.validate(&step, "elic-123", "alice@example.com").await;
        assert!(matches!(v, Err(ElicitationError::NotFound(id)) if id == "elic-123"));
    }

    #[test]
    fn elicitation_status_resolved_carries_outcome() {
        // Resolved is distinct from its outcome — a denied resolution is
        // still "resolved" (the runtime stops retrying) but must not be
        // confused with Pending/Expired.
        let approved = ElicitationStatus::Resolved {
            outcome: ElicitationOutcome::Approved,
        };
        let denied = ElicitationStatus::Resolved {
            outcome: ElicitationOutcome::Denied,
        };
        assert_ne!(approved, denied);
        assert_ne!(approved, ElicitationStatus::Pending);
        assert_ne!(denied, ElicitationStatus::Expired);
    }

    #[test]
    fn cel_dialect_serde_roundtrips_as_snake_case() {
        // `Cel` is a tagged variant (snake_case) — must round-trip so
        // compiled-route serialization (audit/cache) preserves it.
        let json = serde_json::to_string(&PdpDialect::Cel).unwrap();
        assert_eq!(json, "\"cel\"");
        let back: PdpDialect = serde_json::from_str(&json).unwrap();
        assert_eq!(back, PdpDialect::Cel);
    }

    #[test]
    fn pdp_call_detects_metadata_references_across_evaluator_syntaxes() {
        for source in [
            "metadata.account.active",
            "metadata[\"account\"].active",
            "size(metadata) > 0",
            "input.metadata.account",
            "input['metadata'].account",
            "context.metadata.account",
        ] {
            let call = PdpCall {
                dialect: PdpDialect::Opa,
                args: serde_yaml::Value::String(source.to_owned()),
            };

            assert!(
                call.references_metadata(),
                "metadata reference should be detected: {source}"
            );
        }
    }

    #[test]
    fn pdp_call_ignores_metadata_text_that_is_not_a_reference() {
        for source in [
            r#"subject.note == "metadata.account""#,
            "https://metadata.example",
            "subject.active // metadata.account",
            "subject.active /* metadata.account */",
            "subject.active # metadata.account",
            "subject.note == `metadata.account`",
            "metadata_value == true",
        ] {
            let call = PdpCall {
                dialect: PdpDialect::Opa,
                args: serde_yaml::Value::String(source.to_owned()),
            };

            assert!(
                !call.references_metadata(),
                "non-reference text should not require metadata: {source}"
            );
        }
    }

    #[test]
    fn pdp_call_detects_metadata_in_nested_and_tagged_yaml() {
        let call = PdpCall {
            dialect: PdpDialect::Opa,
            args: serde_yaml::from_str(
                r#"
query:
  nested:
    - !expression 'input["metadata"].account'
"#,
            )
            .unwrap(),
        };

        assert!(call.references_metadata());
    }

    #[test]
    fn rooted_metadata_scanning_distinguishes_policy_namespaces() {
        assert!(source_references_metadata_under(
            "input.metadata.account.active",
            "input"
        ));
        assert!(source_references_metadata_under(
            "input [ `metadata` ].account.active",
            "input"
        ));
        assert!(source_references_metadata_under(
            "context.metadata_provenance.account.source",
            "context"
        ));
        assert!(source_references_metadata_under(
            "context['metadata_provenance'].account.source",
            "context"
        ));
        assert!(!source_references_metadata_under(
            "data.metadata.account.active",
            "input"
        ));
        assert!(!source_references_metadata_under(
            "input.metadata_value",
            "input"
        ));
    }

    /// Records the bag it was handed and overrides nothing but `evaluate`.
    #[derive(Default)]
    struct BagOnly {
        seen: std::sync::Mutex<Vec<Option<String>>>,
    }

    #[async_trait]
    impl PdpResolver for BagOnly {
        fn dialect(&self) -> PdpDialect {
            PdpDialect::Custom("bag-only".to_owned())
        }

        async fn evaluate(
            &self,
            _call: &PdpCall,
            bag: &crate::attributes::AttributeBag,
        ) -> Result<PdpDecision, PdpError> {
            self.seen
                .lock()
                .unwrap()
                .push(bag.get_string("subject.id").map(str::to_owned));
            Ok(PdpDecision {
                cacheable: true,
                decision: Decision::Allow,
                diagnostics: Vec::new(),
            })
        }
    }

    /// The default `evaluate_structured` hands the resolver the bag alone, so a
    /// resolver that never opted in cannot see structured input.
    #[tokio::test]
    async fn default_evaluate_structured_forwards_only_the_bag() {
        let resolver = BagOnly::default();
        let mut bag = crate::attributes::AttributeBag::new();
        bag.set("subject.id", "alice");
        let structured = crate::route::StructuredInput::new(
            Some(std::sync::Arc::new(serde_json::json!({"model": "m"}))),
            Some(std::sync::Arc::new(serde_json::json!({"a": 1}))),
        );
        let call = PdpCall {
            dialect: resolver.dialect(),
            args: serde_yaml::Value::Null,
        };
        let out = resolver
            .evaluate_structured(&call, &bag, &structured)
            .await
            .unwrap();
        assert_eq!(out.decision, Decision::Allow);
        assert_eq!(
            *resolver.seen.lock().unwrap(),
            vec![Some("alice".to_owned())]
        );
    }
}
