// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

// Phase orchestration: runs `args → pre_invocation → result → post_invocation` against a
// `CompiledRoute` and a mutable payload, returning a unified decision plus
// accumulated taints.
//
// This is the entry point praxis-policy-apl-runtime calls into. Each phase has its own
// evaluator (see `evaluator.rs`); this module's job is to drive them in
// the right order with the right transitions (apply field mutations, halt
// on deny, thread taints across phases).
//
// Phase semantics:
//   - args: walk field rules; Replace/Omit mutate `payload.args`; Deny halts
//   - policy: walk steps; Deny halts
//   - result: only runs if `payload.result.is_some()`; same as args
//   - post_invocation: walks steps; the spec leaves room for "observed only"
//     handling, but praxis-policy-apl-core surfaces the deny — the host (praxis-policy-apl-runtime) chooses
//     whether to enforce it
//
// Missing fields are skipped silently — a pipeline can't transform what
// isn't there. If a route needs to require presence, that's a policy-phase
// `require(exists(args.X))` rule.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use crate::attributes::AttributeBag;
use crate::evaluator::{
    Decision, FieldOutcome, PipelineEvaluation, evaluate_effects, evaluate_pipeline_at,
};
use crate::pipeline::{FieldRule, Stage, TaintEvent};
use crate::rules::CompiledRoute;
use crate::step::{
    DelegationInvoker, DispatchPhase, ElicitationInvoker, FieldLocation, FieldParent, PdpResolver,
    PluginInvoker,
};

/// Deepest structured input a PDP step accepts, the default recursion limit
/// `serde_json` applies when parsing. See [`StructuredInput::too_deep`].
pub const MAX_STRUCTURED_DEPTH: usize = 128;

/// Violation code for a PDP step refused because its structured input, or a
/// bag key split on its dots, nests deeper than [`MAX_STRUCTURED_DEPTH`].
pub const INPUT_TOO_DEEP_CODE: &str = "pdp.input_too_deep";

/// A bag key that splits into more than [`MAX_STRUCTURED_DEPTH`] names.
///
/// A PDP that nests the flat bag by its dots refuses such a key instead of
/// building one level per name, so a client-chosen name cannot exhaust the
/// stack. A PDP step then denies with [`INPUT_TOO_DEEP_CODE`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("an attribute key nests deeper than {MAX_STRUCTURED_DEPTH} levels")]
pub struct KeyTooDeep;

/// Violation code for an `args` field rule whose field the payload holds under
/// a dotted member name, such as `{"payment.amount": "0"}` for
/// `payment.amount`. The attribute bag reads that name as the nested field,
/// but the rule resolves fields through nested objects and cannot reach it, so
/// the route denies rather than skip the value.
pub const ARGS_DOTTED_FIELD_CODE: &str = "args.dotted_field_unreachable";

/// The `result` counterpart of [`ARGS_DOTTED_FIELD_CODE`]: `{"user.ssn": "x"}`
/// under a `user.ssn` rule.
pub const RESULT_DOTTED_FIELD_CODE: &str = "result.dotted_field_unreachable";

/// Violation code for a PDP step whose evaluation ran past its iteration or
/// time budget.
pub const EVALUATION_BUDGET_EXCEEDED_CODE: &str = "pdp.evaluation_budget_exceeded";

/// Violation code for a PDP step refused because its decision point already
/// runs as many evaluations as it allows at once.
pub const EVALUATION_CAPACITY_EXCEEDED_CODE: &str = "pdp.evaluation_capacity_exceeded";

/// Violation code for a PDP step that requires an absent request document.
pub const LLM_REQUEST_MISSING_CODE: &str = "pdp.llm_request_missing";

/// Structured JSON handed to PDPs beside the flat bag.
///
/// Entries are shared, so cloning only bumps reference counts. An absent
/// entry stays `None` and is never defaulted to an empty object. `Debug`
/// prints presence only, so logging a payload never dumps request JSON.
///
/// Depth is measured once, in [`StructuredInput::new`]. The fields are
/// private so the recorded result cannot go stale.
#[derive(Clone, Default)]
pub struct StructuredInput {
    llm_request: Option<Arc<serde_json::Value>>,
    args: Option<Arc<serde_json::Value>>,
    metadata: Option<Arc<serde_json::Value>>,
    cedar_metadata: Option<Arc<serde_json::Value>>,
    metadata_provenance: Option<Arc<serde_json::Value>>,
    too_deep: bool,
}

impl StructuredInput {
    /// Build the input and record whether either entry nests deeper than
    /// [`MAX_STRUCTURED_DEPTH`].
    pub fn new(
        llm_request: Option<Arc<serde_json::Value>>,
        args: Option<Arc<serde_json::Value>>,
    ) -> Self {
        let too_deep = [&llm_request, &args]
            .into_iter()
            .flatten()
            .any(|value| exceeds_depth(value, MAX_STRUCTURED_DEPTH));
        Self {
            llm_request,
            args,
            metadata: None,
            cedar_metadata: None,
            metadata_provenance: None,
            too_deep,
        }
    }

    /// Attach evaluator-ready acquired metadata derived directly from its
    /// immutable source records.
    #[must_use]
    pub fn with_metadata(
        mut self,
        metadata: Arc<serde_json::Value>,
        cedar_metadata: Arc<serde_json::Value>,
        metadata_provenance: Arc<serde_json::Value>,
    ) -> Self {
        self.metadata = Some(metadata);
        self.cedar_metadata = Some(cedar_metadata);
        self.metadata_provenance = Some(metadata_provenance);
        self
    }

    /// Replace metadata after a `fetch(...)` step publishes a new record.
    pub fn set_metadata(
        &mut self,
        metadata: Arc<serde_json::Value>,
        cedar_metadata: Arc<serde_json::Value>,
        metadata_provenance: Arc<serde_json::Value>,
    ) {
        self.metadata = Some(metadata);
        self.cedar_metadata = Some(cedar_metadata);
        self.metadata_provenance = Some(metadata_provenance);
    }

    /// The host-parsed LLM request body, when the route handler can read it.
    pub fn llm_request(&self) -> Option<&Arc<serde_json::Value>> {
        self.llm_request.as_ref()
    }

    /// Tool-call arguments as they were before any `args:` pipeline ran.
    pub fn args(&self) -> Option<&Arc<serde_json::Value>> {
        self.args.as_ref()
    }

    /// Lossless CEL/OPA metadata, including reserved provenance siblings.
    pub fn metadata(&self) -> Option<&Arc<serde_json::Value>> {
        self.metadata.as_ref()
    }

    /// Cedar-safe value records before Cedar's value-model conversion.
    pub fn cedar_metadata(&self) -> Option<&Arc<serde_json::Value>> {
        self.cedar_metadata.as_ref()
    }

    /// Identifier-safe Cedar provenance records.
    pub fn metadata_provenance(&self) -> Option<&Arc<serde_json::Value>> {
        self.metadata_provenance.as_ref()
    }

    /// A copy holding only the chosen entries. The depth result carries over
    /// unchanged, so dropping an entry never clears a refusal.
    #[must_use]
    pub fn retain(&self, keep_llm_request: bool, keep_args: bool) -> Self {
        Self {
            llm_request: self.llm_request.clone().filter(|_| keep_llm_request),
            args: self.args.clone().filter(|_| keep_args),
            metadata: self.metadata.clone(),
            cedar_metadata: self.cedar_metadata.clone(),
            metadata_provenance: self.metadata_provenance.clone(),
            too_deep: self.too_deep,
        }
    }

    /// Keep or drop every acquired-metadata projection as one namespace.
    ///
    /// The three values are derived from the same immutable facts and must
    /// never be retained independently.
    #[must_use]
    pub fn retain_metadata(mut self, keep: bool) -> Self {
        if !keep {
            self.metadata = None;
            self.cedar_metadata = None;
            self.metadata_provenance = None;
        }
        self
    }

    /// Whether either entry is deeper than [`MAX_STRUCTURED_DEPTH`].
    ///
    /// Depth is one more than the number of arrays and objects on the
    /// deepest path: a scalar is depth 1, and `[]`, `{}`, `[1]` and
    /// `{"a": 1}` are all depth 2. A PDP step on such input denies with
    /// [`INPUT_TOO_DEEP_CODE`] and its engine never runs.
    pub fn too_deep(&self) -> bool {
        self.too_deep
    }
}

/// Whether `value` is deeper than `limit`, per [`StructuredInput::too_deep`].
/// Walks with an explicit stack and stops at the first level past `limit`.
fn exceeds_depth(value: &serde_json::Value, limit: usize) -> bool {
    use serde_json::Value;
    // Each entry is a value and the depth of its children.
    let mut stack = vec![(value, 2_usize)];
    while let Some((node, child_depth)) = stack.pop() {
        let next = child_depth + 1;
        match node {
            Value::Array(_) | Value::Object(_) if child_depth > limit => return true,
            Value::Array(items) => stack.extend(items.iter().map(|child| (child, next))),
            Value::Object(map) => stack.extend(map.values().map(|child| (child, next))),
            _ => {},
        }
    }
    false
}

impl std::fmt::Debug for StructuredInput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StructuredInput")
            .field("llm_request", &self.llm_request.as_ref().map(|_| "<set>"))
            .field("args", &self.args.as_ref().map(|_| "<set>"))
            .field("metadata", &self.metadata.as_ref().map(|_| "<set>"))
            .field("too_deep", &self.too_deep)
            .finish()
    }
}

/// Which payload side a field operation may change.
///
/// Unset means the hook phase decides: arguments on pre, the result on post.
/// A selected content part sets this so an argument field can still run while
/// the hook itself is post, as with a tool call inside a model response.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FieldSide {
    /// `args` and `args.*`.
    Args,
    /// `result` and `result.*`.
    Result,
}

/// Mutable payload for a route invocation. `args` is the request arguments
/// object; `result` is the response object (`None` on the inbound path,
/// `Some` once the tool/resource has produced a value).
#[derive(Debug, Clone)]
pub struct RoutePayload {
    /// The call arguments.
    pub args: serde_json::Value,
    /// The response, once the call has been made.
    pub result: Option<serde_json::Value>,
    /// Structured JSON passed to PDPs through
    /// [`PdpResolver::evaluate_structured`]. Pipelines never rewrite it.
    pub structured: StructuredInput,
    /// When set, field operations use this side instead of the hook phase.
    ///
    /// `None` keeps today's phase gate. Routes that do not select a content
    /// part leave it unset.
    pub field_side: Option<FieldSide>,
}

impl RoutePayload {
    /// A pre-call payload carrying only arguments.
    pub fn new(args: serde_json::Value) -> Self {
        Self {
            args,
            result: None,
            structured: StructuredInput::default(),
            field_side: None,
        }
    }

    /// A post-call payload carrying both arguments and response.
    pub fn with_result(args: serde_json::Value, result: serde_json::Value) -> Self {
        Self {
            args,
            result: Some(result),
            structured: StructuredInput::default(),
            field_side: None,
        }
    }

    /// Attach the structured input PDPs receive.
    #[must_use]
    pub fn with_structured(mut self, structured: StructuredInput) -> Self {
        self.structured = structured;
        self
    }

    /// The payload a struct literal used to build from `args`, `result`, and `structured`.
    ///
    /// `field_side` stays unset, so the hook phase still chooses the side.
    /// A match entry sets that side on the payload it builds for one part.
    #[must_use]
    pub fn from_parts(
        args: serde_json::Value,
        result: Option<serde_json::Value>,
        structured: StructuredInput,
    ) -> Self {
        Self {
            args,
            result,
            structured,
            field_side: None,
        }
    }
}

/// Full outcome of running all four phases for a route.
///
/// `#[non_exhaustive]`: this outcome type keeps gaining fields as the engine
/// grows (taints, constraints, pending elicitations, …), so it is sealed
/// against external struct-literal construction — hosts read it, they don't
/// build it. New fields can be added without breaking downstream readers.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct RouteDecision {
    /// The verdict for the phase.
    pub decision: Decision,
    /// Taints accumulated from any phase. Empty unless a pipeline emitted them.
    pub taints: Vec<TaintEvent>,
    /// Backend candidate constraints emitted by `restrict` effects in any
    /// phase. Empty unless a `restrict` fired. The host bridge (praxis-policy-apl-runtime)
    /// folds these into a `CandidateConstraintExtension` it serializes to
    /// the router.
    pub constraints: Vec<crate::constraint::CandidateConstraint>,
    /// True if any args field was rewritten or omitted.
    pub args_modified: bool,
    /// True if any result field was rewritten or omitted.
    pub result_modified: bool,
    /// Set when a phase suspended on an unresolved elicitation. `Some`
    /// means the host must emit JSON-RPC `-32120` (retry) and **not**
    /// forward — `decision` is `Allow` in that case. The host forwards
    /// only when `decision` is `Allow` AND `pending.is_none()`. See
    /// [`crate::step::PendingElicitation`].
    pub pending: Option<crate::step::PendingElicitation>,
}

/// Refuse a match entry this path does not run.
///
/// `evaluate_pre` and `evaluate_post` read the route-level lists. A deny or a
/// field rule stored on a match entry would otherwise compile and then allow,
/// leaving the value unchanged. A field block the declared kind never runs is
/// refused on both paths. A block that belongs only to the other phase stays
/// on that path.
fn refuse_unenforced_match(
    route: &CompiledRoute,
    effects: impl Fn(&crate::MatchEntry) -> bool,
) -> Option<RouteDecision> {
    let entry = route.matches.iter().find(|entry| effects(entry))?;
    Some(RouteDecision {
        decision: Decision::Deny {
            reason: Some("a match entry is not evaluated on this path".to_owned()),
            rule_source: entry.source.clone(),
        },
        taints: Vec::new(),
        constraints: Vec::new(),
        args_modified: false,
        result_modified: false,
        pending: None,
    })
}

impl RouteDecision {
    /// A decision whose field writes are already in the message.
    ///
    /// `args_modified` and `result_modified` stay false so the host does not
    /// apply the same writes again.
    #[must_use]
    pub fn applied(
        decision: Decision,
        taints: Vec<TaintEvent>,
        constraints: Vec<crate::constraint::CandidateConstraint>,
        pending: Option<crate::step::PendingElicitation>,
    ) -> Self {
        Self {
            decision,
            taints,
            constraints,
            args_modified: false,
            result_modified: false,
            pending,
        }
    }
}

/// Outcome of one field-rule list.
///
/// `modified` means a field was rewritten or omitted. `deny` halts the
/// caller; `taints` keeps what fired before that halt.
#[derive(Debug, Default)]
pub struct FieldRulesOutcome {
    /// Taints emitted while the rules ran.
    pub taints: Vec<TaintEvent>,
    /// Whether a rule rewrote or omitted a field.
    pub modified: bool,
    /// Set when a rule denies. Pending match writes are discarded on denial.
    pub deny: Option<Decision>,
}

fn checked_rule_paths(
    root: &serde_json::Value,
    rule: &FieldRule,
    side: &str,
) -> Result<Vec<Vec<String>>, Decision> {
    field_rule_paths(root, &rule.field, &rule.pipeline.stages).map_err(|refusal| Decision::Deny {
        reason: Some(refusal.reason(side, &rule.field)),
        rule_source: refusal.code(side, &rule.source),
    })
}

async fn evaluate_field_at(
    root: &serde_json::Value,
    rule: &FieldRule,
    path: &[String],
    bag: &AttributeBag,
    plugins: &Arc<dyn PluginInvoker>,
    phase: DispatchPhase,
) -> Option<(PipelineEvaluation, Vec<FieldParent>)> {
    let current = get_concrete(root, path)?;
    let parents = field_parents(root, path).unwrap_or_default();
    let eval = evaluate_pipeline_at(
        &rule.pipeline,
        current,
        bag,
        plugins,
        &rule.field,
        phase,
        FieldLocation {
            path,
            parents: &parents,
        },
    )
    .await;
    Some((eval, parents))
}

/// Evaluate one match entry against a stable projection of the selected part.
///
/// A parent omission must not hide a nested validator. Only a plugin can
/// introduce a new object or array. Its descendants must pass the same
/// rules before authorization, including fields absent in the original.
pub async fn evaluate_match_field_rules(
    rules: &[FieldRule],
    root: &mut serde_json::Value,
    bag: &AttributeBag,
    plugins: &Arc<dyn PluginInvoker>,
    phase: DispatchPhase,
    side: FieldSide,
) -> FieldRulesOutcome {
    let mut outcome = FieldRulesOutcome::default();
    let side_name = match side {
        FieldSide::Args => "args",
        FieldSide::Result => "result",
    };
    let mut ordered: Vec<_> = rules.iter().collect();
    ordered.sort_by(|a, b| a.field.cmp(&b.field));
    let mut replacements = BTreeSet::<Vec<String>>::new();
    let mut omissions = Vec::new();

    loop {
        let mut writes = BTreeMap::new();
        for rule in &ordered {
            let paths = match checked_rule_paths(root, rule, side_name) {
                Ok(paths) => paths,
                Err(deny) => {
                    outcome.deny = Some(deny);
                    return outcome;
                },
            };
            for path in paths {
                // Each subsequent pass is strictly deeper than its parent.
                if !replacements.is_empty()
                    && !(0..path.len()).any(|len| {
                        path.get(..len)
                            .is_some_and(|prefix| replacements.contains(prefix))
                    })
                {
                    continue;
                }
                let Some((eval, _)) =
                    evaluate_field_at(root, rule, &path, bag, plugins, phase).await
                else {
                    continue;
                };
                outcome.taints.extend(eval.taints);
                match eval.outcome {
                    FieldOutcome::Pass => {},
                    FieldOutcome::Replace(value) => {
                        // An omission also covers aliases of the same concrete path.
                        writes.entry(path).or_insert(Some(value));
                    },
                    FieldOutcome::Omit => {
                        writes.insert(path, None);
                    },
                    FieldOutcome::Deny { reason, .. } => {
                        outcome.deny = Some(Decision::Deny {
                            reason: Some(reason),
                            rule_source: rule.source.clone(),
                        });
                        return outcome;
                    },
                }
            }
        }

        replacements.clear();
        // The map visits a parent before its descendants. Discard stale
        // descendant writes and keep array indexes stable until all passes end.
        let mut parent: Option<Vec<String>> = None;
        for (path, value) in writes {
            if parent
                .as_ref()
                .is_some_and(|prefix| path.starts_with(prefix))
            {
                continue;
            }
            let Some(value) = value else {
                parent = Some(path.clone());
                omissions.push(path);
                continue;
            };
            if get_concrete(root, &path) != Some(&value) {
                if value.is_object() || value.is_array() {
                    replacements.insert(path.clone());
                }
                parent = Some(path.clone());
            }
            let parents = field_parents(root, &path).unwrap_or_default();
            if set_concrete(root, &path, value) {
                plugins
                    .record_field_write(&path, phase, get_concrete(root, &path), &parents)
                    .await;
                outcome.modified = true;
            }
        }
        if replacements.is_empty() {
            break;
        }
    }
    outcome.modified |= apply_omissions(root, &mut omissions, plugins, phase).await;
    outcome
}

/// Run a field-rule list against one JSON value.
///
/// `phase` is the hook phase stored with each write. `side_name` is `args`
/// or `result` and identifies the field in refusal diagnostics.
///
/// Missing fields are skipped. A deny applies omissions recorded so far and
/// returns them in [`FieldRulesOutcome::deny`].
pub async fn evaluate_field_rules(
    rules: &[FieldRule],
    root: &mut serde_json::Value,
    bag: &mut AttributeBag,
    plugins: &Arc<dyn PluginInvoker>,
    phase: DispatchPhase,
    side_name: &str,
) -> FieldRulesOutcome {
    let mut taints = Vec::new();
    let mut modified = false;
    for rule in rules {
        let paths = match checked_rule_paths(root, rule, side_name) {
            Ok(paths) => paths,
            Err(deny) => {
                return FieldRulesOutcome {
                    taints,
                    modified,
                    deny: Some(deny),
                };
            },
        };
        let mut omissions = Vec::new();
        for path in paths {
            let Some((eval, parents)) =
                evaluate_field_at(root, rule, &path, bag, plugins, phase).await
            else {
                continue;
            };
            taints.extend(eval.taints);
            match eval.outcome {
                FieldOutcome::Pass => {},
                FieldOutcome::Replace(new_val) => {
                    if set_concrete(root, &path, new_val) {
                        plugins
                            .record_field_write(&path, phase, get_concrete(root, &path), &parents)
                            .await;
                        modified = true;
                    }
                },
                FieldOutcome::Omit => {
                    modified |= omit_field(root, path, &mut omissions, plugins, phase).await;
                },
                FieldOutcome::Deny { reason, .. } => {
                    modified |= apply_omissions(root, &mut omissions, plugins, phase).await;
                    return FieldRulesOutcome {
                        taints,
                        modified,
                        deny: Some(Decision::Deny {
                            reason: Some(reason),
                            rule_source: rule.source.clone(),
                        }),
                    };
                },
            }
        }
        modified |= apply_omissions(root, &mut omissions, plugins, phase).await;
    }
    FieldRulesOutcome {
        taints,
        modified,
        deny: None,
    }
}

/// Run the **pre-invocation** phases: `args` then `pre_invocation`. Used by
/// orchestrators bound to a pre-invocation hook — by the time
/// post-invoke fires, the tool has produced a response, so result/
/// `post_invocation` belong to [`evaluate_post`].
///
/// On a phase Deny, halts and returns immediately. `args_modified` is
/// set if any args field was rewritten or omitted; `result_modified` is
/// always `false` (post hasn't run). Taints emitted during args/policy
/// land in the returned `taints` vec — survive even on a Deny so audit
/// sees what fired before the halt. A match entry with rules for this phase
/// is refused: this function does not evaluate it.
pub async fn evaluate_pre(
    route: &CompiledRoute,
    bag: &mut AttributeBag,
    payload: &mut RoutePayload,
    pdp: &Arc<dyn PdpResolver>,
    plugins: &Arc<dyn PluginInvoker>,
    delegations: &Arc<dyn DelegationInvoker>,
    elicitations: &Arc<dyn ElicitationInvoker>,
) -> RouteDecision {
    if let Some(refused) = refuse_unenforced_match(route, |entry| {
        !entry.pre_invocation.is_empty()
            || entry.runs_args_on_pre()
            || entry.runs_result_on_pre()
            || entry.unrunnable_field_block().is_some()
    }) {
        return refused;
    }
    let fields = evaluate_field_rules(
        &route.args,
        &mut payload.args,
        bag,
        plugins,
        DispatchPhase::Pre,
        "args",
    )
    .await;
    if let Some(decision) = fields.deny {
        return RouteDecision {
            decision,
            taints: fields.taints,
            // `restrict` only fires in the policy phase (below);
            // an args-pipeline deny short-circuits before it.
            constraints: Vec::new(),
            args_modified: fields.modified,
            result_modified: false,
            pending: None,
        };
    }
    let mut taints = fields.taints;
    let mut args_modified = fields.modified;

    let policy_eval = evaluate_effects(
        &route.pre_invocation,
        bag,
        pdp,
        plugins,
        delegations,
        elicitations,
        DispatchPhase::Pre,
        payload,
    )
    .await;
    // FieldOps inside `do:` may have rewritten args during policy —
    // surface that to the host the same way as an `args:` pipeline.
    args_modified |= policy_eval.args_modified;
    taints.extend(policy_eval.taints);
    RouteDecision {
        decision: policy_eval.decision,
        taints,
        constraints: policy_eval.constraints,
        args_modified,
        result_modified: false,
        pending: policy_eval.pending,
    }
}

/// Run the **post-invocation** phases: `result` (if a response payload
/// is present) then `post_invocation`. Used by orchestrators bound to a
/// post-invocation hook.
///
/// On a phase Deny, halts. `result_modified` is set if any result field
/// was rewritten or omitted; `args_modified` is always `false` (this
/// function doesn't touch args). A match entry with rules for this phase is
/// refused: this function does not evaluate it.
pub async fn evaluate_post(
    route: &CompiledRoute,
    bag: &mut AttributeBag,
    payload: &mut RoutePayload,
    pdp: &Arc<dyn PdpResolver>,
    plugins: &Arc<dyn PluginInvoker>,
    delegations: &Arc<dyn DelegationInvoker>,
    elicitations: &Arc<dyn ElicitationInvoker>,
) -> RouteDecision {
    if let Some(refused) = refuse_unenforced_match(route, |entry| {
        !entry.post_invocation.is_empty()
            || entry.runs_args_on_post()
            || entry.runs_result_on_post()
            || entry.unrunnable_field_block().is_some()
    }) {
        return refused;
    }
    let mut taints: Vec<TaintEvent> = Vec::new();
    let mut result_modified = false;

    if let Some(result) = payload.result.as_mut() {
        let fields = evaluate_field_rules(
            &route.result,
            result,
            bag,
            plugins,
            DispatchPhase::Post,
            "result",
        )
        .await;
        taints = fields.taints;
        result_modified = fields.modified;
        if let Some(decision) = fields.deny {
            return RouteDecision {
                decision,
                taints,
                // `restrict` fires in post_invocation (below); a
                // result-pipeline deny short-circuits before it.
                constraints: Vec::new(),
                args_modified: false,
                result_modified,
                pending: None,
            };
        }
    }

    let post_eval = evaluate_effects(
        &route.post_invocation,
        bag,
        pdp,
        plugins,
        delegations,
        elicitations,
        DispatchPhase::Post,
        payload,
    )
    .await;
    // Same reason as the policy phase: a `do:`-embedded FieldOp may
    // have rewritten result fields during post_invocation.
    result_modified |= post_eval.result_modified;
    taints.extend(post_eval.taints);

    RouteDecision {
        decision: post_eval.decision,
        taints,
        constraints: post_eval.constraints,
        args_modified: false,
        result_modified,
        pending: post_eval.pending,
    }
}

/// Run all four phases against `payload`, mutating it in place.
/// Convenience wrapper for callers that don't need the pre/post split
/// (tests, single-hook hosts). Calls [`evaluate_pre`] then [`evaluate_post`],
/// skipping post entirely on a pre-side Deny. Taints from both halves
/// concatenate; `args_modified` and `result_modified` carry their
/// respective flags independently.
///
/// Orchestrators that need to fire on distinct pre/post hooks should
/// call [`evaluate_pre`] and [`evaluate_post`] separately so the post
/// half sees the payload after the tool has produced its response.
pub async fn evaluate_route(
    route: &CompiledRoute,
    bag: &mut AttributeBag,
    payload: &mut RoutePayload,
    pdp: &Arc<dyn PdpResolver>,
    plugins: &Arc<dyn PluginInvoker>,
    delegations: &Arc<dyn DelegationInvoker>,
    elicitations: &Arc<dyn ElicitationInvoker>,
) -> RouteDecision {
    let pre = evaluate_pre(route, bag, payload, pdp, plugins, delegations, elicitations).await;
    // Halt before the tool call on a pre-side Deny OR a pending
    // elicitation. Pending means the inbound phase suspended awaiting a
    // human — the tool must not run, so `post` (which processes the tool's
    // response) is skipped and the host emits `-32120` from `pre.pending`.
    if matches!(pre.decision, Decision::Deny { .. }) || pre.pending.is_some() {
        return pre;
    }
    let post = evaluate_post(route, bag, payload, pdp, plugins, delegations, elicitations).await;
    let mut taints = pre.taints;
    taints.extend(post.taints);
    let mut constraints = pre.constraints;
    constraints.extend(post.constraints);
    RouteDecision {
        decision: post.decision,
        taints,
        constraints,
        args_modified: pre.args_modified,
        result_modified: post.result_modified,
        pending: post.pending,
    }
}

/// Maximum traversal depth, counting path segments and implicit array fan-out.
const MAX_FANOUT_DEPTH: usize = 128;

/// Maximum number of concrete leaf paths one field rule may fan out into
/// before failing closed.
const MAX_EXPANDED_PATHS: usize = 100_000;

/// Bound recursive redaction even when no path matches and nothing is emitted.
const MAX_REDACTION_WALK_STATES: usize = 100_000;

/// Resolve one path segment against a value. Object segments index by key; a
/// numeric segment indexes into an array, so a path produced by
/// [`expand_field_paths`] resolves.
fn segment_get<'a>(value: &'a serde_json::Value, seg: &str) -> Option<&'a serde_json::Value> {
    match value {
        serde_json::Value::Object(_) => value.get(seg),
        serde_json::Value::Array(items) => seg.parse::<usize>().ok().and_then(|i| items.get(i)),
        _ => None,
    }
}

/// Expand a dotted field path into the concrete paths it names once arrays
/// along the way are accounted for.
///
/// Intermediate arrays fan out into indexed paths; missing leaves are skipped.
/// A terminal array remains one path so whole-value operations still apply.
/// Returns `None` when depth or leaf-count bounds are exceeded, allowing callers
/// to fail closed rather than apply a partial transformation.
pub(crate) fn expand_field_paths(root: &serde_json::Value, path: &str) -> Option<Vec<String>> {
    fn join(prefix: &str, seg: &str) -> String {
        if prefix.is_empty() {
            seg.to_owned()
        } else {
            format!("{prefix}.{seg}")
        }
    }

    fn walk(
        value: &serde_json::Value,
        segs: &[&str],
        prefix: &str,
        depth: usize,
        out: &mut Vec<String>,
    ) -> bool {
        if depth > MAX_FANOUT_DEPTH || out.len() > MAX_EXPANDED_PATHS {
            return false;
        }
        let Some((seg, rest)) = segs.split_first() else {
            out.push(prefix.to_owned());
            return true;
        };
        if let serde_json::Value::Array(items) = value {
            if let Ok(idx) = seg.parse::<usize>() {
                if let Some(child) = items.get(idx) {
                    return walk(child, rest, &join(prefix, &idx.to_string()), depth + 1, out);
                }
            } else {
                // Apply an unnamed intermediate array to every element.
                for (i, item) in items.iter().enumerate() {
                    if !walk(item, segs, &join(prefix, &i.to_string()), depth + 1, out) {
                        return false;
                    }
                }
            }
            return true;
        }
        let Some(child) = segment_get(value, seg) else {
            return true; // missing segment on this branch, so emit no path
        };
        walk(child, rest, &join(prefix, seg), depth + 1, out)
    }

    let segs: Vec<&str> = path.split('.').collect();
    let mut out = Vec::new();
    walk(root, &segs, "", 0, &mut out).then_some(out)
}

/// Keep array indexes stable while retaining immediate object-key omissions.
pub(crate) async fn omit_field(
    root: &mut serde_json::Value,
    path: Vec<String>,
    omissions: &mut Vec<Vec<String>>,
    plugins: &Arc<dyn PluginInvoker>,
    phase: DispatchPhase,
) -> bool {
    let parents = field_parents(root, &path).unwrap_or_default();
    if matches!(parents.last(), Some(FieldParent::Array { .. })) {
        omissions.push(path);
        return false;
    }
    if remove_concrete(root, &path) {
        plugins
            .record_field_write(&path, phase, None, &parents)
            .await;
        return true;
    }
    false
}

/// Apply omissions after a field rule has evaluated every selected value.
pub(crate) async fn apply_omissions(
    root: &mut serde_json::Value,
    paths: &mut Vec<Vec<String>>,
    plugins: &Arc<dyn PluginInvoker>,
    phase: DispatchPhase,
) -> bool {
    paths.sort_by(|left, right| {
        for (left, right) in left.iter().zip(right) {
            let order = match (left.parse::<usize>(), right.parse::<usize>()) {
                (Ok(left_index), Ok(right_index)) => {
                    right_index.cmp(&left_index).then_with(|| right.cmp(left))
                },
                (Ok(_), Err(_)) => std::cmp::Ordering::Less,
                (Err(_), Ok(_)) => std::cmp::Ordering::Greater,
                (Err(_), Err(_)) => right.cmp(left),
            };
            if !order.is_eq() {
                return order;
            }
        }
        right.len().cmp(&left.len())
    });
    let mut modified = false;
    for path in paths.drain(..) {
        let parents = field_parents(root, &path).unwrap_or_default();
        if remove_concrete(root, &path) {
            plugins
                .record_field_write(&path, phase, None, &parents)
                .await;
            modified = true;
        }
    }
    modified
}

/// Redaction matches JSON keys without case sensitivity. `**` is an optional
/// recursive segment that visits descendants at any depth.
pub(crate) fn expand_for_pipeline(
    root: &serde_json::Value,
    path: &str,
    stages: &[Stage],
) -> Option<Vec<Vec<String>>> {
    if !stages
        .iter()
        .any(|stage| matches!(stage, Stage::Redact { .. }))
    {
        return expand_field_paths(root, path).map(|paths| {
            paths
                .into_iter()
                .map(|path| path.split('.').map(str::to_owned).collect())
                .collect()
        });
    }
    fn descend(
        value: &serde_json::Value,
        segs: &[&str],
        segment: &str,
        prefix: &mut Vec<String>,
        depth: usize,
        budget: &mut usize,
        out: &mut Vec<Vec<String>>,
    ) -> bool {
        prefix.push(segment.to_owned());
        let ok = walk(value, segs, prefix, depth + 1, budget, out);
        prefix.pop();
        ok
    }
    fn walk(
        value: &serde_json::Value,
        segs: &[&str],
        prefix: &mut Vec<String>,
        depth: usize,
        budget: &mut usize,
        out: &mut Vec<Vec<String>>,
    ) -> bool {
        if depth > MAX_FANOUT_DEPTH || *budget == 0 || out.len() > MAX_EXPANDED_PATHS {
            return false;
        }
        *budget -= 1;
        let Some((seg, rest)) = segs.split_first() else {
            if out.len() == MAX_EXPANDED_PATHS {
                return false;
            }
            out.push(prefix.clone());
            return true;
        };
        if *seg == "**" {
            if !walk(value, rest, prefix, depth + 1, budget, out) {
                return false;
            }
            match value {
                serde_json::Value::Object(map) => {
                    for (key, child) in map {
                        if !descend(child, segs, key, prefix, depth, budget, out) {
                            return false;
                        }
                    }
                },
                serde_json::Value::Array(items) => {
                    for (index, child) in items.iter().enumerate() {
                        if !descend(child, segs, &index.to_string(), prefix, depth, budget, out) {
                            return false;
                        }
                    }
                },
                _ => {},
            }
            return true;
        }
        match value {
            serde_json::Value::Object(map) => {
                for (key, child) in map {
                    if key.to_lowercase() == seg.to_lowercase()
                        && !descend(child, rest, key, prefix, depth, budget, out)
                    {
                        return false;
                    }
                }
            },
            serde_json::Value::Array(items) => {
                if let Ok(index) = seg.parse::<usize>() {
                    if let Some(child) = items.get(index)
                        && !descend(child, rest, &index.to_string(), prefix, depth, budget, out)
                    {
                        return false;
                    }
                } else {
                    for (index, child) in items.iter().enumerate() {
                        if !descend(child, segs, &index.to_string(), prefix, depth, budget, out) {
                            return false;
                        }
                    }
                }
            },
            _ => {},
        }
        true
    }
    let segs: Vec<&str> = path.split('.').collect();
    let mut paths = Vec::new();
    let mut budget = if segs.contains(&"**") {
        MAX_REDACTION_WALK_STATES
    } else {
        usize::MAX
    };
    if !walk(root, &segs, &mut Vec::new(), 0, &mut budget, &mut paths) {
        return None;
    }
    paths.sort();
    paths.dedup();
    Some(paths)
}

/// Why a field rule cannot run over a payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FieldPathRefusal {
    /// The field fans out past the depth or path bounds.
    TooMany,
    /// A value the field names is held under a dotted member name the rule
    /// cannot reach.
    DottedMember,
}

impl FieldPathRefusal {
    /// The deny reason for a rule on `field` of `side` (`args` or `result`).
    pub(crate) fn reason(self, side: &str, field: &str) -> String {
        match self {
            Self::TooMany => {
                format!("{side} field `{field}` expands to too many elements to redact safely")
            },
            Self::DottedMember => format!(
                "{side} field `{field}` is held under a dotted member name the field rule cannot \
                 reach"
            ),
        }
    }

    /// The deny code for `side`: the rule's own `source` for fan-out, a fixed
    /// code for a dotted member.
    pub(crate) fn code(self, side: &str, source: &str) -> String {
        match (self, side) {
            (Self::TooMany, _) => source.to_owned(),
            (Self::DottedMember, "args") => ARGS_DOTTED_FIELD_CODE.to_owned(),
            (Self::DottedMember, _) => RESULT_DOTTED_FIELD_CODE.to_owned(),
        }
    }
}

/// The concrete paths a field rule runs over, as [`expand_for_pipeline`] finds
/// them.
///
/// The attribute bag reads a member name with dots as nested names, so
/// `{"user.ssn": "x"}` holds `user.ssn` for `exists(result.user.ssn)`, while
/// the rule resolves paths through nested objects and would skip it. A value
/// some dotted spelling of `path` reaches, and the paths do not, refuses the
/// rule with [`FieldPathRefusal::DottedMember`]. Arrays and `**` are read as
/// the expansion reads them. A dotted name `path` does not spell, such as
/// `report.pdf`, is left alone.
pub(crate) fn field_rule_paths(
    root: &serde_json::Value,
    path: &str,
    stages: &[Stage],
) -> Result<Vec<Vec<String>>, FieldPathRefusal> {
    let paths = expand_for_pipeline(root, path, stages).ok_or(FieldPathRefusal::TooMany)?;
    let reached = paths
        .iter()
        .filter_map(|concrete| get_concrete(root, concrete))
        .map(std::ptr::from_ref)
        .collect();
    let redact = stages
        .iter()
        .any(|stage| matches!(stage, Stage::Redact { .. }));
    let segs: Vec<String> = path
        .split('.')
        .map(|seg| {
            if redact {
                seg.to_lowercase()
            } else {
                seg.to_owned()
            }
        })
        .collect();
    let mut walk = DottedWalk {
        redact,
        reached: &reached,
        budget: if redact && segs.iter().any(|seg| seg == "**") {
            MAX_REDACTION_WALK_STATES
        } else {
            usize::MAX
        },
    };
    match walk.unreached(Spelled::Value(root), &segs, false, 0) {
        None => Err(FieldPathRefusal::TooMany),
        Some(true) => Err(FieldPathRefusal::DottedMember),
        Some(false) => Ok(paths),
    }
}

/// A value, or the names of a dotted member still to read before its value.
#[derive(Clone, Copy)]
enum Spelled<'a> {
    Value(&'a serde_json::Value),
    Dotted {
        rest: &'a str,
        value: &'a serde_json::Value,
    },
}

/// The walk of [`field_rule_paths`] over the spellings the bag reads.
struct DottedWalk<'a> {
    redact: bool,
    reached: &'a std::collections::HashSet<*const serde_json::Value>,
    budget: usize,
}

impl<'a> DottedWalk<'a> {
    /// Whether `segs` from `node` reaches, through a dotted name, a value the
    /// expanded paths do not. `None` past the expansion's bounds.
    fn unreached(
        &mut self,
        node: Spelled<'a>,
        segs: &[String],
        dotted: bool,
        depth: usize,
    ) -> Option<bool> {
        if depth > MAX_FANOUT_DEPTH || self.budget == 0 {
            return None;
        }
        self.budget -= 1;
        let Some((seg, rest)) = segs.split_first() else {
            // A path that ends inside a dotted name, `user` over `user.ssn`,
            // names no value the bag holds.
            return Some(match node {
                Spelled::Value(value) => {
                    dotted && !self.reached.contains(&std::ptr::from_ref(value))
                },
                Spelled::Dotted { .. } => false,
            });
        };
        let recursive = self.redact && seg == "**";
        if recursive && self.unreached(node, rest, dotted, depth + 1)? {
            return Some(true);
        }
        if let Spelled::Value(serde_json::Value::Array(items)) = node {
            if !recursive && let Ok(index) = seg.parse::<usize>() {
                return match items.get(index) {
                    Some(item) => self.unreached(Spelled::Value(item), rest, dotted, depth + 1),
                    None => Some(false),
                };
            }
            for item in items {
                if self.unreached(Spelled::Value(item), segs, dotted, depth + 1)? {
                    return Some(true);
                }
            }
            return Some(false);
        }
        let next = if recursive { segs } else { rest };
        for (name, child, through_dot) in self.children(node, recursive) {
            let named = recursive
                || if self.redact {
                    name.to_lowercase() == *seg
                } else {
                    name == seg
                };
            if named && self.unreached(child, next, dotted || through_dot, depth + 1)? {
                return Some(true);
            }
        }
        Some(false)
    }

    /// The named children of an object or a dotted name, each with whether it
    /// is read through a dot. A dotted member is its first name; `whole_keys`
    /// also lists it whole, as `**` descends.
    fn children(&self, node: Spelled<'a>, whole_keys: bool) -> Vec<(&'a str, Spelled<'a>, bool)> {
        match node {
            Spelled::Value(serde_json::Value::Object(map)) => {
                let mut out = Vec::new();
                for (key, value) in map {
                    match key.split_once('.') {
                        Some((head, rest)) => {
                            out.push((head, Spelled::Dotted { rest, value }, true));
                            if whole_keys {
                                out.push((key.as_str(), Spelled::Value(value), false));
                            }
                        },
                        None => out.push((key.as_str(), Spelled::Value(value), false)),
                    }
                }
                out
            },
            Spelled::Dotted { rest, value } => match rest.split_once('.') {
                Some((head, more)) => vec![(head, Spelled::Dotted { rest: more, value }, true)],
                None => vec![(rest, Spelled::Value(value), true)],
            },
            Spelled::Value(_) => Vec::new(),
        }
    }
}

/// Descend to the parent value of a dotted path, following object keys and
/// numeric array indices. Returns `None` if any parent segment is missing or
/// crosses a scalar. Shared by `set_dotted` / `remove_dotted` so both write
/// through arrays the same way `get_dotted` reads through them.
fn parent_mut<'a, S: AsRef<str>>(
    root: &'a mut serde_json::Value,
    parents: &[S],
) -> Option<&'a mut serde_json::Value> {
    let mut cur = root;
    for seg in parents {
        cur = match cur {
            serde_json::Value::Object(map) => map.get_mut(seg.as_ref())?,
            serde_json::Value::Array(items) => seg
                .as_ref()
                .parse::<usize>()
                .ok()
                .and_then(move |i| items.get_mut(i))?,
            _ => return None,
        };
    }
    Some(cur)
}

/// Read `root.a.b.c` from a JSON value via dot-separated path. Returns
/// `None` if any segment is missing. Object segments index by key; a numeric
/// segment indexes into an array, so a path expanded by
/// `expand_field_paths` resolves.
///
/// Public because host bridges read fields back out of their own payload
/// projections — a plugin dispatched from a pipeline stage reports a new
/// value for the field it was pointed at, and finding that field has to
/// use the same path semantics the evaluator used to write it.
pub fn get_dotted<'a>(root: &'a serde_json::Value, path: &str) -> Option<&'a serde_json::Value> {
    let mut cur = root;
    for seg in path.split('.') {
        cur = segment_get(cur, seg)?;
    }
    Some(cur)
}

/// Return the parent containers for a concrete field path.
///
/// Returns `None` when a parent is missing or scalar. The leaf itself may be
/// absent, so a host can validate a write that restores an omitted field.
///
/// # Examples
///
/// ```
/// use praxis_policy_apl_core::route::field_parents;
/// use praxis_policy_apl_core::step::FieldParent;
/// let value = serde_json::json!({"rows": [{"name": "Ada"}]});
/// let path = vec!["rows".to_owned(), "0".to_owned(), "name".to_owned()];
/// assert_eq!(field_parents(&value, &path), Some(vec![
///     FieldParent::Object, FieldParent::Array { len: 1 }, FieldParent::Object,
/// ]));
/// ```
pub fn field_parents(root: &serde_json::Value, path: &[String]) -> Option<Vec<FieldParent>> {
    let mut value = root;
    let mut parents = Vec::with_capacity(path.len());
    for (index, segment) in path.iter().enumerate() {
        parents.push(match value {
            serde_json::Value::Object(_) => FieldParent::Object,
            serde_json::Value::Array(items) => FieldParent::Array { len: items.len() },
            _ => return None,
        });
        if index + 1 < path.len() {
            value = segment_get(value, segment)?;
        }
    }
    Some(parents)
}

/// Read a concrete path without splitting object keys that contain dots.
pub(crate) fn get_concrete<'a>(
    root: &'a serde_json::Value,
    path: &[String],
) -> Option<&'a serde_json::Value> {
    path.iter()
        .try_fold(root, |value, segment| segment_get(value, segment))
}

/// Write a concrete path whose object keys retain their original boundaries.
pub(crate) fn set_concrete(
    root: &mut serde_json::Value,
    path: &[String],
    value: serde_json::Value,
) -> bool {
    let Some((leaf, parents)) = path.split_last() else {
        *root = value;
        return true;
    };
    let Some(cur) = parent_mut(root, parents) else {
        return false;
    };
    match cur {
        serde_json::Value::Object(map) => {
            map.insert(leaf.clone(), value);
            true
        },
        serde_json::Value::Array(items) => match leaf.parse::<usize>().ok() {
            Some(i) => match items.get_mut(i) {
                Some(slot) => {
                    *slot = value;
                    true
                },
                None => false,
            },
            None => false,
        },
        _ => false,
    }
}

/// Remove a concrete path whose object keys retain their original boundaries.
pub(crate) fn remove_concrete(root: &mut serde_json::Value, path: &[String]) -> bool {
    let Some((leaf, parents)) = path.split_last() else {
        return false;
    };
    let Some(cur) = parent_mut(root, parents) else {
        return false;
    };
    match cur {
        serde_json::Value::Object(map) => map.remove(leaf).is_some(),
        serde_json::Value::Array(items) => match leaf.parse::<usize>().ok() {
            Some(i) if i < items.len() => {
                items.remove(i);
                true
            },
            _ => false,
        },
        _ => false,
    }
}

/// Write to `root.a.b.c` via dot-separated path. Returns true on success;
/// false if the parent path doesn't exist or the leaf's parent is a scalar.
/// Does not create missing parents. A numeric leaf overwrites an array element.
#[cfg(test)]
pub(crate) fn set_dotted(
    root: &mut serde_json::Value,
    path: &str,
    value: serde_json::Value,
) -> bool {
    let parts: Vec<&str> = path.split('.').collect();
    let (leaf, parents) = match parts.split_last() {
        Some(x) => x,
        None => return false,
    };
    let Some(cur) = parent_mut(root, parents) else {
        return false;
    };
    match cur {
        serde_json::Value::Object(map) => {
            map.insert((*leaf).to_owned(), value);
            true
        },
        serde_json::Value::Array(items) => match leaf.parse::<usize>().ok() {
            Some(i) => match items.get_mut(i) {
                Some(slot) => {
                    *slot = value;
                    true
                },
                None => false,
            },
            None => false,
        },
        _ => false,
    }
}

/// Remove `root.a.b.c` from a JSON value. Returns true if removal happened. A
/// numeric leaf segment removes that array element.
#[cfg(test)]
pub(crate) fn remove_dotted(root: &mut serde_json::Value, path: &str) -> bool {
    let parts: Vec<&str> = path.split('.').collect();
    let (leaf, parents) = match parts.split_last() {
        Some(x) => x,
        None => return false,
    };
    let Some(cur) = parent_mut(root, parents) else {
        return false;
    };
    match cur {
        serde_json::Value::Object(map) => map.remove(*leaf).is_some(),
        serde_json::Value::Array(items) => match leaf.parse::<usize>().ok() {
            Some(i) if i < items.len() => {
                items.remove(i);
                true
            },
            _ => false,
        },
        _ => false,
    }
}

#[cfg(test)]
#[allow(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::print_stderr,
    clippy::print_stdout,
    clippy::unreachable,
    clippy::unwrap_used,
    reason = "tests"
)]
mod tests {
    use super::*;
    use crate::pipeline::{Pipeline, TaintScope, TypeCheck};
    use crate::rules::{Effect, Expression, Rule};
    use crate::step::{
        NoopDelegationInvoker, NoopElicitationInvoker, PdpCall, PdpDecision, PdpDialect, PdpError,
        PluginError, PluginInvocation, PluginOutcome,
    };
    use async_trait::async_trait;
    use serde_json::json;

    #[test]
    fn structured_input_clone_shares_and_debug_hides_values() {
        let doc = Arc::new(json!({"input": "secret prompt"}));
        let payload = RoutePayload::new(json!({}))
            .with_structured(StructuredInput::new(Some(Arc::clone(&doc)), None));
        let cloned = payload.clone();
        assert!(Arc::ptr_eq(
            cloned.structured.llm_request.as_ref().unwrap(),
            &doc
        ));
        assert!(cloned.structured.args.is_none());
        let rendered = format!("{:?}", payload.structured);
        assert!(!rendered.contains("secret"), "{rendered}");
        assert!(rendered.contains("<set>"), "{rendered}");
    }

    /// `depth` levels of `wrap` around a scalar, built without recursion.
    fn nested(depth: usize, wrap: fn(serde_json::Value) -> serde_json::Value) -> serde_json::Value {
        (1..depth).fold(json!(1), |inner, _| wrap(inner))
    }

    fn in_array(inner: serde_json::Value) -> serde_json::Value {
        json!([inner])
    }

    fn in_object(inner: serde_json::Value) -> serde_json::Value {
        json!({"k": inner})
    }

    #[test]
    fn depth_counts_arrays_and_objects_alike() {
        assert!(!exceeds_depth(&json!(1), 1));
        for empty in [json!([]), json!({})] {
            assert!(exceeds_depth(&empty, 1));
            assert!(!exceeds_depth(&empty, 2));
        }
        for wrap in [in_array, in_object] {
            assert!(!exceeds_depth(&nested(3, wrap), 3));
            assert!(exceeds_depth(&nested(4, wrap), 3));
        }
        let mixed = json!({"a": [1, {"b": [2]}], "c": 3});
        assert!(!exceeds_depth(&mixed, 5));
        assert!(exceeds_depth(&mixed, 4));
    }

    #[test]
    fn too_deep_is_recorded_for_either_entry() {
        let limit = nested(MAX_STRUCTURED_DEPTH, in_array);
        let over = Arc::new(nested(MAX_STRUCTURED_DEPTH + 1, in_object));
        assert!(!StructuredInput::new(Some(Arc::new(limit)), None).too_deep());
        assert!(StructuredInput::new(Some(Arc::clone(&over)), None).too_deep());
        assert!(StructuredInput::new(None, Some(Arc::clone(&over))).too_deep());
        assert!(!StructuredInput::default().too_deep());
    }

    #[test]
    fn depth_limit_matches_serde_json_parsing() {
        let text = |levels: usize| format!("{}{}", "[".repeat(levels), "]".repeat(levels));
        let parsed: serde_json::Value =
            serde_json::from_str(&text(MAX_STRUCTURED_DEPTH - 1)).unwrap();
        assert!(!StructuredInput::new(None, Some(Arc::new(parsed))).too_deep());
        serde_json::from_str::<serde_json::Value>(&text(MAX_STRUCTURED_DEPTH)).unwrap_err();
        let built = (1..MAX_STRUCTURED_DEPTH).fold(json!([]), |inner, _| json!([inner]));
        assert!(StructuredInput::new(None, Some(Arc::new(built))).too_deep());
    }

    #[test]
    fn retain_drops_entries_and_keeps_the_depth_result() {
        let over = Arc::new(nested(MAX_STRUCTURED_DEPTH + 1, in_array));
        let input = StructuredInput::new(Some(Arc::new(json!({}))), Some(over));
        let kept = input.retain(true, false);
        assert!(kept.llm_request().is_some());
        assert!(kept.args().is_none());
        assert!(kept.too_deep());
    }

    #[test]
    fn retain_metadata_drops_all_derived_projections_together() {
        let input = StructuredInput::default().with_metadata(
            Arc::new(json!({"account": true})),
            Arc::new(json!({"account": true})),
            Arc::new(json!({"account": {"source": "http"}})),
        );
        let dropped = input.retain_metadata(false);
        assert!(dropped.metadata().is_none());
        assert!(dropped.cedar_metadata().is_none());
        assert!(dropped.metadata_provenance().is_none());
    }

    struct AllowPdp;
    #[async_trait]
    impl PdpResolver for AllowPdp {
        fn dialect(&self) -> PdpDialect {
            PdpDialect::Cedar
        }
        async fn evaluate(
            &self,
            _call: &PdpCall,
            _bag: &AttributeBag,
        ) -> Result<PdpDecision, PdpError> {
            Ok(PdpDecision {
                cacheable: true,
                decision: Decision::Allow,
                diagnostics: vec![],
            })
        }
    }

    struct NoPlugins;
    #[async_trait]
    impl PluginInvoker for NoPlugins {
        async fn invoke(
            &self,
            name: &str,
            _bag: &AttributeBag,
            _invocation: PluginInvocation<'_>,
        ) -> Result<PluginOutcome, PluginError> {
            Err(PluginError::NotFound(name.into()))
        }
    }

    /// Elicitation invoker that always reports Pending — for the
    /// route-level suspend test.
    struct PendingElicitor;
    #[async_trait]
    impl ElicitationInvoker for PendingElicitor {
        async fn dispatch(
            &self,
            _step: &crate::step::ElicitStep,
            _resolved_from: &str,
        ) -> Result<crate::step::ElicitationDispatch, crate::step::ElicitationError> {
            Ok(crate::step::ElicitationDispatch {
                id: "elic-route-1".into(),
                approver: None,
                intent_id: None,
                expires_at: None,
            })
        }
        async fn check(
            &self,
            _step: &crate::step::ElicitStep,
            _id: &str,
            _resolved_from: &str,
        ) -> Result<crate::step::ElicitationStatus, crate::step::ElicitationError> {
            Ok(crate::step::ElicitationStatus::Pending)
        }
        async fn validate(
            &self,
            _step: &crate::step::ElicitStep,
            _id: &str,
            _resolved_from: &str,
        ) -> Result<crate::step::ElicitationValidation, crate::step::ElicitationError> {
            unreachable!("validate must not run while pending")
        }
    }

    // `evaluate_route` takes `&Arc<dyn PluginInvoker>` / `&Arc<dyn DelegationInvoker>`
    // so the path through `dispatch_parallel` can `Arc::clone` into each
    // spawned branch. These helpers wrap the no-op test stubs once per call.
    fn pdp_arc() -> Arc<dyn PdpResolver> {
        Arc::new(AllowPdp)
    }
    fn plugins() -> Arc<dyn PluginInvoker> {
        Arc::new(NoPlugins)
    }
    fn delegations() -> Arc<dyn DelegationInvoker> {
        Arc::new(NoopDelegationInvoker)
    }
    fn elicitations() -> Arc<dyn ElicitationInvoker> {
        Arc::new(NoopElicitationInvoker)
    }

    /// Run `route` over a response carrying `result`, returning the decision
    /// and the result as the route left it.
    async fn route_post(
        route: &CompiledRoute,
        result: serde_json::Value,
    ) -> (RouteDecision, serde_json::Value) {
        let mut bag = AttributeBag::new();
        let mut payload = RoutePayload::with_result(json!({}), result);
        let decision = evaluate_route(
            route,
            &mut bag,
            &mut payload,
            &pdp_arc(),
            &plugins(),
            &delegations(),
            &elicitations(),
        )
        .await;
        (decision, payload.result.unwrap_or_default())
    }

    fn field_rule(field: &str, stages: Vec<Stage>) -> FieldRule {
        FieldRule {
            field: field.into(),
            pipeline: Pipeline { stages },
            source: format!("test.{field}"),
        }
    }

    fn deny_rule(source: &str, reason: &str) -> Rule {
        Rule::single(
            Expression::Always,
            Effect::Deny {
                reason: Some(reason.into()),
                code: None,
            },
            source,
        )
    }

    #[tokio::test]
    async fn empty_route_allows() {
        let route = CompiledRoute::new("noop");
        let mut bag = AttributeBag::new();
        let mut payload = RoutePayload::new(json!({}));
        let r = evaluate_route(
            &route,
            &mut bag,
            &mut payload,
            &pdp_arc(),
            &plugins(),
            &delegations(),
            &elicitations(),
        )
        .await;
        assert_eq!(r.decision, Decision::Allow);
        assert!(!r.args_modified);
        assert!(!r.result_modified);
        assert!(r.taints.is_empty());
    }

    #[tokio::test]
    async fn pending_elicitation_suspends_route_and_skips_post() {
        // A pending elicitation in `policy:` must suspend the whole route:
        // decision Allow + pending Some, and the `result:` phase (which
        // would mutate the response) must NOT run.
        let mut route = CompiledRoute::new("payroll");
        route
            .pre_invocation
            .push(Effect::Elicit(crate::step::ElicitStep {
                kind: crate::step::ElicitKind::Approval,
                plugin_name: "manager-approver".into(),
                channel: Some("ciba".into()),
                from: "user.manager".into(),
                purpose: None,
                scope: None,
                timeout: None,
                config_override: None,
                on_error: None,
                source: "payroll.policy[0]".into(),
            }));
        // A result rule that WOULD mask — proves post didn't run if untouched.
        route
            .result
            .push(field_rule("ssn", vec![Stage::Mask { keep_last: 4 }]));

        let elicitor: Arc<dyn ElicitationInvoker> = Arc::new(PendingElicitor);
        let mut bag = AttributeBag::new();
        // The step's `from` is an attribute ref — seed it so it resolves
        // (an unresolved attribute `from` now fails closed by design).
        bag.set("user.manager", "manager@corp.com");
        let mut payload = RoutePayload::with_result(json!({}), json!({ "ssn": "123-45-6789" }));
        let r = evaluate_route(
            &route,
            &mut bag,
            &mut payload,
            &pdp_arc(),
            &plugins(),
            &delegations(),
            &elicitor,
        )
        .await;

        assert_eq!(r.decision, Decision::Allow, "pending is not a deny");
        let bundle = r.pending.expect("route surfaced the pending bundle");
        assert_eq!(bundle.id, "elic-route-1");
        assert_eq!(bundle.plugin_name, "manager-approver");
        // post never ran → result untouched (no masking applied).
        assert!(!r.result_modified);
        assert_eq!(
            payload.result.as_ref().unwrap()["ssn"],
            json!("123-45-6789")
        );
    }

    #[tokio::test]
    async fn args_pipeline_mutates_payload() {
        let mut route = CompiledRoute::new("ping");
        route
            .args
            .push(field_rule("ssn", vec![Stage::Mask { keep_last: 4 }]));
        let mut bag = AttributeBag::new();
        let mut payload = RoutePayload::new(json!({ "ssn": "123-45-6789" }));
        let r = evaluate_route(
            &route,
            &mut bag,
            &mut payload,
            &pdp_arc(),
            &plugins(),
            &delegations(),
            &elicitations(),
        )
        .await;
        assert_eq!(r.decision, Decision::Allow);
        assert!(r.args_modified);
        assert_eq!(payload.args["ssn"], json!("*******6789"));
    }

    #[tokio::test]
    async fn args_deny_halts_route() {
        let mut route = CompiledRoute::new("ping");
        route.args.push(field_rule(
            "amount",
            vec![
                Stage::Type(TypeCheck::Int),
                Stage::Range {
                    min: Some(0),
                    max: Some(100),
                },
            ],
        ));
        // Also has a policy rule that would deny — should NOT be reached
        // (args deny short-circuits). If reached, source would be "policy[0]"
        // instead of the args rule's source.
        route
            .pre_invocation
            .push(Effect::from(deny_rule("policy[0]", "policy denied too")));

        let mut bag = AttributeBag::new();
        let mut payload = RoutePayload::new(json!({ "amount": 200 }));
        let r = evaluate_route(
            &route,
            &mut bag,
            &mut payload,
            &pdp_arc(),
            &plugins(),
            &delegations(),
            &elicitations(),
        )
        .await;
        match r.decision {
            Decision::Deny { rule_source, .. } => {
                assert!(
                    rule_source.contains("amount"),
                    "expected args rule source, got {rule_source}"
                );
            },
            d => panic!("expected Deny from args phase, got {d:?}"),
        }
    }

    #[tokio::test]
    async fn args_missing_field_is_skipped() {
        // Pipeline references `compensation`, payload doesn't have it →
        // missing-field rule is skipped silently, route allows.
        let mut route = CompiledRoute::new("ping");
        route.args.push(field_rule(
            "compensation",
            vec![Stage::Type(TypeCheck::Int)],
        ));
        let mut bag = AttributeBag::new();
        let mut payload = RoutePayload::new(json!({ "other_field": 5 }));
        let r = evaluate_route(
            &route,
            &mut bag,
            &mut payload,
            &pdp_arc(),
            &plugins(),
            &delegations(),
            &elicitations(),
        )
        .await;
        assert_eq!(r.decision, Decision::Allow);
        assert!(!r.args_modified);
    }

    #[tokio::test]
    async fn args_omit_drops_field() {
        let mut route = CompiledRoute::new("ping");
        route.args.push(field_rule("secret", vec![Stage::Omit]));
        let mut bag = AttributeBag::new();
        let mut payload = RoutePayload::new(json!({ "secret": "xyz", "keep": 1 }));
        let r = evaluate_route(
            &route,
            &mut bag,
            &mut payload,
            &pdp_arc(),
            &plugins(),
            &delegations(),
            &elicitations(),
        )
        .await;
        assert_eq!(r.decision, Decision::Allow);
        assert!(r.args_modified);
        assert!(payload.args.get("secret").is_none());
        assert_eq!(payload.args["keep"], json!(1));
    }

    #[tokio::test]
    async fn policy_deny_halts_before_result() {
        let mut route = CompiledRoute::new("ping");
        route
            .pre_invocation
            .push(Effect::from(deny_rule("policy[0]", "blocked")));
        // Result rule should never run.
        route
            .result
            .push(field_rule("ssn", vec![Stage::Redact { condition: None }]));

        let mut bag = AttributeBag::new();
        let mut payload = RoutePayload::with_result(json!({}), json!({ "ssn": "123" }));
        let r = evaluate_route(
            &route,
            &mut bag,
            &mut payload,
            &pdp_arc(),
            &plugins(),
            &delegations(),
            &elicitations(),
        )
        .await;
        match r.decision {
            Decision::Deny { rule_source, .. } => assert_eq!(rule_source, "policy[0]"),
            d => panic!("expected policy deny, got {d:?}"),
        }
        assert!(!r.result_modified);
        // Result payload not mutated — redact didn't run.
        assert_eq!(payload.result.as_ref().unwrap()["ssn"], json!("123"));
    }

    #[tokio::test]
    async fn result_phase_skipped_when_no_response() {
        let mut route = CompiledRoute::new("ping");
        route
            .result
            .push(field_rule("ssn", vec![Stage::Redact { condition: None }]));
        let mut bag = AttributeBag::new();
        let mut payload = RoutePayload::new(json!({})); // no result
        let r = evaluate_route(
            &route,
            &mut bag,
            &mut payload,
            &pdp_arc(),
            &plugins(),
            &delegations(),
            &elicitations(),
        )
        .await;
        assert_eq!(r.decision, Decision::Allow);
        assert!(!r.result_modified);
    }

    #[tokio::test]
    async fn result_pipeline_redacts_field() {
        let mut route = CompiledRoute::new("ping");
        route
            .result
            .push(field_rule("ssn", vec![Stage::Redact { condition: None }]));
        let mut bag = AttributeBag::new();
        let mut payload =
            RoutePayload::with_result(json!({}), json!({ "ssn": "123-45-6789", "name": "alice" }));
        let r = evaluate_route(
            &route,
            &mut bag,
            &mut payload,
            &pdp_arc(),
            &plugins(),
            &delegations(),
            &elicitations(),
        )
        .await;
        assert_eq!(r.decision, Decision::Allow);
        assert!(r.result_modified);
        let result = payload.result.as_ref().unwrap();
        assert_eq!(result["ssn"], json!("[REDACTED]"));
        assert_eq!(result["name"], json!("alice"));
    }

    #[tokio::test]
    async fn bare_recursive_path_redacts_a_scalar_result() {
        let mut route = CompiledRoute::new("ping");
        route
            .result
            .push(field_rule("**", vec![Stage::Redact { condition: None }]));
        let mut bag = AttributeBag::new();
        let mut payload = RoutePayload::with_result(json!({}), json!("secret"));
        let outcome = evaluate_route(
            &route,
            &mut bag,
            &mut payload,
            &pdp_arc(),
            &plugins(),
            &delegations(),
            &elicitations(),
        )
        .await;
        assert_eq!(outcome.decision, Decision::Allow);
        assert!(outcome.result_modified);
        assert_eq!(payload.result, Some(json!("[REDACTED]")));
    }

    #[tokio::test]
    async fn taints_accumulate_across_phases() {
        let mut route = CompiledRoute::new("ping");
        // args emits a taint
        route.args.push(field_rule(
            "input",
            vec![Stage::Taint {
                label: "args_seen".into(),
                scopes: vec![TaintScope::Session],
            }],
        ));
        // result emits a different taint
        route.result.push(field_rule(
            "output",
            vec![Stage::Taint {
                label: "result_seen".into(),
                scopes: vec![TaintScope::Message],
            }],
        ));
        let mut bag = AttributeBag::new();
        let mut payload =
            RoutePayload::with_result(json!({ "input": "hello" }), json!({ "output": "world" }));
        let r = evaluate_route(
            &route,
            &mut bag,
            &mut payload,
            &pdp_arc(),
            &plugins(),
            &delegations(),
            &elicitations(),
        )
        .await;
        assert_eq!(r.decision, Decision::Allow);
        let labels: Vec<&str> = r.taints.iter().map(|t| t.label.as_str()).collect();
        assert_eq!(labels, vec!["args_seen", "result_seen"]);
    }

    #[tokio::test]
    async fn nested_field_path_resolves_and_writes() {
        let mut route = CompiledRoute::new("ping");
        route.args.push(field_rule(
            "user.profile.ssn",
            vec![Stage::Mask { keep_last: 4 }],
        ));
        let mut bag = AttributeBag::new();
        let mut payload = RoutePayload::new(json!({
            "user": { "profile": { "ssn": "123-45-6789", "name": "alice" } }
        }));
        let r = evaluate_route(
            &route,
            &mut bag,
            &mut payload,
            &pdp_arc(),
            &plugins(),
            &delegations(),
            &elicitations(),
        )
        .await;
        assert_eq!(r.decision, Decision::Allow);
        assert!(r.args_modified);
        assert_eq!(payload.args["user"]["profile"]["ssn"], json!("*******6789"));
        assert_eq!(payload.args["user"]["profile"]["name"], json!("alice"));
    }

    #[tokio::test]
    async fn nested_field_missing_intermediate_is_skipped() {
        let mut route = CompiledRoute::new("ping");
        route.args.push(field_rule(
            "user.profile.ssn",
            vec![Stage::Mask { keep_last: 4 }],
        ));
        let mut bag = AttributeBag::new();
        // `profile` segment is missing → get_dotted returns None → skip.
        let mut payload = RoutePayload::new(json!({ "user": { "name": "alice" } }));
        let r = evaluate_route(
            &route,
            &mut bag,
            &mut payload,
            &pdp_arc(),
            &plugins(),
            &delegations(),
            &elicitations(),
        )
        .await;
        assert_eq!(r.decision, Decision::Allow);
        assert!(!r.args_modified);
    }

    #[test]
    fn expand_field_paths_fans_out_over_intermediate_arrays() {
        let v = json!({
            "rows": [ { "ssn": "a" }, { "ssn": "b" }, { "other": 1 } ]
        });
        let mut paths = expand_field_paths(&v, "rows.ssn").expect("within bounds");
        paths.sort();
        assert_eq!(
            paths,
            vec!["rows.0.ssn".to_owned(), "rows.1.ssn".to_owned()]
        );

        assert_eq!(
            expand_field_paths(&v, "rows"),
            Some(vec!["rows".to_owned()])
        );

        let flat = json!({ "a": { "b": 1 } });
        assert_eq!(
            expand_field_paths(&flat, "a.b"),
            Some(vec!["a.b".to_owned()])
        );

        assert_eq!(
            expand_field_paths(&v, "rows.0.ssn"),
            Some(vec!["rows.0.ssn".to_owned()])
        );
    }

    #[test]
    fn redaction_paths_match_case_and_recurse() {
        let root = json!({
            "SSN": "a",
            "employee": { "ssn": "b" },
            "rows": [{ "Ssn": "c" }],
        });
        let stages = [Stage::Redact { condition: None }];
        assert_eq!(
            expand_for_pipeline(&root, "**.ssn", &stages),
            Some(vec![
                vec!["SSN".to_owned()],
                vec!["employee".to_owned(), "ssn".to_owned()],
                vec!["rows".to_owned(), "0".to_owned(), "Ssn".to_owned()],
            ])
        );
        assert_eq!(
            expand_for_pipeline(&root, "ssn", &stages),
            Some(vec![vec!["SSN".to_owned()]])
        );
    }

    #[test]
    fn recursive_redaction_keeps_dotted_object_keys_intact() {
        let mut root = json!({ "employee.v2": { "ssn": "secret" } });
        let stages = [Stage::Redact { condition: None }];
        let paths = expand_for_pipeline(&root, "**.ssn", &stages).expect("within bounds");
        assert_eq!(
            paths,
            vec![vec!["employee.v2".to_owned(), "ssn".to_owned()]]
        );
        assert_eq!(get_concrete(&root, &paths[0]), Some(&json!("secret")));
        assert!(set_concrete(&mut root, &paths[0], json!("[REDACTED]")));
        assert_eq!(root["employee.v2"]["ssn"], "[REDACTED]");
    }

    #[test]
    fn repeated_recursive_segments_fail_closed_without_a_match() {
        let mut root = json!({ "leaf": 1 });
        for _ in 0..20 {
            root = json!({ "next": root });
        }
        let stages = [Stage::Redact { condition: None }];
        assert!(
            expand_for_pipeline(&root, "**.**.**.**.**.**.**.**.missing", &stages).is_none(),
            "no-match traversal must exhaust its bounded work budget"
        );
    }

    #[test]
    fn wide_non_recursive_redaction_keeps_the_emitted_path_limit() {
        let stages = [Stage::Redact { condition: None }];
        let matching = json!({ "rows": vec![json!({ "ssn": "secret" }); 50_001] });
        let paths = expand_for_pipeline(&matching, "rows.ssn", &stages).expect("within path limit");
        assert_eq!(paths.len(), 50_001);

        let no_match = json!({ "rows": vec![json!({ "other": true }); 100_001] });
        assert_eq!(
            expand_for_pipeline(&no_match, "rows.ssn", &stages),
            Some(Vec::new()),
            "a wide no-match result should not spend a recursive-path budget"
        );
    }

    #[test]
    fn expand_field_paths_fails_closed_on_deep_nesting() {
        let mut v = json!({ "leaf": 1 });
        for _ in 0..(super::MAX_FANOUT_DEPTH + 5) {
            v = serde_json::Value::Array(vec![v]);
        }
        let root = json!({ "rows": v });
        assert_eq!(
            expand_field_paths(&root, "rows.leaf"),
            None,
            "deep nesting must fail closed"
        );
    }

    #[test]
    fn expand_field_paths_fails_closed_on_wide_array() {
        let mut rows = Vec::with_capacity(super::MAX_EXPANDED_PATHS + 2);
        for i in 0..(super::MAX_EXPANDED_PATHS + 2) {
            rows.push(json!({ "ssn": i }));
        }
        let root = json!({ "rows": serde_json::Value::Array(rows) });
        assert_eq!(
            expand_field_paths(&root, "rows.ssn"),
            None,
            "a wide array past the leaf cap must fail closed"
        );
    }

    #[test]
    fn dotted_helpers_index_into_arrays() {
        let mut v = json!({ "rows": [ { "ssn": "a" }, { "ssn": "b" } ] });
        assert_eq!(get_dotted(&v, "rows.1.ssn"), Some(&json!("b")));
        assert!(set_dotted(&mut v, "rows.0.ssn", json!("[REDACTED]")));
        assert_eq!(v["rows"][0]["ssn"], json!("[REDACTED]"));
        assert!(remove_dotted(&mut v, "rows.1.ssn"));
        assert!(v["rows"][1].get("ssn").is_none());
    }

    #[tokio::test]
    async fn result_pipeline_redacts_every_array_element() {
        let mut route = CompiledRoute::new("test");
        route.result.push(field_rule(
            "rows.ssn",
            vec![Stage::Redact { condition: None }],
        ));

        let mut bag = AttributeBag::new();
        let mut payload = RoutePayload::with_result(
            json!({}),
            json!({
                "rows": [
                    { "ssn": "111-11-1111", "name": "a" },
                    { "ssn": "222-22-2222", "name": "b" }
                ]
            }),
        );

        let r = evaluate_route(
            &route,
            &mut bag,
            &mut payload,
            &pdp_arc(),
            &plugins(),
            &delegations(),
            &elicitations(),
        )
        .await;

        assert_eq!(r.decision, Decision::Allow);
        assert!(r.result_modified, "the redaction must register");
        let result = payload.result.as_ref().unwrap();
        assert_eq!(result["rows"][0]["ssn"], json!("[REDACTED]"));
        assert_eq!(result["rows"][1]["ssn"], json!("[REDACTED]"));
        assert_eq!(result["rows"][0]["name"], json!("a"));
    }

    #[tokio::test]
    async fn a_result_field_held_under_a_dotted_member_name_denies() {
        let redact = || vec![Stage::Redact { condition: None }];
        for (field, result) in [
            ("user.ssn", json!({ "user.ssn": "x" })),
            (
                "user.ssn",
                json!({ "user": { "name": "a" }, "user.ssn": "x" }),
            ),
            ("a.b.c", json!({ "a.b": { "c": "x" } })),
            ("a.b.c", json!({ "a": { "b.c": "x" } })),
            (
                "rows.user.ssn",
                json!({ "rows": [{ "user": { "ssn": "a" } }, { "user.ssn": "x" }] }),
            ),
            ("rows.0.user.ssn", json!({ "rows": [{ "user.ssn": "x" }] })),
            ("**.ssn", json!({ "user.ssn": "x" })),
            ("**.ssn", json!({ "rows": [{ "user.ssn": "x" }] })),
            ("USER.SSN", json!({ "user.ssn": "x" })),
        ] {
            let mut route = CompiledRoute::new("ping");
            route.result.push(field_rule(field, redact()));
            let (r, after) = route_post(&route, result.clone()).await;
            assert_eq!(after, result, "nothing is redacted on a deny");
            match &r.decision {
                Decision::Deny {
                    reason,
                    rule_source,
                } => {
                    assert_eq!(
                        rule_source, RESULT_DOTTED_FIELD_CODE,
                        "{field} over {result}"
                    );
                    let reason = reason.as_deref().unwrap_or_default();
                    assert!(reason.contains("dotted member name"), "{reason}");
                    assert!(
                        reason.contains(field),
                        "the reason names the rule: {reason}"
                    );
                },
                other => panic!("{field} over {result} must deny, got {other:?}"),
            }
            assert!(!r.result_modified, "nothing is redacted on a deny");
        }
    }

    #[tokio::test]
    async fn a_result_field_spelled_only_nested_still_redacts() {
        for (field, result, pointer) in [
            ("user.ssn", json!({ "user": { "ssn": "x" } }), "/user/ssn"),
            (
                "user.ssn",
                json!({ "report.pdf": 1, "user": { "ssn": "x" } }),
                "/user/ssn",
            ),
            (
                "user.ssn",
                json!({ "user": { "ssn": "x", "ssn.last4": "y" } }),
                "/user/ssn",
            ),
            ("user", json!({ "user": "x", "user.ssn": "y" }), "/user"),
            (
                "**.ssn",
                json!({ "employee.v2": { "ssn": "x" } }),
                "/employee.v2/ssn",
            ),
        ] {
            let mut route = CompiledRoute::new("ping");
            route
                .result
                .push(field_rule(field, vec![Stage::Redact { condition: None }]));
            let (r, after) = route_post(&route, result.clone()).await;
            assert_eq!(r.decision, Decision::Allow, "{field} over {result}");
            assert_eq!(
                after.pointer(pointer),
                Some(&json!("[REDACTED]")),
                "{field} over {result} is redacted"
            );
        }
        let mut route = CompiledRoute::new("ping");
        route.result.push(field_rule(
            "user.ssn",
            vec![Stage::Redact { condition: None }],
        ));
        let (r, _) = route_post(&route, json!({ "report.pdf": 1, "api.example.com": "up" })).await;
        assert_eq!(
            r.decision,
            Decision::Allow,
            "a dotted name the field does not spell passes"
        );
        assert!(!r.result_modified, "nothing to redact");
    }

    #[tokio::test]
    async fn an_args_field_held_under_a_dotted_member_name_denies() {
        let mut route = CompiledRoute::new("ping");
        route.args.push(field_rule(
            "payment.amount",
            vec![Stage::Type(crate::pipeline::TypeCheck::Int)],
        ));
        let mut bag = AttributeBag::new();
        let mut payload = RoutePayload::new(json!({ "payment.amount": "0" }));
        let r = evaluate_route(
            &route,
            &mut bag,
            &mut payload,
            &pdp_arc(),
            &plugins(),
            &delegations(),
            &elicitations(),
        )
        .await;
        match r.decision {
            Decision::Deny { rule_source, .. } => {
                assert_eq!(rule_source, ARGS_DOTTED_FIELD_CODE);
            },
            other => panic!("a dotted args member must not skip its validator, got {other:?}"),
        }

        let mut payload = RoutePayload::new(json!({ "payment": { "amount": 5 } }));
        let r = evaluate_route(
            &route,
            &mut bag,
            &mut payload,
            &pdp_arc(),
            &plugins(),
            &delegations(),
            &elicitations(),
        )
        .await;
        assert_eq!(r.decision, Decision::Allow, "the nested spelling validates");
    }

    #[tokio::test]
    async fn route_result_over_large_fanout_denies() {
        let mut route = CompiledRoute::new("ping");
        route.result.push(field_rule(
            "rows.leaf",
            vec![Stage::Redact { condition: None }],
        ));

        let mut nested = json!({ "leaf": "secret" });
        for _ in 0..(super::MAX_FANOUT_DEPTH + 5) {
            nested = serde_json::Value::Array(vec![nested]);
        }
        let mut bag = AttributeBag::new();
        let mut payload = RoutePayload::with_result(json!({}), json!({ "rows": nested }));

        let r = evaluate_route(
            &route,
            &mut bag,
            &mut payload,
            &pdp_arc(),
            &plugins(),
            &delegations(),
            &elicitations(),
        )
        .await;
        match r.decision {
            Decision::Deny {
                reason,
                rule_source,
            } => {
                let reason = reason.unwrap_or_default();
                assert!(reason.contains("result field"), "reason: {reason}");
                assert!(
                    reason.contains("too many elements to redact safely"),
                    "reason: {reason}"
                );
                assert_eq!(rule_source, "test.rows.leaf");
            },
            other => panic!("over-large result fan-out must deny, got {other:?}"),
        }
        assert!(
            !r.result_modified,
            "nothing may be redacted on a fail-closed deny"
        );
    }

    #[tokio::test]
    async fn post_invocation_runs_after_result() {
        let mut route = CompiledRoute::new("ping");
        // Result mutates a field, then post_invocation denies.
        route
            .result
            .push(field_rule("ssn", vec![Stage::Redact { condition: None }]));
        route.post_invocation.push(Effect::from(deny_rule(
            "post_invocation[0]",
            "after-the-fact",
        )));

        let mut bag = AttributeBag::new();
        let mut payload = RoutePayload::with_result(json!({}), json!({ "ssn": "123" }));
        let r = evaluate_route(
            &route,
            &mut bag,
            &mut payload,
            &pdp_arc(),
            &plugins(),
            &delegations(),
            &elicitations(),
        )
        .await;
        match r.decision {
            Decision::Deny { rule_source, .. } => assert_eq!(rule_source, "post_invocation[0]"),
            d => panic!("expected post_invocation deny, got {d:?}"),
        }
        // Result was still mutated before the post_invocation deny fired.
        assert!(r.result_modified);
        assert_eq!(payload.result.as_ref().unwrap()["ssn"], json!("[REDACTED]"));
    }

    #[test]
    fn dotted_get_simple_and_nested() {
        let v = json!({ "a": { "b": { "c": 7 } } });
        assert_eq!(get_dotted(&v, "a.b.c"), Some(&json!(7)));
        assert_eq!(get_dotted(&v, "a.b"), Some(&json!({ "c": 7 })));
        assert!(get_dotted(&v, "a.b.x").is_none());
        assert!(get_dotted(&v, "missing").is_none());
    }

    #[test]
    fn dotted_set_overwrites_leaf() {
        let mut v = json!({ "a": { "b": 1 } });
        assert!(set_dotted(&mut v, "a.b", json!(99)));
        assert_eq!(v["a"]["b"], json!(99));
    }

    #[test]
    fn dotted_set_does_not_create_missing_parents() {
        // Strict: if `a.b` parent doesn't exist, set fails (no auto-vivify).
        let mut v = json!({});
        assert!(!set_dotted(&mut v, "a.b", json!(1)));
        assert_eq!(v, json!({}));
    }

    #[test]
    fn dotted_remove_leaf() {
        let mut v = json!({ "a": { "b": 1, "c": 2 } });
        assert!(remove_dotted(&mut v, "a.b"));
        assert_eq!(v, json!({ "a": { "c": 2 } }));
        assert!(!remove_dotted(&mut v, "a.b"));
    }

    #[tokio::test]
    async fn evaluate_pre_runs_args_and_policy_only() {
        // Route with both args validators + result transforms. evaluate_pre
        // should run args (mutating payload.args), policy (allow here),
        // but NOT result — payload.result stays exactly as given.
        let mut route = CompiledRoute::new("test");
        route
            .args
            .push(field_rule("id", vec![Stage::Mask { keep_last: 2 }]));
        route
            .result
            .push(field_rule("ssn", vec![Stage::Redact { condition: None }]));

        let mut payload =
            RoutePayload::with_result(json!({ "id": "ABCDEFGH" }), json!({ "ssn": "555-12-3456" }));
        let mut bag = AttributeBag::new();
        let r = evaluate_pre(
            &route,
            &mut bag,
            &mut payload,
            &pdp_arc(),
            &plugins(),
            &delegations(),
            &elicitations(),
        )
        .await;
        assert_eq!(r.decision, Decision::Allow);
        assert!(
            r.args_modified,
            "args mask stage should have rewritten the field"
        );
        assert!(!r.result_modified, "evaluate_pre must not touch result");
        // Args was rewritten by mask(2).
        assert_eq!(payload.args["id"], json!("******GH"));
        // Result is untouched — post hasn't run.
        assert_eq!(
            payload.result.as_ref().unwrap()["ssn"],
            json!("555-12-3456")
        );
    }

    #[tokio::test]
    async fn evaluate_pre_refuses_a_match_authorization_it_does_not_run() {
        let mut route = CompiledRoute::new("test");
        let mut entry = crate::MatchEntry {
            source: "routes.test.match[0]".into(),
            ..Default::default()
        };
        entry.pre_invocation.push(Effect::Deny {
            reason: Some("blocked".into()),
            code: None,
        });
        route.matches.push(entry);

        let mut payload = RoutePayload::new(json!({}));
        let mut bag = AttributeBag::new();
        let refused = evaluate_pre(
            &route,
            &mut bag,
            &mut payload,
            &pdp_arc(),
            &plugins(),
            &delegations(),
            &elicitations(),
        )
        .await;
        assert!(
            matches!(
                refused.decision,
                Decision::Deny { ref reason, .. } if reason.as_deref()
                    == Some("a match entry is not evaluated on this path")
            ),
            "{:?}",
            refused.decision
        );

        route.matches[0].pre_invocation.clear();
        route.matches[0].args.push(field_rule(
            "salary",
            vec![Stage::Redact { condition: None }],
        ));
        let refused_field = evaluate_pre(
            &route,
            &mut bag,
            &mut payload,
            &pdp_arc(),
            &plugins(),
            &delegations(),
            &elicitations(),
        )
        .await;
        assert!(
            matches!(
                refused_field.decision,
                Decision::Deny { ref reason, .. } if reason.as_deref()
                    == Some("a match entry is not evaluated on this path")
            ),
            "{:?}",
            refused_field.decision
        );
    }

    #[tokio::test]
    async fn inherited_match_entries_deny_http_evaluation_until_they_are_stripped() {
        let mut route = CompiledRoute::new("http.request");
        let mut entry = crate::MatchEntry {
            source: "global.match[0]".into(),
            ..Default::default()
        };
        entry
            .result
            .push(field_rule("text", vec![Stage::Redact { condition: None }]));
        route.matches.push(entry);

        let mut payload = RoutePayload::with_result(json!({}), json!("kept"));
        let mut bag = AttributeBag::new();
        let pre = evaluate_pre(
            &route,
            &mut bag,
            &mut payload,
            &pdp_arc(),
            &plugins(),
            &delegations(),
            &elicitations(),
        )
        .await;
        assert!(
            matches!(
                pre.decision,
                Decision::Deny { ref reason, .. } if reason.as_deref()
                    == Some("a match entry is not evaluated on this path")
            ),
            "{:?}",
            pre.decision
        );
        let post = evaluate_post(
            &route,
            &mut bag,
            &mut payload,
            &pdp_arc(),
            &plugins(),
            &delegations(),
            &elicitations(),
        )
        .await;
        assert!(
            matches!(
                post.decision,
                Decision::Deny { ref reason, .. } if reason.as_deref()
                    == Some("a match entry is not evaluated on this path")
            ),
            "{:?}",
            post.decision
        );
        assert_eq!(payload.result.as_ref().unwrap(), &json!("kept"));

        route.matches.clear();
        let pre = evaluate_pre(
            &route,
            &mut bag,
            &mut payload,
            &pdp_arc(),
            &plugins(),
            &delegations(),
            &elicitations(),
        )
        .await;
        assert_eq!(pre.decision, Decision::Allow);
        let post = evaluate_post(
            &route,
            &mut bag,
            &mut payload,
            &pdp_arc(),
            &plugins(),
            &delegations(),
            &elicitations(),
        )
        .await;
        assert_eq!(post.decision, Decision::Allow);
    }

    #[tokio::test]
    async fn evaluate_refuses_a_match_field_block_its_kind_never_runs() {
        use crate::ContentKind;

        async fn decide(entry: crate::MatchEntry, pre: bool) -> Decision {
            let mut route = CompiledRoute::new("test");
            route.matches.push(entry);
            let mut payload = RoutePayload::with_result(json!({ "salary": "1" }), json!("kept"));
            let mut bag = AttributeBag::new();
            let decision = if pre {
                evaluate_pre(
                    &route,
                    &mut bag,
                    &mut payload,
                    &pdp_arc(),
                    &plugins(),
                    &delegations(),
                    &elicitations(),
                )
                .await
            } else {
                evaluate_post(
                    &route,
                    &mut bag,
                    &mut payload,
                    &pdp_arc(),
                    &plugins(),
                    &delegations(),
                    &elicitations(),
                )
                .await
            };
            decision.decision
        }

        fn entry(kind: ContentKind, args: bool, result: bool) -> crate::MatchEntry {
            let mut entry = crate::MatchEntry {
                kind: Some(kind),
                source: "routes.test.match[0]".into(),
                ..Default::default()
            };
            if args {
                entry.args.push(field_rule(
                    "salary",
                    vec![Stage::Redact { condition: None }],
                ));
            }
            if result {
                entry
                    .result
                    .push(field_rule("text", vec![Stage::Redact { condition: None }]));
            }
            entry
        }

        let refused = |decision: &Decision| {
            matches!(
                decision,
                Decision::Deny { reason, .. } if reason.as_deref()
                    == Some("a match entry is not evaluated on this path")
            )
        };

        for kind in [
            ContentKind::ToolResult,
            ContentKind::Resource,
            ContentKind::PromptResult,
        ] {
            let built = entry(kind, true, false);
            assert!(refused(&decide(built.clone(), true).await), "{kind:?} pre");
            assert!(refused(&decide(built, false).await), "{kind:?} post");
        }
        for kind in [
            ContentKind::ToolCall,
            ContentKind::PromptRequest,
            ContentKind::ResourceRef,
        ] {
            let built = entry(kind, false, true);
            assert!(refused(&decide(built.clone(), true).await), "{kind:?} pre");
            assert!(refused(&decide(built, false).await), "{kind:?} post");
        }

        let text_result = entry(ContentKind::Text, false, true);
        assert_eq!(decide(text_result.clone(), true).await, Decision::Allow);
        assert!(
            refused(&decide(text_result, false).await),
            "text result post"
        );

        let text_args = entry(ContentKind::Text, true, false);
        assert!(
            refused(&decide(text_args.clone(), true).await),
            "text args pre"
        );
        assert_eq!(decide(text_args, false).await, Decision::Allow);
    }

    #[tokio::test]
    async fn evaluate_post_runs_result_and_post_invocation_only() {
        // Route with args + result. evaluate_post skips args entirely
        // (no mutation), runs result + post_invocation.
        let mut route = CompiledRoute::new("test");
        route
            .args
            .push(field_rule("id", vec![Stage::Mask { keep_last: 2 }]));
        route
            .result
            .push(field_rule("ssn", vec![Stage::Redact { condition: None }]));

        let mut payload =
            RoutePayload::with_result(json!({ "id": "ABCDEFGH" }), json!({ "ssn": "555-12-3456" }));
        let mut bag = AttributeBag::new();
        let r = evaluate_post(
            &route,
            &mut bag,
            &mut payload,
            &pdp_arc(),
            &plugins(),
            &delegations(),
            &elicitations(),
        )
        .await;
        assert_eq!(r.decision, Decision::Allow);
        assert!(!r.args_modified, "evaluate_post must not touch args");
        assert!(r.result_modified, "result redact should have fired");
        // Args is untouched by evaluate_post.
        assert_eq!(payload.args["id"], json!("ABCDEFGH"));
        // Result was redacted.
        assert_eq!(payload.result.as_ref().unwrap()["ssn"], json!("[REDACTED]"));
    }

    #[tokio::test]
    async fn evaluate_pre_deny_halts_before_policy() {
        // Args has a type validator that fails → pre denies before policy runs.
        let mut route = CompiledRoute::new("test");
        route
            .args
            .push(field_rule("id", vec![Stage::Type(TypeCheck::Uuid)]));
        // Policy that would always deny if it ran — assert it doesn't.
        route.pre_invocation.push(Effect::from(Rule::single(
            Expression::Always,
            Effect::Deny {
                reason: Some("policy_should_not_run".into()),
                code: None,
            },
            "test.policy[0]",
        )));

        let mut payload = RoutePayload::new(json!({ "id": "not-a-uuid" }));
        let mut bag = AttributeBag::new();
        let r = evaluate_pre(
            &route,
            &mut bag,
            &mut payload,
            &pdp_arc(),
            &plugins(),
            &delegations(),
            &elicitations(),
        )
        .await;
        match r.decision {
            Decision::Deny { rule_source, .. } => {
                assert!(
                    rule_source.contains("test.id"),
                    "args denial got source {rule_source}"
                );
            },
            d => panic!("expected args-side Deny, got {d:?}"),
        }
    }

    #[tokio::test]
    async fn evaluate_route_skips_post_on_pre_deny() {
        // Wrapper preserves "deny halts before post" — proves the
        // refactor didn't regress evaluate_route's semantics.
        let mut route = CompiledRoute::new("test");
        route.pre_invocation.push(Effect::from(Rule::single(
            Expression::Always,
            Effect::Deny {
                reason: Some("policy_deny".into()),
                code: None,
            },
            "test.policy[0]",
        )));
        route
            .result
            .push(field_rule("ssn", vec![Stage::Redact { condition: None }]));
        route.post_invocation.push(Effect::Taint {
            label: "should_not_emit".into(),
            scopes: vec![TaintScope::Session],
        });

        let mut payload = RoutePayload::with_result(json!({}), json!({ "ssn": "555-12-3456" }));
        let mut bag = AttributeBag::new();
        let r = evaluate_route(
            &route,
            &mut bag,
            &mut payload,
            &pdp_arc(),
            &plugins(),
            &delegations(),
            &elicitations(),
        )
        .await;
        assert!(matches!(r.decision, Decision::Deny { .. }));
        assert!(!r.result_modified, "post must be skipped on pre-side Deny");
        // post_invocation never ran, so its taint never landed.
        assert!(r.taints.is_empty());
        // Result untouched.
        assert_eq!(
            payload.result.as_ref().unwrap()["ssn"],
            json!("555-12-3456")
        );
    }

    // ---- the result pipeline's remaining outcomes --------------------------
    //
    // The args phase covers Replace, Omit and Deny; the result phase only had
    // Replace. That asymmetry matters because the result phase is what runs on
    // data coming back from a tool, which is where an exfiltration control would
    // sit. Each outcome is checked to reach the payload, not just the decision.

    /// `omit` removes the key outright rather than blanking it. A reader of the
    /// response has to be unable to tell the field was ever there.
    #[tokio::test]
    async fn result_pipeline_omit_removes_the_key() {
        let mut route = CompiledRoute::new("ping");
        route.result.push(field_rule("ssn", vec![Stage::Omit]));
        let mut bag = AttributeBag::new();
        let mut payload =
            RoutePayload::with_result(json!({}), json!({ "ssn": "123-45-6789", "name": "alice" }));
        let r = evaluate_route(
            &route,
            &mut bag,
            &mut payload,
            &pdp_arc(),
            &plugins(),
            &delegations(),
            &elicitations(),
        )
        .await;
        assert_eq!(r.decision, Decision::Allow);
        assert!(r.result_modified);
        let result = payload.result.as_ref().unwrap();
        assert!(
            result.get("ssn").is_none(),
            "omit must remove the key, not blank it: {result}"
        );
        assert_eq!(result["name"], json!("alice"), "siblings are untouched");
    }

    /// A result-pipeline deny turns an otherwise-allowed call into a denial after
    /// the tool has already run. The decision has to carry the rule source, since
    /// that is what an operator reads to find which rule fired.
    #[tokio::test]
    async fn result_pipeline_deny_fails_the_call_and_names_the_rule() {
        let mut route = CompiledRoute::new("ping");
        route.result.push(field_rule(
            "ssn",
            vec![Stage::Length {
                min: Some(1),
                max: Some(3),
            }],
        ));
        let mut bag = AttributeBag::new();
        let mut payload = RoutePayload::with_result(json!({}), json!({ "ssn": "123-45-6789" }));
        let r = evaluate_route(
            &route,
            &mut bag,
            &mut payload,
            &pdp_arc(),
            &plugins(),
            &delegations(),
            &elicitations(),
        )
        .await;
        match r.decision {
            Decision::Deny {
                reason,
                rule_source,
            } => {
                assert!(
                    reason.unwrap_or_default().contains("length"),
                    "the reason must say what failed"
                );
                assert_eq!(rule_source, "test.ssn", "and which rule it was");
            },
            other => panic!("expected a Deny from the result pipeline, got {other:?}"),
        }
        assert!(
            r.constraints.is_empty(),
            "a result deny short-circuits before restrict, so no constraints"
        );
    }

    /// A rule naming a field the result does not carry is skipped, not an error.
    /// Denying on absence would break every route whose tool returns an optional
    /// field.
    #[tokio::test]
    async fn a_result_rule_for_an_absent_field_is_skipped() {
        let mut route = CompiledRoute::new("ping");
        route.result.push(field_rule(
            "missing",
            vec![Stage::Redact { condition: None }],
        ));
        let mut bag = AttributeBag::new();
        let mut payload = RoutePayload::with_result(json!({}), json!({ "name": "alice" }));
        let r = evaluate_route(
            &route,
            &mut bag,
            &mut payload,
            &pdp_arc(),
            &plugins(),
            &delegations(),
            &elicitations(),
        )
        .await;
        assert_eq!(r.decision, Decision::Allow);
        assert!(
            !r.result_modified,
            "nothing matched, so nothing was rewritten"
        );
    }

    // ---- dotted-path helpers ----------------------------------------------

    /// `set_dotted` and `remove_dotted` are how a pipeline reaches a nested
    /// field. Both report whether they changed anything, and that boolean is what
    /// sets `result_modified`, so a wrong answer there misreports the response as
    /// untouched.
    #[test]
    fn dotted_helpers_reach_nested_fields_and_report_whether_they_changed_it() {
        let mut v = json!({ "outer": { "inner": "old" }, "flat": 1 });
        assert!(set_dotted(&mut v, "outer.inner", json!("new")));
        assert_eq!(v["outer"]["inner"], json!("new"));
        assert!(remove_dotted(&mut v, "outer.inner"));
        assert!(v["outer"].get("inner").is_none());
    }

    #[test]
    fn dotted_helpers_decline_paths_that_do_not_exist() {
        let mut v = json!({ "flat": 1 });
        assert!(
            !set_dotted(&mut v, "nope.inner", json!("x")),
            "a missing parent is not created"
        );
        assert!(
            !remove_dotted(&mut v, "nope.inner"),
            "removing through a missing parent reports no change"
        );
        assert!(
            !remove_dotted(&mut v, "flat.inner"),
            "a scalar parent cannot be traversed"
        );
        assert!(
            !set_dotted(&mut v, "flat.inner", json!("x")),
            "nor written through"
        );
    }
    #[tokio::test]
    async fn omissions_evaluate_every_array_element_in_both_phases() {
        let values = serde_json::Value::Array((0..12).map(|index| json!(index)).collect());
        let stages = vec![Stage::Redact { condition: None }, Stage::Omit];
        let mut route = CompiledRoute::new("arrays");
        route.args.push(field_rule("**", stages.clone()));
        route.result.push(field_rule("**", stages));
        let mut payload = RoutePayload::with_result(values.clone(), values);
        let decision = evaluate_route(
            &route,
            &mut AttributeBag::new(),
            &mut payload,
            &pdp_arc(),
            &plugins(),
            &delegations(),
            &elicitations(),
        )
        .await;
        assert_eq!(decision.decision, Decision::Allow);
        assert_eq!(
            payload.args,
            json!([]),
            "omission must not skip shifted request elements"
        );
        assert_eq!(
            payload.result,
            Some(json!([])),
            "omission must not skip shifted response elements"
        );
    }

    #[tokio::test]
    async fn omissions_remove_nested_array_leaves_under_mixed_object_keys() {
        let values = json!({"2": [[1, 2], [3, 4]], "10": [[5, 6]], "1a": [[7, 8]]});
        let mut route = CompiledRoute::new("nested-arrays");
        route.result.push(field_rule(
            "**.0",
            vec![Stage::Redact { condition: None }, Stage::Omit],
        ));
        let mut payload = RoutePayload::with_result(json!({}), values);
        let decision = evaluate_post(
            &route,
            &mut AttributeBag::new(),
            &mut payload,
            &pdp_arc(),
            &plugins(),
            &delegations(),
            &elicitations(),
        )
        .await;
        assert_eq!(decision.decision, Decision::Allow);
        assert_eq!(
            payload.result,
            Some(json!({"2": [[4]], "10": [], "1a": []})),
            "nested removals must address original indexes and retain sibling keys"
        );
    }

    #[tokio::test]
    async fn zero_padded_array_paths_omit_each_selected_element_once() {
        let mut route = CompiledRoute::new("zero-padded-indexes");
        route.result.push(field_rule(
            "**.00.**",
            vec![Stage::Redact { condition: None }, Stage::Omit],
        ));
        let mut payload = RoutePayload::with_result(json!({}), json!([[1, 2], [3, 4]]));
        let decision = evaluate_post(
            &route,
            &mut AttributeBag::new(),
            &mut payload,
            &pdp_arc(),
            &plugins(),
            &delegations(),
            &elicitations(),
        )
        .await;
        assert_eq!(decision.decision, Decision::Allow);
        assert_eq!(payload.result, Some(json!([[4]])));
        assert_eq!(
            expand_field_paths(&json!({"00": [1]}), "00.00"),
            Some(vec!["00.0".to_owned()]),
            "object keys retain their spelling while array indexes are canonical"
        );
    }

    #[tokio::test]
    async fn omissions_preserve_plugin_order_and_original_values() {
        for request in [true, false] {
            let calls = Arc::new(std::sync::Mutex::new(Vec::new()));
            let recorder: Arc<dyn PluginInvoker> = Arc::new(OmissionRecorder {
                calls: Arc::clone(&calls),
                deny_at: None,
            });
            let mut route = CompiledRoute::new("order");
            let rule = field_rule(
                "**",
                vec![
                    Stage::Plugin {
                        name: "recorder".to_owned(),
                    },
                    Stage::Redact { condition: None },
                    Stage::Omit,
                ],
            );
            let mut payload = RoutePayload::with_result(json!([0, 1, 2]), json!([0, 1, 2]));
            let decision = if request {
                route.args.push(rule);
                evaluate_pre(
                    &route,
                    &mut AttributeBag::new(),
                    &mut payload,
                    &pdp_arc(),
                    &recorder,
                    &delegations(),
                    &elicitations(),
                )
                .await
            } else {
                route.result.push(rule);
                evaluate_post(
                    &route,
                    &mut AttributeBag::new(),
                    &mut payload,
                    &pdp_arc(),
                    &recorder,
                    &delegations(),
                    &elicitations(),
                )
                .await
            };
            assert_eq!(decision.decision, Decision::Allow);
            assert_eq!(
                *calls.lock().expect("recorder"),
                vec![json!([0, 1, 2]), json!(0), json!(1), json!(2)],
                "plugins must see the original values in their original evaluation order"
            );
        }
    }

    #[tokio::test]
    async fn an_omission_before_a_later_deny_is_retained() {
        let calls = Arc::new(std::sync::Mutex::new(Vec::new()));
        let recorder: Arc<dyn PluginInvoker> = Arc::new(OmissionRecorder {
            calls: Arc::clone(&calls),
            deny_at: Some(1),
        });
        let mut route = CompiledRoute::new("deny");
        route.result.push(field_rule(
            "**",
            vec![
                Stage::Plugin {
                    name: "recorder".to_owned(),
                },
                Stage::Redact { condition: None },
                Stage::Omit,
            ],
        ));
        let mut payload = RoutePayload::with_result(json!({}), json!([0, 1, 2]));
        let decision = evaluate_post(
            &route,
            &mut AttributeBag::new(),
            &mut payload,
            &pdp_arc(),
            &recorder,
            &delegations(),
            &elicitations(),
        )
        .await;
        assert!(matches!(decision.decision, Decision::Deny { .. }));
        assert!(
            decision.result_modified,
            "the earlier omission must still be reported"
        );
        assert_eq!(payload.result, Some(json!([1, 2])));
        assert_eq!(
            *calls.lock().expect("recorder"),
            vec![json!([0, 1, 2]), json!(0), json!(1)],
            "no plugin after the deny may run"
        );
    }

    #[tokio::test]
    async fn field_ops_preserve_omission_evaluation_order() {
        let calls = Arc::new(std::sync::Mutex::new(Vec::new()));
        let recorder: Arc<dyn PluginInvoker> = Arc::new(OmissionRecorder {
            calls: Arc::clone(&calls),
            deny_at: None,
        });
        let mut route = CompiledRoute::new("field-op");
        route.post_invocation.push(Effect::FieldOp {
            path: "result.**".to_owned(),
            stages: vec![
                Stage::Plugin {
                    name: "recorder".to_owned(),
                },
                Stage::Redact { condition: None },
                Stage::Omit,
            ],
        });
        let mut payload = RoutePayload::with_result(json!({}), json!([0, 1, 2]));
        let decision = evaluate_post(
            &route,
            &mut AttributeBag::new(),
            &mut payload,
            &pdp_arc(),
            &recorder,
            &delegations(),
            &elicitations(),
        )
        .await;
        assert_eq!(decision.decision, Decision::Allow);
        assert_eq!(payload.result, Some(json!([])));
        assert_eq!(
            *calls.lock().expect("recorder"),
            vec![json!([0, 1, 2]), json!(0), json!(1), json!(2)]
        );
    }

    #[tokio::test]
    async fn standalone_field_plugins_keep_the_existing_value_contract() {
        let calls = Arc::new(std::sync::Mutex::new(Vec::new()));
        let recorder: Arc<dyn PluginInvoker> = Arc::new(OmissionRecorder {
            calls: Arc::clone(&calls),
            deny_at: None,
        });
        let pipeline = Pipeline {
            stages: vec![
                Stage::Type(TypeCheck::Str),
                Stage::Plugin {
                    name: "recorder".to_owned(),
                },
            ],
        };
        let evaluation = crate::evaluator::evaluate_pipeline(
            &pipeline,
            &json!("plain text"),
            &AttributeBag::new(),
            &recorder,
            "body",
            DispatchPhase::Post,
        )
        .await;
        assert_eq!(evaluation.outcome, FieldOutcome::Pass);
        assert_eq!(*calls.lock().expect("recorder"), vec![json!("plain text")]);
    }

    #[tokio::test]
    async fn object_omissions_keep_their_existing_parent_behavior() {
        let calls = Arc::new(std::sync::Mutex::new(Vec::new()));
        let recorder: Arc<dyn PluginInvoker> = Arc::new(OmissionRecorder {
            calls: Arc::clone(&calls),
            deny_at: None,
        });
        let mut route = CompiledRoute::new("object");
        route.result.push(field_rule(
            "**",
            vec![
                Stage::Plugin {
                    name: "recorder".to_owned(),
                },
                Stage::Redact { condition: None },
                Stage::Omit,
            ],
        ));
        let mut payload = RoutePayload::with_result(json!({}), json!({"branch": {"name": "Ada"}}));
        let decision = evaluate_post(
            &route,
            &mut AttributeBag::new(),
            &mut payload,
            &pdp_arc(),
            &recorder,
            &delegations(),
            &elicitations(),
        )
        .await;
        assert_eq!(decision.decision, Decision::Allow);
        assert_eq!(
            *calls.lock().expect("recorder"),
            vec![json!({"branch": {"name": "Ada"}}), json!({"name": "Ada"})],
            "object-key omission must not introduce extra descendant plugin calls"
        );
        assert_eq!(payload.result, Some(json!({})));
    }

    // -----------------------------------------------------------------------------
    // Test Utilities
    // -----------------------------------------------------------------------------

    struct ReplaceAccount(serde_json::Value);

    #[async_trait]
    impl PluginInvoker for ReplaceAccount {
        async fn invoke(
            &self,
            _name: &str,
            _bag: &AttributeBag,
            _invocation: PluginInvocation<'_>,
        ) -> Result<PluginOutcome, PluginError> {
            Ok(PluginOutcome {
                modified_value: Some(self.0.clone()),
                ..PluginOutcome::allow()
            })
        }
    }

    #[tokio::test]
    async fn match_rules_check_new_fields_and_redact_the_replacement() {
        let mut rules = [
            field_rule(
                "account",
                vec![Stage::Plugin {
                    name: "replace".into(),
                }],
            ),
            field_rule("account.balance", vec![Stage::Type(TypeCheck::Int)]),
            field_rule("account.secret", vec![Stage::Redact { condition: None }]),
        ];
        for balance in [json!("invalid"), json!(42)] {
            let invoker: Arc<dyn PluginInvoker> =
                Arc::new(ReplaceAccount(json!({"balance": balance, "secret": "new"})));
            for original in [json!({}), json!({"balance": 0, "secret": "old"})] {
                rules.reverse();
                let mut root = json!({"account": original});
                let outcome = evaluate_match_field_rules(
                    &rules,
                    &mut root,
                    &AttributeBag::new(),
                    &invoker,
                    DispatchPhase::Pre,
                    FieldSide::Result,
                )
                .await;
                if balance.is_number() {
                    assert_eq!(outcome.deny, None);
                    assert_eq!(
                        root,
                        json!({"account": {"balance": 42, "secret": "[REDACTED]"}})
                    );
                } else {
                    assert!(matches!(
                        outcome.deny,
                        Some(Decision::Deny { rule_source, .. }) if rule_source == "test.account.balance"
                    ));
                }
            }
        }
    }

    #[tokio::test]
    async fn match_rules_keep_array_indices_stable_until_all_writes_are_known() {
        let rules = [
            field_rule("rows.0", vec![Stage::Omit]),
            field_rule("rows.1.ssn", vec![Stage::Redact { condition: None }]),
        ];
        let mut root = json!({"rows": [{}, {"ssn":"private"}, {"ssn":"public"}]});
        let outcome = evaluate_match_field_rules(
            &rules,
            &mut root,
            &AttributeBag::new(),
            &plugins(),
            DispatchPhase::Pre,
            FieldSide::Result,
        )
        .await;
        assert_eq!(outcome.deny, None);
        assert_eq!(
            root,
            json!({"rows": [{"ssn":"[REDACTED]"}, {"ssn":"public"}]})
        );
    }

    struct OmissionRecorder {
        calls: Arc<std::sync::Mutex<Vec<serde_json::Value>>>,
        deny_at: Option<i64>,
    }

    #[async_trait::async_trait]
    impl PluginInvoker for OmissionRecorder {
        async fn invoke(
            &self,
            _name: &str,
            _bag: &AttributeBag,
            invocation: crate::step::PluginInvocation<'_>,
        ) -> Result<crate::step::PluginOutcome, crate::step::PluginError> {
            let mut decision = Decision::Allow;
            if let crate::step::PluginInvocation::Field { value, .. } = invocation {
                self.calls.lock().expect("recorder").push(value.clone());
                if self.deny_at.is_some() && value.as_i64() == self.deny_at {
                    decision = Decision::Deny {
                        reason: Some("stop".to_owned()),
                        rule_source: "recorder".to_owned(),
                    };
                }
            }
            Ok(crate::step::PluginOutcome {
                decision,
                taints: Vec::new(),
                modified_value: None,
            })
        }
    }
}
