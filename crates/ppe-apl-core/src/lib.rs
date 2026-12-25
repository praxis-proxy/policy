// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

// APL core — Authorization Policy Language compiler + evaluator.
//
// This crate is the language nucleus. It does not depend on PPE directly;
// the bridge from praxis-policy-core extensions into the AttributeBag lives in
// `praxis-policy-apl-cmf`, and the `PolicyEvaluator` implementation lives in `praxis-policy-apl-runtime`.
//
// A Tokio runtime is required: `evaluate_pdp_contained` uses `tokio::spawn`.

//! APL — Authorization Policy Language.
//!
//! A Tokio runtime is required. `evaluate_pdp_contained` uses
//! `tokio::spawn`, which panics outside a runtime, so a host driving
//! the evaluator on a non-Tokio executor unwinds out of
//! `evaluate_effects` on every `Effect::Pdp` instead of failing closed.

/// External attribute sources loaded at config time.
pub mod attribute_source;
/// The flat attribute bag policies are evaluated against.
pub mod attributes;
/// The entries of an `authentication:` block, and their parser.
pub mod authentication;
/// Value constraints used by validation pipelines.
pub mod constraint;
/// Evaluates rules and effects against an attribute bag.
pub mod evaluator;
/// Content-part `match:` entries.
pub mod match_entry;
/// Parses policy documents into the rule and step forms below.
pub mod parser;
/// Field pipelines: the validate, mask, and redact stages.
pub mod pipeline;
/// Plugin declarations and their per-route overrides.
pub mod plugin_decl;
// Documented by its own inner doc comment.
pub mod redact;
/// A compiled route and the phases it runs.
pub mod route;
/// Rules, predicates, and effects.
pub mod rules;
/// Steps: plugin calls, delegation, taint, and decision point calls.
pub mod step;

/// The one reader for a quoted literal, and the one rule for escapes inside one.
mod lexical;

/// A PDP resolver that panics, errors, or hangs on demand. Behind `test-util`.
#[cfg(feature = "test-util")]
pub mod fault_testing;
/// Test scaffolding, behind the `test-util` feature.
#[cfg(feature = "test-util")]
pub mod test_util;

pub use attribute_source::{AttributeError, AttributeSource, AttributeTree};
pub use attributes::{AttributeBag, AttributeExtractor, AttributeValue};
pub use authentication::{
    AuthenticationCondition, AuthenticationEntry, AuthenticationParseError, Branch,
    FirstApplicable, IdentitySlot, ResolverStep, condition_key_allowed, parse_authentication_entry,
};
pub use evaluator::{
    ConditionError, Decision, FieldOutcome, PipelineEvaluation, evaluate_condition,
    evaluate_condition_contained, evaluate_effects, evaluate_pipeline, evaluate_rules,
};
pub use match_entry::{ContentKind, MatchEntry};
pub use parser::{
    ParseError, RouteYaml, compile_policy_block_value, parse_pipeline, parse_predicate, parse_rule,
};
pub use pipeline::{FieldRule, Pipeline, ScanKind, Stage, TaintEvent, TaintScope, TypeCheck};
pub use plugin_decl::{
    CapsView, EffectivePlugin, PluginDeclaration, PluginOverride, PluginRegistry,
};
pub use route::{
    ARGS_DOTTED_FIELD_CODE, EVALUATION_BUDGET_EXCEEDED_CODE, EVALUATION_CAPACITY_EXCEEDED_CODE,
    INPUT_TOO_DEEP_CODE, KeyTooDeep, LLM_REQUEST_MISSING_CODE, MAX_STRUCTURED_DEPTH,
    RESULT_DOTTED_FIELD_CODE, RouteDecision, RoutePayload, StructuredInput, evaluate_post,
    evaluate_pre, evaluate_route, get_dotted,
};
pub use rules::{
    CompareOp, CompiledRoute, Condition, DenyResponse, Effect, Expression, Literal, Phase,
    PhaseSet, Rule,
};
pub use step::{
    AutoApprovingElicitor, DelegateStep, DelegationError, DelegationInvoker, DelegationOutcome,
    DispatchPhase, ElicitKind, ElicitStep, ElicitationDispatch, ElicitationError,
    ElicitationInvoker, ElicitationOutcome, ElicitationStatus, ElicitationValidation,
    NoopDelegationInvoker, NoopElicitationInvoker, PdpCall, PdpDecision, PdpDialect, PdpError,
    PdpResolver, PendingElicitation, PluginError, PluginInvocation, PluginInvoker, PluginOutcome,
    StructuredInputAvailability, delegation_bag_keys, elicitation_bag_keys,
};
