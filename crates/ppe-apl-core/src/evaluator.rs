// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

// APL evaluator — walks the IR against an AttributeBag and returns a Decision.
//
// The evaluator is sync. Missing attributes resolve to `false` for
// presence, equality, membership, and order; operator type mismatches on
// equality and membership resolve to `false`. `!=` is the exception: an
// absent key is not equal to a concrete value, so `NotEq` is true,
// matching `!(x == y)`. A deny rule written as `subject.role != "admin"`
// therefore fires when the role is missing rather than falling through
// to Allow.
//
// Order comparison on a *present* value that is not a finite number is
// not a boolean. `false` skips a deny rule; `true` inverts under `!`.
// A definite sibling can settle `&` or `|` without coercing the comparison.
// Otherwise the phase Denies with a fail-closed reason. The same goes for
// `contains`, `in` and `not in` when a present value cannot be searched or
// looked up.
// The host drives the four phases separately by calling `evaluate_rules` once
// per declared phase — phase orchestration lives in `praxis-policy-apl-runtime`.
//
// Semantics:
//   - operators, actions, require
//   - native fast-path, sync inside async outer
//
// Verus proves how `&`, `|`, and `!` combine answers in both evaluators, also
// when a comparison has no answer. What one comparison answers is tested.

#[cfg(verus)]
mod proofs;
#[cfg(verus)]
mod trusted;
#[cfg(verus)]
use proofs::*;
#[cfg(verus)]
use vstd::prelude::*;

#[cfg(verus)]
verus! {

broadcast use {holds_given_by_its_parts, is_answerable_by_its_parts};

} // verus!

use std::borrow::Cow;
use std::sync::Arc;
use std::time::Duration;

use crate::attributes::{AttributeBag, AttributeValue, NotAPathSegment};
use crate::pipeline::{Pipeline, ScanKind, Stage, TaintEvent, TaintScope, TypeCheck};
use crate::route::Hidden;
use crate::rules::{CompareOp, Condition, Effect, Expression, Literal, Rule};
use crate::step::{FieldAfterPlugins, FieldLocation, PdpResolver, PluginInvocation, PluginInvoker};

/// What stands in the place of a value that a rule redacted.
pub(crate) const REDACTED: &str = "[REDACTED]";

/// Outcome of evaluating a phase's rule list.
#[derive(Debug, Clone, PartialEq)]
pub enum Decision {
    /// No `deny` rule fired. Pipeline proceeds.
    Allow,
    /// A `deny` rule fired. Pipeline halts.
    Deny {
        /// Why the phase denied, when it did.
        reason: Option<String>,
        /// `Rule.source` of the rule that produced the deny — for audit logs.
        rule_source: String,
    },
}

/// Evaluate a phase's rules against the bag.
///
/// Spec semantics:
/// - First `deny` halts; subsequent rules / effects don't run.
/// - `allow` effects *do not* short-circuit — evaluation continues to
///   the next effect (then to the next rule).
/// - If no rule denies, the phase resolves to `Decision::Allow`.
///
/// Sync fast path — only handles control effects (`Allow` / `Deny`).
/// Rules containing `Plugin` / `Delegate` / `Taint` effects must go
/// through `evaluate_steps` instead, which has the async invoker
/// traits wired up. This function silently skips non-control effects
/// so a rule list mixed with `Plugin` still terminates cleanly on a
/// later `Deny` — but the side effects don't fire. Caller's job to
/// pick the right entry point for the effects in the rules.
pub fn evaluate_rules(rules: &[Rule], bag: &AttributeBag) -> Decision {
    for rule in rules {
        match eval_expression(&rule.condition, bag) {
            Ok(false) => continue,
            // The condition could not be evaluated. Skipping the rule
            // would fall through to Allow; firing it as `true` would
            // invert under `!`. Deny the phase.
            Err(err) => {
                return Decision::Deny {
                    reason: Some(err.reason()),
                    rule_source: rule.source.clone(),
                };
            },
            Ok(true) => {},
        }
        for effect in &rule.effects {
            match effect {
                Effect::Allow => continue,
                Effect::Deny { reason, code } => {
                    // `code` override on the effect takes precedence
                    // over the auto-generated rule source position,
                    // so author-stable categories survive YAML edits.
                    let rule_source = code.clone().unwrap_or_else(|| rule.source.clone());
                    return Decision::Deny {
                        reason: reason.clone(),
                        rule_source,
                    };
                },
                // Plugin / Delegate / Taint require the async step
                // path; ignore here. See doc comment above.
                _ => continue,
            }
        }
    }
    Decision::Allow
}

/// An authentication condition that could not be evaluated.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{reason}")]
pub struct ConditionError {
    /// Why evaluation failed.
    pub reason: String,
}

impl ConditionError {
    /// A condition error with `reason`.
    pub fn new(reason: impl Into<String>) -> Self {
        Self {
            reason: reason.into(),
        }
    }
}

/// Evaluate an authentication condition.
///
/// Authorization lets a definite operand settle `&` and `|` even when another
/// operand errors. A condition does not: it chooses which credential to
/// trust, so every operand is evaluated and any error is the result, whatever
/// the order of the operands. `!` passes an error through.
///
/// # Errors
///
/// Returns [`ConditionError`] when any operand cannot be evaluated.
pub fn evaluate_condition(expr: &Expression, bag: &AttributeBag) -> Result<bool, ConditionError> {
    eval_strict(expr, bag).map_err(|err| ConditionError::new(err.reason()))
}

#[cfg_attr(verus, verus_spec(result =>
    ensures
        result is Ok <==> is_answerable(*expr, *bag),
        result is Ok ==> forall|guess: spec_fn(Condition) -> bool| result->Ok_0 == #[trigger] holds_given(*expr, *bag, guess),
    decreases *expr,
))]
fn eval_strict(expr: &Expression, bag: &AttributeBag) -> Result<bool, Unorderable> {
    match expr {
        Expression::Condition(c) => eval_condition(c, bag),
        Expression::And(parts) => eval_strict_and(parts, bag),
        Expression::Or(parts) => eval_strict_or(parts, bag),
        Expression::Not(inner) => Ok(!eval_strict(inner, bag)?),
        Expression::Always => Ok(true),
    }
}

/// Whether a stage with this condition runs. The answer is the one that [`hide`]
/// gets, except that it is also `true` where `hide` denies.
pub(crate) fn may_hold(expr: &Expression, bag: &AttributeBag) -> bool {
    eval_expression(expr, bag).unwrap_or(true)
}

#[cfg_attr(verus, verus_spec(result =>
    ensures
        result is Ok <==> forall|i: int| 0 <= i < parts@.len() ==> #[trigger] is_answerable(parts@[i], *bag),
        result is Ok ==> forall|whole: Expression, guess: spec_fn(Condition) -> bool| is_all_of(whole, parts@)
            ==> result->Ok_0 == #[trigger] holds_given(whole, *bag, guess),
    decreases parts@,
))]
fn eval_strict_and(parts: &[Expression], bag: &AttributeBag) -> Result<bool, Unorderable> {
    let mut all = true;
    #[cfg_attr(verus, verus_spec(it =>
        invariant
            it.seq().len() == parts@.len(),
            forall|i: int| 0 <= i < parts@.len() ==> *(#[trigger] it.seq()[i]) == parts@[i],
            forall|i: int| 0 <= i < it.index@ ==> #[trigger] is_answerable(parts@[i], *bag),
            all ==> forall|i: int, guess: spec_fn(Condition) -> bool| 0 <= i < it.index@
                ==> #[trigger] holds_given(parts@[i], *bag, guess) == true,
            !all ==> exists|i: int| 0 <= i < it.index@
                && #[trigger] is_settled(parts@[i], *bag, false),
    ))]
    for part in parts {
        // Every part is evaluated, also after one that settles the answer, so no
        // part without an answer is missed.
        let holds = eval_strict(part, bag)?;
        #[cfg(verus)]
        proof! {
            assert(is_settled(parts@[it.index@], *bag, holds));
        }
        all = holds && all;
    }
    Ok(all)
}

#[cfg_attr(verus, verus_spec(result =>
    ensures
        result is Ok <==> forall|i: int| 0 <= i < parts@.len() ==> #[trigger] is_answerable(parts@[i], *bag),
        result is Ok ==> forall|whole: Expression, guess: spec_fn(Condition) -> bool| is_any_of(whole, parts@)
            ==> result->Ok_0 == #[trigger] holds_given(whole, *bag, guess),
    decreases parts@,
))]
fn eval_strict_or(parts: &[Expression], bag: &AttributeBag) -> Result<bool, Unorderable> {
    let mut any = false;
    #[cfg_attr(verus, verus_spec(it =>
        invariant
            it.seq().len() == parts@.len(),
            forall|i: int| 0 <= i < parts@.len() ==> *(#[trigger] it.seq()[i]) == parts@[i],
            forall|i: int| 0 <= i < it.index@ ==> #[trigger] is_answerable(parts@[i], *bag),
            !any ==> forall|i: int, guess: spec_fn(Condition) -> bool| 0 <= i < it.index@
                ==> #[trigger] holds_given(parts@[i], *bag, guess) == false,
            any ==> exists|i: int| 0 <= i < it.index@
                && #[trigger] is_settled(parts@[i], *bag, true),
    ))]
    for part in parts {
        let holds = eval_strict(part, bag)?;
        #[cfg(verus)]
        proof! {
            assert(is_settled(parts@[it.index@], *bag, holds));
        }
        any = holds || any;
    }
    Ok(any)
}

#[cfg_attr(verus, verus_spec(result =>
    ensures
        result is Ok ==> forall|guess: spec_fn(Condition) -> bool| result->Ok_0 == #[trigger] holds_given(*expr, *bag, guess),
        result is Err ==> !is_answerable(*expr, *bag),
    decreases *expr,
))]
fn eval_expression(expr: &Expression, bag: &AttributeBag) -> Result<bool, Unorderable> {
    match expr {
        Expression::Condition(c) => eval_condition(c, bag),
        // A definite operand settles the combinator. `?` here used to abort
        // on the first unorderable sibling, so `unknown & false` denied when
        // written one way and allowed when swapped.
        Expression::And(parts) => eval_and(parts, bag),
        Expression::Or(parts) => eval_or(parts, bag),
        // `?` keeps Unorderable from inverting into a permit.
        Expression::Not(inner) => Ok(!eval_expression(inner, bag)?),
        Expression::Always => Ok(true),
    }
}

#[cfg_attr(verus, verus_spec(result =>
    ensures
        result is Ok ==> forall|whole: Expression, guess: spec_fn(Condition) -> bool| is_all_of(whole, parts@)
            ==> result->Ok_0 == #[trigger] holds_given(whole, *bag, guess),
        result is Err ==> exists|i: int| 0 <= i < parts@.len() && !#[trigger] is_answerable(parts@[i], *bag),
    decreases parts@,
))]
fn eval_and(parts: &[Expression], bag: &AttributeBag) -> Result<bool, Unorderable> {
    let mut pending = None;
    #[cfg_attr(verus, verus_spec(it =>
        invariant
            it.seq().len() == parts@.len(),
            forall|i: int| 0 <= i < parts@.len() ==> *(#[trigger] it.seq()[i]) == parts@[i],
            pending is None ==> forall|i: int, guess: spec_fn(Condition) -> bool| 0 <= i < it.index@
                ==> #[trigger] holds_given(parts@[i], *bag, guess) == true,
            pending is Some ==> exists|i: int| 0 <= i < parts@.len() && !#[trigger] is_answerable(parts@[i], *bag),
    ))]
    for e in parts {
        match eval_expression(e, bag) {
            Ok(false) => return Ok(false),
            Ok(true) => {},
            Err(err) => {
                if pending.is_none() {
                    pending = Some(err);
                }
            },
        }
    }
    match pending {
        Some(err) => Err(err),
        None => Ok(true),
    }
}

#[cfg_attr(verus, verus_spec(result =>
    ensures
        result is Ok ==> forall|whole: Expression, guess: spec_fn(Condition) -> bool| is_any_of(whole, parts@)
            ==> result->Ok_0 == #[trigger] holds_given(whole, *bag, guess),
        result is Err ==> exists|i: int| 0 <= i < parts@.len() && !#[trigger] is_answerable(parts@[i], *bag),
    decreases parts@,
))]
fn eval_or(parts: &[Expression], bag: &AttributeBag) -> Result<bool, Unorderable> {
    let mut pending = None;
    #[cfg_attr(verus, verus_spec(it =>
        invariant
            it.seq().len() == parts@.len(),
            forall|i: int| 0 <= i < parts@.len() ==> *(#[trigger] it.seq()[i]) == parts@[i],
            pending is None ==> forall|i: int, guess: spec_fn(Condition) -> bool| 0 <= i < it.index@
                ==> #[trigger] holds_given(parts@[i], *bag, guess) == false,
            pending is Some ==> exists|i: int| 0 <= i < parts@.len() && !#[trigger] is_answerable(parts@[i], *bag),
    ))]
    for e in parts {
        match eval_expression(e, bag) {
            Ok(true) => return Ok(true),
            Ok(false) => {},
            Err(err) => {
                if pending.is_none() {
                    pending = Some(err);
                }
            },
        }
    }
    match pending {
        Some(err) => Err(err),
        None => Ok(false),
    }
}

fn eval_condition(cond: &Condition, bag: &AttributeBag) -> Result<bool, Unorderable> {
    match cond {
        // An unresolvable interpolated path (a missing request value) is
        // treated as an absent key: `IsTrue`/`Exists`/`Comparison` are
        // false, but `IsFalse` is true (absent is falsy — keeps
        // `require(...)` fail-closed when the keyed lookup can't resolve).
        Condition::IsTrue { key } => is_true(key, bag),
        Condition::IsFalse { key } => Ok(!is_true(key, bag)?),
        Condition::Exists { key } => Ok(resolve(key, bag)?
            .map(|k| bag.contains(&k))
            .unwrap_or(false)),
        Condition::Comparison { key, op, value } => match resolve(key, bag)? {
            Some(k) => eval_comparison(&k, *op, value, bag),
            // An unresolvable interpolated path is an absent key.
            None => Ok(matches!(*op, CompareOp::NotEq)),
        },
        Condition::InSet {
            value_key,
            set_key,
            negate,
        } => {
            let in_set = match resolve(value_key, bag)?.zip(resolve(set_key, bag)?) {
                Some((vk, sk)) => match (bag.get(&vk), bag.get(&sk)) {
                    // As for `contains`: whoever writes the list could lift a
                    // deny rule by adding `{}` to it.
                    (Some(_), Some(list)) if is_unsearchable(&sk, list, bag) => {
                        return Err(Unorderable {
                            key: sk.into_owned(),
                            why: UNSEARCHABLE,
                        });
                    },
                    // Whoever sends the value picks its type, so one that
                    // cannot be looked up is not an answer either.
                    (Some(value), Some(AttributeValue::StringSet(set))) => {
                        let Some(text) = list_item_text(value) else {
                            return Err(Unorderable {
                                key: vk.into_owned(),
                                why: NOT_AN_ITEM,
                            });
                        };
                        set.contains(text.as_ref())
                    },
                    _ => false, // missing key, or `sk` is not a list → not in set
                },
                None => false, // an interpolated key didn't resolve
            };
            Ok(if *negate { !in_set } else { in_set })
        },
    }
}

/// The bag key that `key` names, or `None` if it goes through an absent value.
/// A key with more than one value cannot be read, whatever the question.
fn resolve<'a>(key: &'a str, bag: &AttributeBag) -> Result<Option<Cow<'a, str>>, Unorderable> {
    let key = bag
        .lookup_key(key)
        .map_err(|NotAPathSegment(inner)| Unorderable {
            key: inner.to_owned(),
            why: NOT_A_SEGMENT,
        })?;
    match key {
        Some(key) if bag.is_ambiguous(&key) => Err(Unorderable {
            key: key.into_owned(),
            why: AMBIGUOUS,
        }),
        key => Ok(key),
    }
}

/// Whether the Boolean at `key` is true. An absent one is not. "No" for a value
/// of another type would let a caller lift `args.flag: deny` by sending
/// `"true"`, and "yes" would let `"no"` satisfy `require(args.flag)`.
fn is_true(key: &str, bag: &AttributeBag) -> Result<bool, Unorderable> {
    let Some(key) = resolve(key, bag)? else {
        return Ok(false);
    };
    match bag.get(&key) {
        None => Ok(false),
        Some(AttributeValue::Bool(value)) => Ok(*value),
        Some(_) => Err(Unorderable {
            key: key.into_owned(),
            why: NOT_A_BOOLEAN,
        }),
    }
}

/// Whether the list at `key` was not kept, or holds a number that may have been
/// rounded, so that what it holds is not known.
fn is_unsearchable(key: &str, list: &AttributeValue, bag: &AttributeBag) -> bool {
    matches!(list, AttributeValue::NonScalar) || bag.is_rounded_list(key)
}

/// `value` as a list keeps it, or `None` if it has no exact form there. A list
/// keeps numbers and Booleans as text, so `5` and `5.0` are both looked up as
/// `"5"`.
fn list_item_text(value: &AttributeValue) -> Option<Cow<'_, str>> {
    match value {
        AttributeValue::String(s) => Some(Cow::Borrowed(s)),
        AttributeValue::Int(i) => Some(Cow::Owned(i.to_string())),
        AttributeValue::Bool(b) => Some(Cow::Owned(b.to_string())),
        AttributeValue::Float(f) => whole_number_text(*f).map(Cow::Owned),
        AttributeValue::StringSet(_) | AttributeValue::NonScalar => None,
    }
}

/// As [`list_item_text`], for a value that the policy names.
pub(crate) fn literal_item_text(literal: &Literal) -> Option<Cow<'_, str>> {
    match literal {
        Literal::String(s) => Some(Cow::Borrowed(s)),
        Literal::Int(i) => Some(Cow::Owned(i.to_string())),
        Literal::Bool(b) => Some(Cow::Owned(b.to_string())),
        Literal::Float(f) => whole_number_text(*f).map(Cow::Owned),
    }
}

/// `f` as a list keeps it, or `None` for a fraction, and past 2^53, where a
/// float may stand for a neighbor.
#[allow(
    clippy::cast_possible_truncation,
    clippy::cast_precision_loss,
    reason = "`f` is whole and below 2^53, so the casts are exact"
)]
fn whole_number_text(f: f64) -> Option<String> {
    (f.fract() == 0.0 && f.abs() < F64_EXACT_INT_BOUND as f64).then(|| (f as i64).to_string())
}

fn eval_comparison(
    key: &str,
    op: CompareOp,
    lit: &Literal,
    bag: &AttributeBag,
) -> Result<bool, Unorderable> {
    let attr = match bag.get(key) {
        Some(v) => v,
        // Missing is false for every operator except `!=`. Treating
        // `NotEq` as false here broke duality with `!(x == y)` and let
        // `role != "admin": deny` fall through to Allow when `role` was
        // omitted.
        None => return Ok(matches!(op, CompareOp::NotEq)),
    };

    match op {
        CompareOp::Contains => match (attr, lit) {
            // "No" would let a caller lift a deny rule by adding `{}` to the
            // list.
            _ if is_unsearchable(key, attr, bag) => Err(Unorderable {
                key: key.to_owned(),
                why: UNSEARCHABLE,
            }),
            (AttributeValue::StringSet(list), _) => match literal_item_text(lit) {
                Some(text) => Ok(list.contains(text.as_ref())),
                None => Err(Unorderable {
                    key: key.to_owned(),
                    why: NOT_A_LITERAL_ITEM,
                }),
            },
            _ => Ok(false),
        },
        CompareOp::StartsWith => Ok(match (attr, lit) {
            (AttributeValue::String(value), Literal::String(prefix)) => value.starts_with(prefix),
            _ => false,
        }),
        CompareOp::Eq | CompareOp::NotEq => {
            // The caller picks how a number is written, so a rounded one that
            // meets the literal could be the number a deny rule names.
            if may_be_equal_by_rounding(attr, lit) {
                return Err(Unorderable {
                    key: key.to_owned(),
                    why: INEXACT,
                });
            }
            Ok(values_eq(attr, lit) == matches!(op, CompareOp::Eq))
        },
        CompareOp::Gt => order_compare(key, attr, lit, OrderOp::Gt),
        CompareOp::GtEq => order_compare(key, attr, lit, OrderOp::GtEq),
        CompareOp::Lt => order_compare(key, attr, lit, OrderOp::Lt),
        CompareOp::LtEq => order_compare(key, attr, lit, OrderOp::LtEq),
    }
}

fn order_compare(
    key: &str,
    attr: &AttributeValue,
    lit: &Literal,
    op: OrderOp,
) -> Result<bool, Unorderable> {
    numeric_compare(attr, lit, op).map_err(|()| Unorderable {
        key: key.to_owned(),
        why: INEXACT,
    })
}

/// A comparison was applied to a value that cannot be compared
/// exactly, or searched. There is no boolean that is safe to return: `false` skips
/// a deny rule, `true` inverts under `!`. The phase Denies instead.
#[cfg_attr(verus, verus_verify(external_derive))]
#[derive(Debug)]
struct Unorderable {
    key: String,
    why: &'static str,
}

const INEXACT: &str = "value is not a finite number, or is too large to compare exactly";
const UNSEARCHABLE: &str =
    "value is not a list of plain, exact values that `contains` or `in` can search";
const AMBIGUOUS: &str = "the request gives it more than one value";
const NOT_A_BOOLEAN: &str = "value is not a Boolean, which a path on its own must be";
const NOT_A_SEGMENT: &str = "value cannot be looked up exactly between `[` and `]`";
const NOT_AN_ITEM: &str = "value is not text, a whole number or a Boolean that `in` can look up";
const NOT_A_LITERAL_ITEM: &str =
    "the policy does not name text, a whole number or a Boolean that `contains` can look up";

impl Unorderable {
    fn reason(&self) -> String {
        format!(
            "comparison on `{}` failed (fail-closed): {}",
            self.key, self.why
        )
    }
}

/// The four ordering operators, split out of [`CompareOp`] so the numeric
/// comparison cannot be handed an operator it has no meaning for.
///
/// The alternative is a catch-all arm in `numeric_compare`, and there is no
/// safe value for it to return: `false` reads as "the comparison did not hold",
/// which under a negation or inside a deny rule resolves toward permit. Naming
/// the four in the type makes the match exhaustive, so the compiler proves what
/// a panicking catch-all could only assert. `eval_comparison` above is the only
/// construction site, and its match already discriminates on exactly these.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OrderOp {
    Gt,
    GtEq,
    Lt,
    LtEq,
}

fn values_eq(attr: &AttributeValue, lit: &Literal) -> bool {
    match (attr, lit) {
        (AttributeValue::Bool(a), Literal::Bool(b)) => a == b,
        (AttributeValue::Int(a), Literal::Int(b)) => a == b,
        (AttributeValue::Float(a), Literal::Float(b)) => a == b,
        (AttributeValue::String(a), Literal::String(b)) => a == b,
        (AttributeValue::Int(a), Literal::Float(b)) => int_eq_float(*a, *b),
        (AttributeValue::Float(a), Literal::Int(b)) => int_eq_float(*b, *a),
        _ => false,
    }
}

/// Whether `attr` and `lit` are numbers, at least one of them a float, that
/// only rounding may have made equal. An integer is rounded here as a float
/// that was sent in its place would have been.
#[allow(
    clippy::cast_precision_loss,
    reason = "the rounding is what is being asked about"
)]
fn may_be_equal_by_rounding(attr: &AttributeValue, lit: &Literal) -> bool {
    match (attr, lit) {
        (AttributeValue::Float(a), Literal::Float(b)) => may_have_rounded_together(*a, *b),
        (AttributeValue::Int(a), Literal::Float(b)) => may_have_rounded_together(*a as f64, *b),
        (AttributeValue::Float(a), Literal::Int(b)) => may_have_rounded_together(*a, *b as f64),
        _ => false,
    }
}

/// Exact mixed equality: `f` must be a whole number in the `i64` range that
/// converts back to `i`. [`may_be_equal_by_rounding`] has taken out the pairs
/// that this cannot tell apart. `NaN` and infinities equal no integer; `-0.0`
/// equals `0`.
#[allow(
    clippy::cast_possible_truncation,
    reason = "`f` is whole and inside the i64 range, so the cast is exact"
)]
fn int_eq_float(i: i64, f: f64) -> bool {
    // 2^63: the i64 range is [-2^63, 2^63), and both ends are exact doubles.
    const I64_END: f64 = 9.223_372_036_854_776e18;
    f.fract() == 0.0 && (-I64_END..I64_END).contains(&f) && f as i64 == i
}

fn numeric_compare(attr: &AttributeValue, lit: &Literal, op: OrderOp) -> Result<bool, ()> {
    // Integer pairs compare exactly, without going through f64 first. Above
    // 2^53 a double cannot represent every i64, so distinct integers collapse
    // onto the same value and an ordering test answers the wrong way. This is
    // the common shape in practice (`args.amount > 10000`), and it is the one
    // where an exact answer is available for free.
    if let (AttributeValue::Int(a), Literal::Int(b)) = (attr, lit) {
        return Ok(match op {
            OrderOp::Gt => a > b,
            OrderOp::GtEq => a >= b,
            OrderOp::Lt => a < b,
            OrderOp::LtEq => a <= b,
        });
    }

    // Every other combination needs a common type, and f64 is it. Numeric-looking
    // strings are coerced — LLM tool arguments routinely arrive as strings
    // (e.g. `"amount": "25000"`), and a policy author writing
    // `args.amount > 10000` plainly means a numeric comparison. A present
    // value that is not a finite number cannot be ordered: `Err` so the
    // phase Denies rather than treating the comparison as false.
    //
    // Integers whose magnitude exceeds 2^53 are not exact as `f64`.
    // Coercing them for a mixed int/float compare would collapse distinct
    // amounts and a max-amount deny could skip. Those pairs are Unorderable
    // too, same as `NaN`.
    let a = coerce_f64_attr(attr).ok_or(())?;
    let b = coerce_f64_lit(lit).ok_or(())?;
    if may_have_rounded_together(a, b) {
        return Err(());
    }
    Ok(match op {
        OrderOp::Gt => a > b,
        OrderOp::GtEq => a >= b,
        OrderOp::Lt => a < b,
        OrderOp::LtEq => a <= b,
    })
}

/// Largest `|n|` for which every integer in `[-n, n]` is a distinct `f64`.
/// Above this, mixed int/float order would collapse distinct amounts.
const F64_EXACT_INT_BOUND: i64 = 9_007_199_254_740_992; // 2^53

/// Whether two floats are equal but may stand for different numbers. A string,
/// a literal or a JSON integer outside the `i64` range is rounded when it is
/// read as `f64`. Rounding keeps order, so two floats that differ are still
/// answered; past 2^53 two that are equal are not.
#[allow(
    clippy::float_cmp,
    clippy::cast_precision_loss,
    reason = "only values that rounding made identical are in question, and 2^53 is exact"
)]
fn may_have_rounded_together(a: f64, b: f64) -> bool {
    a == b && a.abs() >= F64_EXACT_INT_BOUND as f64
}

/// Convert `n` to `f64` only when the conversion is exact.
#[allow(
    clippy::cast_precision_loss,
    reason = "the bound below is the exact-integer range of f64"
)]
fn i64_as_exact_f64(n: i64) -> Option<f64> {
    (-F64_EXACT_INT_BOUND..=F64_EXACT_INT_BOUND)
        .contains(&n)
        .then_some(n as f64)
}

/// Coerce a bag attribute to `f64` for an order comparison: numbers pass
/// through; a string is parsed (numeric-looking strings only); anything
/// else is non-numeric.
///
/// Only reached for operand pairs that are not both integers, since
/// [`numeric_compare`] answers those exactly before coercing. Integers
/// outside [`F64_EXACT_INT_BOUND`] return `None` so the compare Denies
/// rather than rounding.
fn coerce_f64_attr(attr: &AttributeValue) -> Option<f64> {
    match attr {
        AttributeValue::Int(a) => i64_as_exact_f64(*a),
        AttributeValue::Float(a) => finite_f64(*a),
        AttributeValue::String(s) => coerce_f64_numeric_string(s),
        _ => None,
    }
}

/// Coerce a literal to `f64` for an order comparison. Same rules as
/// [`coerce_f64_attr`] so `args.x > "10"` works symmetrically.
fn coerce_f64_lit(lit: &Literal) -> Option<f64> {
    match lit {
        Literal::Int(b) => i64_as_exact_f64(*b),
        Literal::Float(b) => finite_f64(*b),
        Literal::String(s) => coerce_f64_numeric_string(s),
        _ => None,
    }
}

/// Parse a numeric-looking string for order comparison.
///
/// Integer spellings go through [`i64_as_exact_f64`]. `parse::<f64>()`
/// rounds `"9007199254740993"` onto 2^53, which is the same collapse the
/// `Int` arm refuses — LLM tool arguments arrive as strings, so that is
/// the operand shape the bound was written for. Other spellings parse as
/// `f64`, and [`may_have_rounded_together`] catches the ones that collapse.
fn coerce_f64_numeric_string(s: &str) -> Option<f64> {
    let s = s.trim();
    if let Ok(n) = s.parse::<i64>() {
        return i64_as_exact_f64(n);
    }
    s.parse::<f64>().ok().and_then(finite_f64)
}

/// `f64::from_str` accepts `NaN`, `inf`, and `-inf`. IEEE order is not
/// a boolean we can return: `NaN > 10000` and `-inf > 10000` are false
/// (a max-amount deny would skip), `inf > 10000` is true. Non-finite
/// and non-numeric both fail the coerce so the phase Denies.
fn finite_f64(f: f64) -> Option<f64> {
    f.is_finite().then_some(f)
}

/// Heuristic: does `s` look like a bag attribute reference (e.g.
/// `claim.manager`, `user.sub`) rather than a literal identity (e.g.
/// `alice@corp.com`, a bare username)? Used to decide whether an
/// unresolved elicitation `from` should fail closed (an attribute that
/// didn't resolve) or pass through as a literal.
///
/// A reference is a dotted path of identifier characters only — starts
/// with a letter and contains only `[A-Za-z0-9_.]` with at least one dot.
/// Literals like emails (contain `@`) or display names (contain spaces)
/// are excluded, so they still pass through verbatim.
fn looks_like_attribute_ref(s: &str) -> bool {
    s.contains('.')
        && s.starts_with(|c: char| c.is_ascii_alphabetic())
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.')
}

/// Walk an Effect list against the bag, dispatching PDP calls via `pdp`
/// and plugin invocations via `plugins`. Returns the phase's overall
/// decision.
///
/// Semantics:
/// - `Effect::When` — evaluate the condition; if true, run the body in
///   order with the same first-deny-wins logic.
/// - `Effect::Pdp` — call resolver; on Allow run `on_allow` reactions and
///   continue; on Deny run `on_deny` reactions and return the deny
///   (reactions can override with their own deny, but cannot turn a deny
///   into an allow).
/// - `Effect::Plugin` — invoke; Allow continues, Deny returns.
/// - `Effect::Delegate` — mint downstream credential; clears the previous
///   `delegation.granted.*` keys and writes them back only when a credential
///   was minted; deny-on-failure unless the step's `on_error` overrides.
/// - `Effect::Taint` — record the label; never halts.
/// - `Effect::FieldOp` — apply a pipe chain to `args.X` / `result.X`;
///   may set `args_modified` / `result_modified`.
/// - `Effect::Sequential` — run children in order, halt on first Deny.
/// - `Effect::Parallel` — run children concurrently, abort on first Deny.
/// - `Effect::Allow` — explicit no-op; continues the phase.
/// - `Effect::Deny` — halt with the supplied reason/code.
///
/// PDP / plugin errors map to a Deny with the error in the reason, per
/// the design's fail-closed default. `evaluate_steps`
/// is preserved as a deprecated alias that forwards here.
///
/// Requires a Tokio runtime: `Effect::Pdp` spawns the resolver call.
#[allow(clippy::too_many_arguments)]
pub async fn evaluate_effects(
    effects: &[Effect],
    bag: &mut AttributeBag,
    pdp: &Arc<dyn PdpResolver>,
    plugins: &Arc<dyn PluginInvoker>,
    delegations: &Arc<dyn crate::step::DelegationInvoker>,
    elicitations: &Arc<dyn crate::step::ElicitationInvoker>,
    phase: crate::step::DispatchPhase,
    payload: &mut crate::route::RoutePayload,
) -> StepsEvaluation {
    let mut taints: Vec<crate::pipeline::TaintEvent> = Vec::new();
    let mut constraints: Vec<crate::constraint::CandidateConstraint> = Vec::new();
    let mut args_modified = false;
    let mut result_modified = false;
    let mut pending: Option<crate::step::PendingElicitation> = None;
    for effect in effects {
        // Each top-level effect runs against the shared mutable state.
        // `Effect::When` / `Effect::Pdp` handle their own internal
        // walking via dispatch_effect's recursive call.
        let fallback_source = match effect {
            Effect::When { source, .. } | Effect::WhenPdp { source, .. } => source.as_str(),
            _ => "",
        };
        match Box::pin(dispatch_effect(
            effect,
            fallback_source,
            bag,
            pdp,
            plugins,
            delegations,
            elicitations,
            phase,
            &mut taints,
            &mut constraints,
            &mut args_modified,
            &mut result_modified,
            payload,
        ))
        .await
        {
            EffectOutcome::Continue => {},
            EffectOutcome::Halt(decision) => {
                return StepsEvaluation::deny(
                    decision,
                    taints,
                    constraints,
                    args_modified,
                    result_modified,
                );
            },
            EffectOutcome::Pending(bundle) => {
                // Suspend the phase: stop walking (sequential elicitation),
                // carry the bundle out. Decision stays Allow — the host
                // gates on `pending` being set, not on a deny.
                pending = Some(bundle);
                break;
            },
        }
    }
    StepsEvaluation {
        decision: Decision::Allow,
        taints,
        constraints,
        args_modified,
        result_modified,
        pending,
    }
}

/// Outcome of `evaluate_effects`: the phase's decision plus taints emitted
/// by any plugin steps that ran. Taints are accumulated even when the
/// phase ultimately denies — audit needs to see what the plugins
/// reported before the deny landed. Empty `taints` is the common case
/// (most steps are predicates / PDP calls, not label emitters).
///
/// `args_modified` / `result_modified` are set when an `Effect::FieldOp`
/// inside a `do:` body successfully mutated the route payload — the
/// orchestrator uses them to OR-into the route-level "did anything
/// change" signals so the host knows to re-serialize the body.
#[derive(Debug, Clone)]
pub struct StepsEvaluation {
    /// The verdict for the phase.
    pub decision: Decision,
    /// Labels accumulated while evaluating.
    pub taints: Vec<crate::pipeline::TaintEvent>,
    /// Backend candidate constraints emitted by any `restrict` effects
    /// that ran. Accumulated even when the phase ultimately denies (same
    /// discipline as `taints`). Empty in the common case — most phases
    /// have no `restrict`. A higher layer (praxis-policy-apl-runtime) folds these into a
    /// single `CandidateConstraintExtension` for the host's router.
    pub constraints: Vec<crate::constraint::CandidateConstraint>,
    /// Whether a field rule rewrote an argument.
    pub args_modified: bool,
    /// Whether a field rule rewrote the result.
    pub result_modified: bool,
    /// Set when a phase suspended on an unresolved elicitation. `Some`
    /// means "do not forward — emit `-32120` with this bundle." `decision`
    /// is `Allow` in that case (nothing denied); the host gates forwarding
    /// on `pending.is_none()`. See [`crate::step::PendingElicitation`].
    pub pending: Option<crate::step::PendingElicitation>,
}

impl StepsEvaluation {
    fn deny(
        d: Decision,
        taints: Vec<crate::pipeline::TaintEvent>,
        constraints: Vec<crate::constraint::CandidateConstraint>,
        args_modified: bool,
        result_modified: bool,
    ) -> Self {
        Self {
            decision: d,
            taints,
            constraints,
            args_modified,
            result_modified,
            pending: None,
        }
    }
}

/// Outcome of dispatching one effect. Internal control-flow signal —
/// never serialized, never exposed in the IR. Sits between the per-
/// effect dispatch (When / Pdp / Plugin / Delegate / Taint / Allow /
/// Deny / `FieldOp` / Sequential / Parallel) and the caller's "do I keep
/// walking the effects list or halt?" loop.
enum EffectOutcome {
    /// Effect completed without producing a Deny — caller moves on to
    /// the next effect in the surrounding list.
    Continue,
    /// Effect produced a Deny decision — caller halts the rest of the
    /// surrounding list, the rest of the phase, and the route.
    Halt(Decision),
    /// Effect dispatched an elicitation that hasn't resolved yet — the
    /// phase *suspends*. Like `Halt` it short-circuits the surrounding
    /// list, but it is NOT a deny: the carried bundle propagates up to
    /// the host, which emits `-32120` (retry) instead of forwarding. The
    /// phase decision stays `Allow`; pending being non-empty is what
    /// blocks the forward (see [`PendingElicitation`]).
    Pending(crate::step::PendingElicitation),
}

/// Per-call budget for a PDP `evaluate`. A hang becomes a deny, not an allow.
/// Thirty seconds matches the plugin executor's default per-plugin budget.
pub(crate) const PDP_EVALUATE_TIMEOUT: Duration = Duration::from_secs(30);

/// Abort `handle` if the surrounding future is dropped before join
/// completes. A finished task is a no-op abort.
struct AbortOnDrop(tokio::task::AbortHandle);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Evaluate a decision point condition the way a PDP step is called: on its
/// own task, under the same 30 second budget, so a panic or hang is an error.
/// Input too deep for any resolver is an error too, and so is a bag with an
/// ambiguous attribute: which attributes the condition reads is not known.
///
/// Authorization's `when:` and authentication's conditions both use it. The
/// bag moves into the task as an `Arc` clone, so a caller evaluating several
/// conditions against one bag copies it at most once.
///
/// # Errors
///
/// The resolver's error, or [`PdpError::Dispatch`](crate::step::PdpError::Dispatch)
/// for a timeout, panic, cancellation, input nested too deep or an ambiguous
/// attribute.
pub async fn evaluate_condition_contained(
    pdp: &Arc<dyn PdpResolver>,
    call: &crate::step::PdpCall,
    bag: &Arc<AttributeBag>,
    structured: &crate::route::StructuredInput,
) -> Result<bool, crate::step::PdpError> {
    if structured.too_deep() {
        return Err(crate::step::PdpError::Dispatch(format!(
            "input nests deeper than {} levels",
            crate::route::MAX_STRUCTURED_DEPTH
        )));
    }
    if bag.has_ambiguous() {
        return Err(crate::step::PdpError::Dispatch(
            "the request gives an attribute more than one value".to_owned(),
        ));
    }
    let pdp = Arc::clone(pdp);
    let call = call.clone();
    let bag = Arc::clone(bag);
    let structured = structured.clone();
    contained(async move { pdp.evaluate_condition(&call, &bag, &structured).await }).await
}

/// Spawn the resolver call so a panic or hang cannot unwind or stall the
/// phase. Both map to `PdpError::Dispatch`, which `Effect::Pdp` already
/// turns into a fail-closed deny.
///
/// The timeout wraps the resolver future *inside* the spawn, matching
/// the plugin executor's `invoke_contained`. Wrapping the `JoinHandle`
/// from outside would detach the task when the budget fires, and a hung
/// PDP would keep running. The handle itself aborts on drop so a
/// cancelled request does not leave the resolver running.
///
/// The structured input moves into the task as `Arc` clones only. Input
/// that is [too deep](crate::route::StructuredInput::too_deep) denies here,
/// so no resolver sees it. So does a bag with an ambiguous attribute. A resolver
/// would see it as absent, and a deny rule that reads it would not fire.
async fn evaluate_pdp_contained(
    pdp: &Arc<dyn PdpResolver>,
    call: &crate::step::PdpCall,
    bag: &AttributeBag,
    structured: &crate::route::StructuredInput,
) -> Result<crate::step::PdpDecision, crate::step::PdpError> {
    if call.requires_llm_request() && structured.llm_request().is_none() {
        return Ok(llm_request_missing());
    }
    if structured.too_deep() {
        return Ok(crate::step::PdpDecision::input_too_deep());
    }
    if bag.has_ambiguous() {
        return Ok(crate::step::PdpDecision::ambiguous_attribute());
    }
    let pdp = Arc::clone(pdp);
    let call = call.clone();
    let bag = bag.clone();
    let structured = structured.clone();
    contained(async move { pdp.evaluate_structured(&call, &bag, &structured).await }).await
}

/// Run a resolver call on its own task within [`PDP_EVALUATE_TIMEOUT`],
/// mapping a timeout, panic or cancellation to `PdpError::Dispatch`.
async fn contained<T: Send + 'static>(
    work: impl Future<Output = Result<T, crate::step::PdpError>> + Send + 'static,
) -> Result<T, crate::step::PdpError> {
    let join = tokio::spawn(async move { tokio::time::timeout(PDP_EVALUATE_TIMEOUT, work).await });
    let abort = join.abort_handle();
    let _abort_on_drop = AbortOnDrop(abort);
    match join.await {
        Ok(Ok(result)) => result,
        Ok(Err(_)) => Err(crate::step::PdpError::Dispatch("PDP timed out".into())),
        Err(join_err) => {
            let message = if join_err.is_panic() {
                format!("PDP task panicked: {join_err}")
            } else {
                format!("PDP task cancelled: {join_err}")
            };
            Err(crate::step::PdpError::Dispatch(message))
        },
    }
}

/// Deny a PDP step that requires a request document the host did not supply.
fn llm_request_missing() -> crate::step::PdpDecision {
    crate::step::PdpDecision {
        cacheable: true,
        decision: Decision::Deny {
            reason: Some("PDP step denied: LLM request document is missing".to_owned()),
            rule_source: crate::route::LLM_REQUEST_MISSING_CODE.to_owned(),
        },
        diagnostics: Vec::new(),
    }
}

/// Run the body of a `when:` rule whose condition held, in order, halting on
/// the first deny or suspension. `source` is the rule's, for a deny in the body
/// that names none of its own.
#[allow(clippy::too_many_arguments)]
async fn run_body(
    body: &[Effect],
    source: &str,
    bag: &mut AttributeBag,
    pdp: &Arc<dyn PdpResolver>,
    plugins: &Arc<dyn PluginInvoker>,
    delegations: &Arc<dyn crate::step::DelegationInvoker>,
    elicitations: &Arc<dyn crate::step::ElicitationInvoker>,
    phase: crate::step::DispatchPhase,
    taints: &mut Vec<crate::pipeline::TaintEvent>,
    constraints: &mut Vec<crate::constraint::CandidateConstraint>,
    args_modified: &mut bool,
    result_modified: &mut bool,
    payload: &mut crate::route::RoutePayload,
) -> EffectOutcome {
    for inner in body {
        match Box::pin(dispatch_effect(
            inner,
            source,
            bag,
            pdp,
            plugins,
            delegations,
            elicitations,
            phase,
            taints,
            constraints,
            args_modified,
            result_modified,
            payload,
        ))
        .await
        {
            EffectOutcome::Continue => {},
            // Halt (deny) and Pending (suspend) both propagate up.
            other => return other,
        }
    }
    EffectOutcome::Continue
}

/// Run a single effect against the evaluator's state. Called by both
/// `evaluate_effects` (top-level walk of `pre_invocation:` / `post_invocation:`)
/// and by recursive arms (Sequential, Parallel, When body, Pdp
/// reactions), so there's exactly one place that knows how each
/// effect kind dispatches.
///
/// `fallback_source` is the rule-source-position string used as the
/// `rule_source` field on a `Decision::Deny` when the effect itself
/// doesn't carry an explicit code (i.e. `Effect::Deny { code: None }`,
/// or a deny coming back from a plugin / delegator without overriding
/// the default).
#[allow(clippy::too_many_arguments)]
async fn dispatch_effect(
    effect: &Effect,
    fallback_source: &str,
    bag: &mut AttributeBag,
    pdp: &Arc<dyn PdpResolver>,
    plugins: &Arc<dyn PluginInvoker>,
    delegations: &Arc<dyn crate::step::DelegationInvoker>,
    elicitations: &Arc<dyn crate::step::ElicitationInvoker>,
    phase: crate::step::DispatchPhase,
    taints: &mut Vec<crate::pipeline::TaintEvent>,
    constraints: &mut Vec<crate::constraint::CandidateConstraint>,
    args_modified: &mut bool,
    result_modified: &mut bool,
    payload: &mut crate::route::RoutePayload,
) -> EffectOutcome {
    match effect {
        Effect::Allow => EffectOutcome::Continue,

        Effect::Deny { reason, code } => {
            // Author-supplied code overrides the auto-generated source
            // position. Lets MCP clients dispatch on stable categories
            // (`quota.exceeded`) rather than positional codes that
            // shift with YAML edits.
            let rule_source = code.clone().unwrap_or_else(|| fallback_source.to_owned());
            EffectOutcome::Halt(Decision::Deny {
                reason: reason.clone(),
                rule_source,
            })
        },

        Effect::Plugin { name } => {
            match plugins
                .invoke(name, bag, PluginInvocation::Step { phase })
                .await
            {
                Ok(outcome) => {
                    // Plugins can emit taints regardless of decision —
                    // collect first, then act on the decision.
                    taints.extend(outcome.taints);
                    match outcome.decision {
                        Decision::Allow => EffectOutcome::Continue,
                        deny @ Decision::Deny { .. } => EffectOutcome::Halt(deny),
                    }
                },
                Err(e) => EffectOutcome::Halt(Decision::Deny {
                    reason: Some(format!("plugin `{name}` error: {e}")),
                    rule_source: format!("plugin:{name}"),
                }),
            }
        },

        Effect::Fetch(fetch_step) => match plugins.fetch_metadata(fetch_step).await {
            Ok(outcome) => {
                bag.extend(outcome.attributes);
                payload.structured.set_metadata(
                    std::sync::Arc::new(outcome.metadata),
                    std::sync::Arc::new(outcome.cedar_metadata),
                    std::sync::Arc::new(outcome.metadata_provenance),
                );
                EffectOutcome::Continue
            },
            Err(error) => EffectOutcome::Halt(Decision::Deny {
                reason: Some(format!(
                    "metadata fetch `{}` failed: {error}",
                    fetch_step.plugin_name
                )),
                rule_source: error.source_code().unwrap_or(&fetch_step.source).to_owned(),
            }),
        },

        Effect::Delegate(delegate_step) => {
            use crate::step::delegation_bag_keys as bk;

            // Grant facts describe the latest attempt only, so a failure
            // never leaves an earlier attempt's facts behind.
            for key in [
                bk::GRANTED,
                bk::GRANTED_PERMISSIONS,
                bk::GRANTED_AUDIENCE,
                bk::GRANTED_EXPIRES_AT,
            ] {
                bag.remove(key);
            }
            let failure = match delegations.delegate(delegate_step).await {
                // An allow with no audience minted nothing: not a grant.
                Ok(outcome) if outcome.decision == Decision::Allow => {
                    match &outcome.granted_audience {
                        Some(aud) => {
                            // Surface granted_* keys into the bag so
                            // downstream rules in this same step list can
                            // read them (`require(delegation.granted.permissions
                            // contains "X")`, etc.).
                            bag.set(bk::GRANTED, AttributeValue::Bool(true));
                            if !outcome.granted_permissions.is_empty() {
                                let set: std::collections::HashSet<String> =
                                    outcome.granted_permissions.iter().cloned().collect();
                                bag.set(bk::GRANTED_PERMISSIONS, AttributeValue::StringSet(set));
                            }
                            bag.set(bk::GRANTED_AUDIENCE, aud.clone());
                            if let Some(exp) = &outcome.granted_expires_at {
                                bag.set(bk::GRANTED_EXPIRES_AT, exp.clone());
                            }
                            return EffectOutcome::Continue;
                        },
                        None => Decision::Deny {
                            reason: Some(format!(
                                "delegate `{}` produced no credential",
                                delegate_step.plugin_name
                            )),
                            rule_source: delegate_step.source.clone(),
                        },
                    }
                },
                Ok(outcome) => outcome.decision,
                // Transport / lookup failure. on_error treats this
                // the same way as a plugin-side deny.
                Err(e) => Decision::Deny {
                    reason: Some(format!(
                        "delegate `{}` error: {}",
                        delegate_step.plugin_name, e
                    )),
                    rule_source: delegate_step.source.clone(),
                },
            };
            // Apply the step's on_error policy. Default ("deny") halts;
            // "continue" lets the pipeline keep going so subsequent rules
            // can branch on the absent `delegation.granted` flag.
            let on_error = delegate_step
                .on_error
                .as_deref()
                .unwrap_or("deny")
                .to_ascii_lowercase();
            if on_error == "continue" {
                EffectOutcome::Continue
            } else {
                EffectOutcome::Halt(failure)
            }
        },

        Effect::Elicit(elicit_step) => dispatch_elicitation(elicit_step, bag, elicitations).await,

        Effect::Taint { label, scopes } => {
            // Emit the taint into the phase's accumulator so it flows
            // into `RouteDecision.taints`. The runtime's invoker handles
            // the session-store persistence side at request end — here
            // we only record the event. Scopes come straight from the
            // parser (`taint(label, session, message)` syntax).
            taints.push(crate::pipeline::TaintEvent {
                label: label.clone(),
                scopes: scopes.clone(),
            });
            EffectOutcome::Continue
        },

        Effect::Restrict { spec } => {
            // Resolve any `data.*` field references against this request's
            // bag. Allow-list references fail closed by
            // resolving to the empty set; an unresolvable *deny*-list
            // reference is an integrity failure that denies the request —
            // a deny-list we can't resolve must never route unconstrained.
            //
            // On success we accumulate the literal constraint — same
            // discipline as `Taint`: continues, doesn't halt. An all-empty
            // result is dropped (the parser rejects a literal empty
            // `restrict:`, but a reference resolving to nothing could still
            // leave every field unset). Folding / intersection of the
            // accumulated constraints happens at the bridge (praxis-policy-apl-runtime →
            // `CandidateConstraintExtension`).
            match spec.resolve(bag) {
                Ok(constraint) => {
                    if !constraint.is_empty() {
                        constraints.push(constraint);
                    }
                    EffectOutcome::Continue
                },
                Err(e) => EffectOutcome::Halt(Decision::Deny {
                    reason: Some(e.to_string()),
                    rule_source: fallback_source.to_owned(),
                }),
            }
        },

        Effect::FieldOp { path, stages } => {
            dispatch_field_op(
                path,
                stages,
                fallback_source,
                bag,
                plugins,
                phase,
                taints,
                args_modified,
                result_modified,
                payload,
            )
            .await
        },

        Effect::Sequential(effects) => {
            // Semantically the same as inlining the list into the
            // enclosing scope — walk in order, stop on first Halt.
            // The variant exists for explicit grouping and to pair
            // with `Parallel` in the IR.
            for inner in effects {
                match Box::pin(dispatch_effect(
                    inner,
                    fallback_source,
                    bag,
                    pdp,
                    plugins,
                    delegations,
                    elicitations,
                    phase,
                    taints,
                    constraints,
                    args_modified,
                    result_modified,
                    payload,
                ))
                .await
                {
                    EffectOutcome::Continue => continue,
                    // Halt (deny) and Pending (suspend) both propagate up.
                    other => return other,
                }
            }
            EffectOutcome::Continue
        },

        Effect::Parallel(effects) => {
            // `dispatch_parallel` returns an explicit `BoxFuture<'_, _>`
            // (Send by construction) so the recursive
            // dispatch_effect → dispatch_parallel → dispatch_effect
            // chain doesn't trip the compiler's Send-inference cycle.
            dispatch_parallel(
                effects,
                fallback_source,
                bag,
                pdp,
                plugins,
                delegations,
                elicitations,
                phase,
                taints,
                constraints,
                payload,
            )
            .await
        },

        Effect::When {
            condition,
            body,
            source,
        } => {
            // Predicate-gated body — replaces the historical
            // `Step::Rule`. Skip silently when the condition is false;
            // otherwise walk the body in order and halt on first Deny.
            // An unorderable condition Denies: skipping would drop a
            // gate that never finished evaluating.
            match eval_expression(condition, bag) {
                Ok(false) => return EffectOutcome::Continue,
                Err(err) => {
                    return EffectOutcome::Halt(Decision::Deny {
                        reason: Some(err.reason()),
                        rule_source: source.clone(),
                    });
                },
                Ok(true) => {},
            }
            run_body(
                body,
                source,
                bag,
                pdp,
                plugins,
                delegations,
                elicitations,
                phase,
                taints,
                constraints,
                args_modified,
                result_modified,
                payload,
            )
            .await
        },

        Effect::WhenPdp { call, body, source } => {
            // Unlike a PDP step, an error is never an allow: it would run or
            // skip the body on a condition that was never decided.
            // The rule's bag is borrowed, so it is copied once for the task.
            let shared = Arc::new(bag.clone());
            match evaluate_condition_contained(pdp, call, &shared, &payload.structured).await {
                Ok(false) => return EffectOutcome::Continue,
                Err(error) => {
                    return EffectOutcome::Halt(Decision::Deny {
                        reason: Some(format!(
                            "the `{}` condition could not be evaluated: {error}",
                            call.dialect.key()
                        )),
                        rule_source: source.clone(),
                    });
                },
                Ok(true) => {},
            }
            run_body(
                body,
                source,
                bag,
                pdp,
                plugins,
                delegations,
                elicitations,
                phase,
                taints,
                constraints,
                args_modified,
                result_modified,
                payload,
            )
            .await
        },

        Effect::Pdp {
            call,
            on_allow,
            on_deny,
        } => {
            // External PDP call — replaces `Step::Pdp`. Reactions run
            // through the same dispatch_effect path (recursively).
            match evaluate_pdp_contained(pdp, call, bag, &payload.structured).await {
                Ok(pdp_result) => match pdp_result.decision {
                    Decision::Allow => {
                        // Walk on_allow; if it ends without a Halt the
                        // PDP allow stands and we continue.
                        for inner in on_allow {
                            match Box::pin(dispatch_effect(
                                inner,
                                fallback_source,
                                bag,
                                pdp,
                                plugins,
                                delegations,
                                elicitations,
                                phase,
                                taints,
                                constraints,
                                args_modified,
                                result_modified,
                                payload,
                            ))
                            .await
                            {
                                EffectOutcome::Continue => continue,
                                // Halt (deny) and Pending (suspend) propagate.
                                other => return other,
                            }
                        }
                        EffectOutcome::Continue
                    },
                    deny @ Decision::Deny { .. } => {
                        // Reactions can override the PDP's deny reason
                        // (e.g. `on_deny: [deny "..."]`) but cannot
                        // upgrade the deny to allow — if reactions
                        // walked clean, the PDP's original deny stands.
                        for inner in on_deny {
                            match Box::pin(dispatch_effect(
                                inner,
                                fallback_source,
                                bag,
                                pdp,
                                plugins,
                                delegations,
                                elicitations,
                                phase,
                                taints,
                                constraints,
                                args_modified,
                                result_modified,
                                payload,
                            ))
                            .await
                            {
                                EffectOutcome::Continue => {},
                                // A reaction can override the deny reason;
                                // a suspended reaction (Pending) surfaces.
                                other => return other,
                            }
                        }
                        EffectOutcome::Halt(deny)
                    },
                },
                Err(e) => EffectOutcome::Halt(Decision::Deny {
                    reason: Some(format!("PDP error: {e}")),
                    rule_source: format!("pdp:{:?}", call.dialect),
                }),
            }
        },
    }
}

/// Drive one [`Effect::Elicit`] step: dispatch on first arrival, check
/// status on every pass, and on an approved-and-genuine response apply
/// the runtime's `scope`-over-args sufficiency check before allowing the
/// phase to continue.
///
/// Channel failures follow the step's `on_error` (default `deny`,
/// fail-closed). An approval that does not hold for this call always
/// halts regardless of `on_error`: a human *denial*, an unknown or
/// mismatched id, expiry, an invalid response, an approver other than the
/// one `from` selects for this request, or an unmet `scope`. The id comes
/// from the caller, so `continue` must not turn it into a bypass.
///
/// While the human hasn't answered, the phase *suspends*: the step yields
/// an [`EffectOutcome::Pending`] carrying the bundle the host turns into a
/// JSON-RPC `-32120` (retry) instead of forwarding. The bag also records
/// `elicitation.status = pending` so the host/audit can see the in-flight
/// state.
async fn dispatch_elicitation(
    step: &crate::step::ElicitStep,
    bag: &mut AttributeBag,
    elicitations: &Arc<dyn crate::step::ElicitationInvoker>,
) -> EffectOutcome {
    use crate::step::{
        ElicitationError, ElicitationOutcome, ElicitationStatus, elicitation_bag_keys as bk,
        elicitation_codes,
    };

    // `on_error` applies to channel failures only, never to a verdict on
    // the presented approval.
    let on_error_continue = step
        .on_error
        .as_deref()
        .unwrap_or("deny")
        .eq_ignore_ascii_case("continue");
    let fail_with_code = |reason: String, code: Option<&str>| -> EffectOutcome {
        if on_error_continue {
            EffectOutcome::Continue
        } else {
            EffectOutcome::Halt(Decision::Deny {
                reason: Some(reason),
                rule_source: code.unwrap_or(&step.source).to_owned(),
            })
        }
    };
    let reject = |reason: String, code: &str| {
        EffectOutcome::Halt(Decision::Deny {
            reason: Some(reason),
            rule_source: code.to_owned(),
        })
    };
    let invocation_failure = |op: &str, error: ElicitationError| {
        let code = error.code().map(str::to_owned);
        let reason = format!("elicitation {op} failed: {error}");
        if matches!(
            error,
            ElicitationError::StoreUnavailable { .. } | ElicitationError::Rejected { .. }
        ) {
            EffectOutcome::Halt(Decision::Deny {
                reason: Some(reason),
                rule_source: code.unwrap_or_else(|| step.source.clone()),
            })
        } else {
            fail_with_code(reason, code.as_deref())
        }
    };

    // First arrival vs. retry: the agent echoes `elicitation.id` on
    // retry. Absent → first arrival: dispatch and record the pending
    // bundle in the bag.
    //
    // Resolve `from` against the bag (e.g. `claim.manager` → the
    // engine's identity). A `from` written as a literal identity (e.g.
    // `alice@corp.com`) that isn't a bag key falls through to the literal.
    // But a `from` that *looks like* an unresolved attribute reference
    // (e.g. `claim.manager` when the claim is absent) must NOT be sent to
    // the channel verbatim — that would dispatch an approval to a bogus
    // `login_hint`. This is an auth boundary: fail closed instead. The
    // attribute vocabulary lives here in the runtime, so the invoker
    // receives the resolved identity rather than re-deriving it.
    //
    // Two ids leave open which approval this is. Asking for a new one instead
    // would hide that.
    if bag.is_ambiguous(bk::ID) {
        return reject(
            "the request presents more than one elicitation id".to_owned(),
            elicitation_codes::INVALID,
        );
    }

    // A retry resolves `from` too: the presented approval must come from
    // the approver this request selects, and without one it cannot.
    let presented = bag.get_string(bk::ID).map(str::to_owned);
    let resolved_from = match bag.get_string(&step.from) {
        Some(v) => v.to_owned(),
        None if looks_like_attribute_ref(&step.from) => {
            let reason = format!(
                "elicitation `from` attribute `{}` did not resolve to an identity",
                step.from
            );
            // Not a channel failure, so `on_error` does not apply.
            return reject(reason, elicitation_codes::APPROVER_MISMATCH);
        },
        None => step.from.clone(),
    };
    // The approver a dispatch in this request reported, if any.
    let mut dispatched_approver = None;
    let id = match presented {
        Some(existing) => existing,
        None => match elicitations.dispatch(step, &resolved_from).await {
            Ok(d) => {
                bag.set(bk::ID, d.id.clone());
                bag.set(bk::STATUS, "pending".to_owned());
                // Optional audit label — not a routing key.
                if let Some(channel) = &step.channel {
                    bag.set(bk::CHANNEL, channel.clone());
                }
                if let Some(approver) = &d.approver {
                    bag.set(bk::APPROVER, approver.clone());
                }
                dispatched_approver = d.approver;
                if let Some(intent) = &d.intent_id {
                    bag.set(bk::INTENT_ID, intent.clone());
                }
                if let Some(exp) = &d.expires_at {
                    bag.set(bk::EXPIRES_AT, exp.clone());
                }
                d.id
            },
            Err(e) => return invocation_failure("dispatch", e),
        },
    };

    // Status check — non-blocking read of the channel's current state.
    let status = match elicitations.check(step, &id, &resolved_from).await {
        Ok(s) => s,
        Err(e) => return invocation_failure("check", e),
    };

    match status {
        ElicitationStatus::Pending => {
            // Suspend, don't deny: hand the host a pending bundle so it
            // emits `-32120` (retry) instead of forwarding. Built from the
            // bag, which dispatch populated — works the same on first
            // arrival and on a later still-pending retry.
            bag.set(bk::STATUS, "pending".to_owned());
            let approver = bag.get_string(bk::APPROVER).map(str::to_owned);
            let intent_id = bag.get_string(bk::INTENT_ID).map(str::to_owned);
            let expires_at = bag.get_string(bk::EXPIRES_AT).map(str::to_owned);
            EffectOutcome::Pending(crate::step::PendingElicitation {
                id,
                plugin_name: step.plugin_name.clone(),
                approver,
                intent_id,
                channel: step.channel.clone(),
                expires_at,
                source: step.source.clone(),
            })
        },
        ElicitationStatus::Expired => {
            bag.set(bk::STATUS, "expired".to_owned());
            reject(
                "elicitation expired before a response".to_owned(),
                elicitation_codes::EXPIRED,
            )
        },
        ElicitationStatus::Resolved {
            outcome: ElicitationOutcome::Denied,
        } => {
            bag.set(bk::STATUS, "resolved".to_owned());
            bag.set(bk::OUTCOME, "denied".to_owned());
            // A genuine "no" halts unconditionally — not subject to
            // `on_error`.
            EffectOutcome::Halt(Decision::Deny {
                reason: Some("elicitation denied by approver".to_owned()),
                rule_source: step.source.clone(),
            })
        },
        ElicitationStatus::Resolved {
            outcome: ElicitationOutcome::Approved,
        } => {
            // Genuineness (plugin): signature / intent binding /
            // responder identity.
            let validation = match elicitations.validate(step, &id, &resolved_from).await {
                Ok(v) => v,
                Err(e) => {
                    return invocation_failure("validation", e);
                },
            };
            if !validation.valid {
                let why = validation
                    .reason
                    .unwrap_or_else(|| "response failed validation".to_owned());
                return reject(
                    format!("elicitation invalid: {why}"),
                    elicitation_codes::INVALID,
                );
            }

            // Binding (runtime): the approval must come from the approver
            // this request selects. A retry may carry an id dispatched for
            // a request whose `from` selected someone else.
            let approver = validation.approver.or(dispatched_approver);
            if approver.as_deref() != Some(resolved_from.as_str()) {
                return reject(
                    "elicitation approver is not the one this request selects".to_owned(),
                    elicitation_codes::APPROVER_MISMATCH,
                );
            }

            // Sufficiency (runtime): evaluate `scope` against the live
            // args. Kept in APL because the channel (Keycloak CIBA) can't
            // bind args — no RFC 9396 RAR. Any outcome but `true` leaves
            // the call uncovered.
            if let Some(scope_src) = &step.scope {
                let unmet = match crate::parser::parse_predicate(scope_src) {
                    Ok(expr) => match eval_expression(&expr, bag) {
                        Ok(true) => None,
                        Ok(false) => {
                            Some(format!("elicitation scope not satisfied: `{scope_src}`"))
                        },
                        Err(err) => Some(err.reason()),
                    },
                    Err(e) => Some(format!(
                        "elicitation scope `{scope_src}` failed to parse: {e}"
                    )),
                };
                if let Some(reason) = unmet {
                    return reject(reason, elicitation_codes::SCOPE_NOT_SATISFIED);
                }
            }

            // Approved + genuine + sufficient. Record resolved facts for
            // downstream rules / audit, then continue.
            bag.set(bk::STATUS, "resolved".to_owned());
            bag.set(bk::OUTCOME, "approved".to_owned());
            bag.set(bk::APPROVER, resolved_from);
            if let Some(intent) = validation.intent_id {
                bag.set(bk::INTENT_ID, intent);
            }
            EffectOutcome::Continue
        },
    }
}

/// Run a list of effects concurrently. Each branch gets its own
/// cloned bag and payload — mutations inside a branch don't
/// propagate back to the shared outer state. Taints from every
/// branch are merged into the outer `taints` vec (taints are
/// append-only event logs, safe to concatenate). First Halt by
/// branch index wins; the remaining branches are aborted via
/// `praxis_policy_orchestration::run_branches`'s `short_circuit_on_deny`.
///
/// Config-load already rejected `FieldOp` / `Delegate` here via
/// [`Effect::validate_parallel_purity`], so at runtime we trust the
/// IR not to contain mutation effects.
///
/// # Concurrency model
///
/// Built on [`praxis_policy_orchestration::run_branches`], the same
/// `JoinSet` and abort-on-deny primitive `praxis-policy-core`'s executor uses
/// for its concurrent phase. Each branch is `tokio::spawn`ed onto the
/// runtime, so branches get true OS-thread parallelism (vs. the v1
/// implementation's `join_all`, which only interleaved on one
/// task). To meet the `'static + Send` bounds for spawning, the
/// invoker references are `&Arc<dyn ...>` — we `Arc::clone` an
/// owned reference into each branch closure.
///
/// Note: no per-branch timeout. The DSL doesn't expose one, and
/// plugin-level timeouts upstream of this call (in praxis-policy-core's
/// executor) bound individual plugin invocations. If a route ever
/// needs a per-branch budget the orchestration crate already
/// supports `BranchConfig::timeout_per_branch` — wire it through a
/// `Effect::Parallel` extension if/when needed.
// Returns an explicit `BoxFuture` rather than `impl Future` so the
// caller (`dispatch_effect`'s `Effect::Parallel` arm, which is itself
// `async fn`) can break the Send-inference cycle this would otherwise
// introduce: dispatch_effect's opaque return type would depend on
// dispatch_parallel's, and dispatch_parallel spawns futures that
// recursively re-enter dispatch_effect. A concrete `BoxFuture` is
// `Pin<Box<dyn Future + Send + 'a>>` — already Send by construction,
// no inference required.
fn dispatch_parallel<'a>(
    effects: &'a [Effect],
    fallback_source: &'a str,
    bag: &'a AttributeBag,
    pdp: &'a Arc<dyn PdpResolver>,
    plugins: &'a Arc<dyn PluginInvoker>,
    delegations: &'a Arc<dyn crate::step::DelegationInvoker>,
    elicitations: &'a Arc<dyn crate::step::ElicitationInvoker>,
    phase: crate::step::DispatchPhase,
    taints: &'a mut Vec<crate::pipeline::TaintEvent>,
    constraints: &'a mut Vec<crate::constraint::CandidateConstraint>,
    payload: &'a crate::route::RoutePayload,
) -> futures::future::BoxFuture<'a, EffectOutcome> {
    Box::pin(async move {
        use praxis_policy_orchestration::{
            BranchConfig, BranchOutcome, ErasedBranch, run_branches,
        };

        if effects.is_empty() {
            return EffectOutcome::Continue;
        }

        // Build one spawn-ready branch future per effect. Each branch
        // owns:
        //   * a cloned bag and payload — branch mutations stay local;
        //   * cloned Arcs to the invokers — `'static + Send`, ready for
        //     `tokio::spawn`;
        //   * an owned copy of the effect to evaluate (clone is cheap
        //     for the variants `Parallel` can hold: Allow, Deny, Plugin,
        //     Taint, Sequential, Parallel, When, Pdp).
        type BranchResult = (
            EffectOutcome,
            Vec<crate::pipeline::TaintEvent>,
            Vec<crate::constraint::CandidateConstraint>,
        );
        let mut branches: Vec<ErasedBranch<BranchResult>> = Vec::with_capacity(effects.len());
        for effect in effects {
            let effect = effect.clone();
            let fallback = fallback_source.to_owned();
            let mut branch_bag = bag.clone();
            let mut branch_payload = payload.clone();
            let pdp = Arc::clone(pdp);
            let plugins = Arc::clone(plugins);
            let delegations = Arc::clone(delegations);
            let elicitations = Arc::clone(elicitations);
            branches.push(Box::pin(async move {
                let mut branch_taints: Vec<crate::pipeline::TaintEvent> = Vec::new();
                let mut branch_constraints: Vec<crate::constraint::CandidateConstraint> =
                    Vec::new();
                let mut branch_args_modified = false;
                let mut branch_result_modified = false;
                let outcome = Box::pin(dispatch_effect(
                    &effect,
                    &fallback,
                    &mut branch_bag,
                    &pdp,
                    &plugins,
                    &delegations,
                    &elicitations,
                    phase,
                    &mut branch_taints,
                    &mut branch_constraints,
                    &mut branch_args_modified,
                    &mut branch_result_modified,
                    &mut branch_payload,
                ))
                .await;
                // Config-load rejects an approval here. A policy built in code
                // can still hold one, and a parallel step cannot suspend.
                let outcome = match outcome {
                    EffectOutcome::Pending(pending) => EffectOutcome::Halt(Decision::Deny {
                        reason: Some(format!(
                            "approval by `{}` cannot be awaited inside `parallel:` (fail-closed)",
                            pending.plugin_name
                        )),
                        rule_source: pending.source,
                    }),
                    outcome => outcome,
                };
                (outcome, branch_taints, branch_constraints)
            }));
        }

        // `is_deny` short-circuits the moment any branch returns
        // `EffectOutcome::Halt(_)`. The remaining branches get
        // `BranchOutcome::Aborted` and we drop their (already-cancelled)
        // futures. Taints from already-completed branches still land.
        let cfg = BranchConfig {
            timeout_per_branch: None,
            short_circuit_on_deny: true,
        };
        let outcomes = run_branches(branches, cfg, |v: &BranchResult| {
            matches!(v.0, EffectOutcome::Halt(_))
        })
        .await;

        // Aggregate in input order: append every branch's taints; pick
        // the first Halt (by branch index, not wall-clock order) as the
        // overall result. Aborted branches contribute no taints — they
        // were cancelled because a sibling already denied. A panicked,
        // lost or timed-out branch is a Halt: dropping it would let a
        // sibling Allow stand in for a gate that never finished, which
        // is the same fail-open shape as pairing a Deny with Aborted.
        let mut first_halt: Option<Decision> = None;
        for (idx, outcome) in outcomes.into_iter().enumerate() {
            match outcome {
                BranchOutcome::Completed((effect_outcome, branch_taints, branch_constraints)) => {
                    // Branch state merges back append-only, same as taints:
                    // each branch's `restrict`-emitted constraints land in
                    // the outer accumulator (they intersect at fold time,
                    // so order-independent — safe to concatenate).
                    taints.extend(branch_taints);
                    constraints.extend(branch_constraints);
                    if first_halt.is_none()
                        && let EffectOutcome::Halt(d) = effect_outcome
                    {
                        first_halt = Some(d);
                    }
                },
                BranchOutcome::Aborted => {
                    // Short-circuit cancelled this branch — intentional,
                    // no diagnostic needed.
                },
                BranchOutcome::Lost => {
                    // Cancelled although no sibling denied, so this gate
                    // never finished and cannot become Allow.
                    if first_halt.is_none() {
                        let label = effects
                            .get(idx)
                            .map_or_else(|| "unknown".to_owned(), parallel_branch_label);
                        first_halt = Some(Decision::Deny {
                            reason: Some(format!(
                                "parallel branch {idx} ({label}) ended without a result (fail-closed)"
                            )),
                            rule_source: fallback_source.to_owned(),
                        });
                    }
                },
                BranchOutcome::TimedOut => {
                    // Unreachable today (no per-branch timeout
                    // configured). Fail closed if it ever fires: a
                    // gate that did not finish cannot become Allow.
                    if first_halt.is_none() {
                        let label = effects
                            .get(idx)
                            .map_or_else(|| "unknown".to_owned(), parallel_branch_label);
                        first_halt = Some(Decision::Deny {
                            reason: Some(format!(
                                "parallel branch {idx} ({label}) timed out (fail-closed)"
                            )),
                            rule_source: fallback_source.to_owned(),
                        });
                    }
                },
                BranchOutcome::Panicked(msg) => {
                    // Use the panic as this branch's synthetic Halt and audit reason.
                    if first_halt.is_none() {
                        let label = effects
                            .get(idx)
                            .map_or_else(|| "unknown".to_owned(), parallel_branch_label);
                        first_halt = Some(Decision::Deny {
                            reason: Some(format!(
                                "parallel branch {idx} ({label}) panicked (fail-closed): {msg}"
                            )),
                            rule_source: "parallel.branch_panic".to_owned(),
                        });
                    }
                },
            }
        }

        match first_halt {
            Some(d) => EffectOutcome::Halt(d),
            None => EffectOutcome::Continue,
        }
    })
}

/// Short identity for a parallel branch in fail-closed deny reasons.
fn parallel_branch_label(effect: &Effect) -> String {
    match effect {
        Effect::Allow => "allow".to_owned(),
        Effect::Deny { .. } => "deny".to_owned(),
        Effect::Plugin { name } => format!("plugin({name})"),
        Effect::Fetch(step) => format!("fetch({})", step.plugin_name),
        Effect::Delegate(_) => "delegate".to_owned(),
        Effect::Elicit(_) => "elicit".to_owned(),
        Effect::Taint { label, .. } => format!("taint({label})"),
        Effect::Restrict { .. } => "restrict".to_owned(),
        Effect::FieldOp { path, .. } => format!("field_op({path})"),
        Effect::Sequential(_) => "sequential".to_owned(),
        Effect::Parallel(_) => "parallel".to_owned(),
        Effect::When { source, .. } | Effect::WhenPdp { source, .. } => format!("when({source})"),
        Effect::Pdp { call, .. } => format!("pdp({:?})", call.dialect),
    }
}

/// Apply a `FieldOp` effect — resolve the path in args/result, run
/// the pipeline stages, write the outcome back into the payload.
///
/// Out-of-phase ops are silent no-ops: a Pre-phase rule with
/// `result.X | redact` skips because the result hasn't been produced
/// yet; a Post-phase rule with `args.X | redact` skips because the
/// args were already sent on the wire. This is intentional so the
/// same `when:`/`do:` rule body can be reused across phases without
/// the author needing to branch on phase.
///
/// Missing fields skip silently too (same as the <args:/result>: phase
/// pipelines) — a pipeline can't transform what isn't there. If the
/// author needs presence semantics, that's a `require(exists(args.X))`
/// upstream of the `do:` body.
#[allow(clippy::too_many_arguments)]
async fn dispatch_field_op(
    path: &str,
    stages: &[crate::pipeline::Stage],
    fallback_source: &str,
    bag: &mut AttributeBag,
    plugins: &Arc<dyn PluginInvoker>,
    phase: crate::step::DispatchPhase,
    taints: &mut Vec<crate::pipeline::TaintEvent>,
    args_modified: &mut bool,
    result_modified: &mut bool,
    payload: &mut crate::route::RoutePayload,
) -> EffectOutcome {
    use crate::step::DispatchPhase;

    // Pick the right side of the payload based on the path prefix.
    // Out-of-phase ops drop silently (see the doc comment).
    let (field, of_phase, modified) = if let Some(rest) = path.strip_prefix("args.") {
        (rest, DispatchPhase::Pre, args_modified)
    } else if let Some(rest) = path.strip_prefix("result.") {
        (rest, DispatchPhase::Post, result_modified)
    } else {
        return EffectOutcome::Halt(Decision::Deny {
            reason: Some(format!(
                "FieldOp path `{path}` must start with `args.` or `result.`"
            )),
            rule_source: fallback_source.to_owned(),
        });
    };
    if phase != of_phase {
        return EffectOutcome::Continue;
    }
    let pipeline = Pipeline {
        stages: stages.to_vec(),
    };
    let rule = (field, &pipeline, fallback_source);
    match crate::route::run_field_rule(payload, phase, rule, bag, plugins, taints, modified).await {
        Ok(()) => EffectOutcome::Continue,
        Err(decision) => EffectOutcome::Halt(decision),
    }
}

/// Result of running a pipeline against one field's value.
///
/// `Pass`: every stage succeeded; the original value should be kept.
/// `Replace`: a transform produced a new value (also covers conditional
/// `redact` firing).
/// `Omit`: an `omit` stage fired; the field should be dropped from output.
/// `Deny`: a validator failed; pipeline halted; the route should deny.
#[derive(Debug, Clone, PartialEq)]
pub enum FieldOutcome {
    /// The value survives unchanged.
    Pass,
    /// The value is replaced with this one.
    Replace(serde_json::Value),
    /// The field is dropped from the output.
    Omit,
    /// A stage rejected the value.
    Deny {
        /// Why it was rejected.
        reason: String,
        /// Which stage in the chain rejected it.
        stage_index: usize,
    },
}

/// Full result of a pipeline run: value-level outcome plus accumulated
/// taint side effects.
///
/// `taint(...)` stages, plugin invocations, and `scan(...)` stages can all
/// emit taints; the evaluator collects them here and hands them to the host
/// (praxis-policy-apl-runtime) for `SessionStore` writes. Taints accumulate even on `Replace`
/// and `Omit` outcomes; they do not accumulate past a `Deny` (the pipeline
/// halts at the failing stage).
#[derive(Debug, Clone, PartialEq)]
pub struct PipelineEvaluation {
    /// What happened to the field.
    pub outcome: FieldOutcome,
    /// Labels the chain attached.
    pub taints: Vec<TaintEvent>,
}

/// Walk a pipeline against `value` and the bag, applying stages left-to-right.
///
/// Async because pipe-chain `run(name)` stages dispatch through
/// `PluginInvoker`, which is async.
///
/// `field_name` is the field this pipeline is attached to (from the wrapping
/// `FieldRule`). It's threaded into `PluginInvocation::Field` when a
/// `Stage::Plugin` fires so the invoker knows which field is in focus.
/// Pass `""` for standalone pipeline runs that aren't part of a field rule.
///
/// `Stage::Validate { name }` has no named-validator registry backing it;
/// it always denies with a message pointing operators at `regex(...)` or
/// `run(...)` instead.
pub async fn evaluate_pipeline(
    pipeline: &Pipeline,
    value: &serde_json::Value,
    bag: &AttributeBag,
    plugins: &Arc<dyn PluginInvoker>,
    field_name: &str,
    phase: crate::step::DispatchPhase,
) -> PipelineEvaluation {
    let path: Vec<String> = field_name.split('.').map(str::to_owned).collect();
    let location = FieldLocation {
        path: &path,
        parents: &[],
    };
    evaluate_pipeline_at(
        pipeline,
        value,
        bag,
        plugins,
        field_name,
        phase,
        location,
        &Hidden::default(),
    )
    .await
}

/// Evaluate one expanded field without splitting keys that contain dots.
///
/// `hidden` is what the rules before this one hid.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn evaluate_pipeline_at(
    pipeline: &Pipeline,
    value: &serde_json::Value,
    bag: &AttributeBag,
    plugins: &Arc<dyn PluginInvoker>,
    field_name: &str,
    phase: crate::step::DispatchPhase,
    location: FieldLocation<'_>,
    hidden: &Hidden,
) -> PipelineEvaluation {
    let mut current = value.clone();
    let mut replaced = false;
    let mut taints: Vec<TaintEvent> = Vec::new();

    for (idx, stage) in pipeline.stages.iter().enumerate() {
        match stage {
            Stage::Type(_)
            | Stage::Length { .. }
            | Stage::Range { .. }
            | Stage::Enum { .. }
            | Stage::Regex { .. }
            | Stage::Validate { .. } => {
                if let Err(reason) = check(stage, &current) {
                    return PipelineEvaluation {
                        outcome: FieldOutcome::Deny {
                            reason,
                            stage_index: idx,
                        },
                        taints,
                    };
                }
            },

            Stage::Mask { .. } | Stage::Redact { .. } | Stage::Hash => {
                match hide(stage, &current, bag) {
                    Ok(Some(hidden)) => {
                        current = hidden;
                        replaced = true;
                    },
                    Ok(None) => {},
                    Err(reason) => {
                        return PipelineEvaluation {
                            outcome: FieldOutcome::Deny {
                                reason,
                                stage_index: idx,
                            },
                            taints,
                        };
                    },
                }
            },
            Stage::Omit => {
                return PipelineEvaluation {
                    outcome: FieldOutcome::Omit,
                    taints,
                };
            },

            Stage::Taint { label, scopes } => {
                taints.push(TaintEvent {
                    label: label.clone(),
                    scopes: scopes.clone(),
                });
            },
            Stage::Plugin { name } => {
                // `current` carries the edits earlier stages made, but the
                // invoker's payload does not — a `mask` before this stage is
                // visible here and invisible to the plugin, which reads the
                // field from the payload. Pushing interim pipeline state
                // into the payload would change what every later plugin in
                // the request sees, so the edits are made again on what the
                // plugin returns.
                let invocation = PluginInvocation::Field {
                    name: field_name,
                    value: &current,
                    phase,
                };
                match plugins
                    .invoke_field_at(name, bag, invocation, location)
                    .await
                {
                    Ok(outcome) => {
                        // Plugins can emit taints regardless of decision.
                        taints.extend(outcome.taints);
                        match outcome.decision {
                            Decision::Allow => {
                                let written = match outcome.modified_value {
                                    Some(value) => value,
                                    None if plugins.field_after_plugins(phase, location).await
                                        == FieldAfterPlugins::Removed =>
                                    {
                                        return PipelineEvaluation {
                                            outcome: FieldOutcome::Omit,
                                            taints,
                                        };
                                    },
                                    None => continue,
                                };
                                match hidden.hide_value(location.path, written) {
                                    Ok(value) => current = value,
                                    Err(reason) => {
                                        return PipelineEvaluation {
                                            outcome: FieldOutcome::Deny {
                                                reason,
                                                stage_index: idx,
                                            },
                                            taints,
                                        };
                                    },
                                }
                                replaced = true;
                                for earlier in pipeline.stages.iter().take(idx) {
                                    match hide(earlier, &current, bag) {
                                        Ok(Some(hidden)) => current = hidden,
                                        Ok(None) => {},
                                        Err(reason) => {
                                            return PipelineEvaluation {
                                                outcome: FieldOutcome::Deny {
                                                    reason,
                                                    stage_index: idx,
                                                },
                                                taints,
                                            };
                                        },
                                    }
                                }
                            },
                            Decision::Deny { reason, .. } => {
                                return PipelineEvaluation {
                                    outcome: FieldOutcome::Deny {
                                        reason: reason
                                            .unwrap_or_else(|| format!("plugin `{name}` denied")),
                                        stage_index: idx,
                                    },
                                    taints,
                                };
                            },
                        }
                    },
                    Err(e) => {
                        // Fail-closed: plugin dispatch failure halts the pipeline.
                        return PipelineEvaluation {
                            outcome: FieldOutcome::Deny {
                                reason: format!("plugin `{name}` error: {e}"),
                                stage_index: idx,
                            },
                            taints,
                        };
                    },
                }
            },
            Stage::Scan { kind } => {
                // Spec mapping: scan stages are taint
                // emitters. The actual PII detection / injection signal
                // lives in run(...) variants of the same scanners; this
                // stage just records the label so downstream policies can
                // gate on it. `pii.redact` additionally rewrites the value.
                let label = match kind {
                    ScanKind::PiiDetect | ScanKind::PiiRedact => "PII",
                    ScanKind::InjectionScan => "injection",
                };
                taints.push(TaintEvent {
                    label: label.to_owned(),
                    scopes: vec![TaintScope::Session],
                });
                if let Ok(Some(hidden)) = hide(stage, &current, bag) {
                    current = hidden;
                    replaced = true;
                }
            },
        }
    }

    let outcome = if replaced {
        FieldOutcome::Replace(current)
    } else {
        FieldOutcome::Pass
    };
    PipelineEvaluation { outcome, taints }
}

/// Whether `stage` is a check, which [`check`] runs.
pub(crate) fn is_check(stage: &Stage) -> bool {
    matches!(
        stage,
        Stage::Type(_)
            | Stage::Length { .. }
            | Stage::Range { .. }
            | Stage::Enum { .. }
            | Stage::Regex { .. }
            | Stage::Validate { .. }
    )
}

/// Whether `value` passes `stage`, if that is a check: a type, `len`, a range,
/// `enum`, `regex` or `validate`. Any other stage passes. A check reads nothing
/// but the value, so it can run again on a value that a plugin writes later.
///
/// # Errors
///
/// Why the value does not pass.
pub(crate) fn check(stage: &Stage, value: &serde_json::Value) -> Result<(), String> {
    match stage {
        Stage::Type(tc) if !type_check(tc, value) => {
            Err(format!("expected {:?}, got {}", tc, value_kind(value)))
        },
        Stage::Length { min, max } => {
            let Some(s) = value.as_str() else {
                return Err(format!(
                    "len(...) requires string value, got {}",
                    value_kind(value)
                ));
            };
            let len = s.chars().count();
            if min.is_some_and(|m| len < m) || max.is_some_and(|m| len > m) {
                return Err(format!("length {len} outside [{min:?}, {max:?}]"));
            }
            Ok(())
        },
        Stage::Range { min, max } => {
            let Some(n) = value.as_i64() else {
                return Err(format!(
                    "range requires integer value, got {}",
                    value_kind(value)
                ));
            };
            if min.is_some_and(|m| n < m) || max.is_some_and(|m| n > m) {
                return Err(format!("value outside [{min:?}, {max:?}]"));
            }
            Ok(())
        },
        Stage::Enum { values } => {
            let Some(s) = value.as_str() else {
                return Err(format!(
                    "enum(...) requires string value, got {}",
                    value_kind(value)
                ));
            };
            if !values.iter().any(|v| v == s) {
                return Err(format!("value not in enum {values:?}"));
            }
            Ok(())
        },
        Stage::Regex { pattern } => {
            // Compile-at-eval for now. A future step can swap to a
            // route-level pre-compile cache keyed by pattern.
            let re = regex::Regex::new(pattern)
                .map_err(|e| format!("invalid regex `{pattern}`: {e}"))?;
            let Some(s) = value.as_str() else {
                return Err(format!(
                    "regex requires string value, got {}",
                    value_kind(value)
                ));
            };
            if !re.is_match(s) {
                return Err(format!("value did not match regex `{pattern}`"));
            }
            Ok(())
        },
        // Named-validator dispatch is not implemented in this build. The parser
        // rejects `validate(...)` at compile time (parser.rs); this branch covers
        // IR built programmatically bypassing the parser. Same shape as the
        // parser's diagnostic — operators reach for `regex(...)` or `run(...)`
        // instead.
        Stage::Validate { name } => Err(format!(
            "`validate({name})` is not implemented; use `regex(...)` or `run({name})` instead",
        )),
        _ => Ok(()),
    }
}

/// What `stage` puts in the place of `value` to hide it, or `None` if it leaves
/// the value as it is. `omit` ends the pipeline, so it is not among these.
///
/// # Errors
///
/// The reason to deny when the stage cannot do its part.
pub(crate) fn hide(
    stage: &Stage,
    value: &serde_json::Value,
    bag: &AttributeBag,
) -> Result<Option<serde_json::Value>, String> {
    let hidden = match stage {
        Stage::Mask { keep_last } => {
            let Some(s) = value.as_str() else {
                return Err(format!(
                    "mask(...) requires string value, got {}",
                    value_kind(value)
                ));
            };
            let chars: Vec<char> = s.chars().collect();
            let mask_count = chars.len().saturating_sub(*keep_last);
            std::iter::repeat_n('*', mask_count)
                .chain(chars.into_iter().skip(mask_count))
                .collect()
        },
        Stage::Redact { condition } => {
            if let Some(condition) = condition
                && !eval_expression(condition, bag).map_err(|err| err.reason())?
            {
                return Ok(None);
            }
            REDACTED.to_owned()
        },
        Stage::Scan {
            kind: ScanKind::PiiRedact,
        } => REDACTED.to_owned(),
        Stage::Hash => {
            // Simple deterministic digest — DefaultHasher is fine for
            // de-identification (not for cryptographic use).
            use std::hash::{Hash as _, Hasher as _};
            let mut h = std::collections::hash_map::DefaultHasher::new();
            value_for_hash(value).hash(&mut h);
            format!("hash:{:016x}", h.finish())
        },
        _ => return Ok(None),
    };
    Ok(Some(serde_json::Value::String(hidden)))
}

fn type_check(tc: &TypeCheck, v: &serde_json::Value) -> bool {
    match tc {
        TypeCheck::Str => v.is_string(),
        TypeCheck::Int => v.is_i64(),
        TypeCheck::Bool => v.is_boolean(),
        TypeCheck::Float => v.is_f64() || v.is_i64(),
        TypeCheck::Email => v
            .as_str()
            .is_some_and(|s| s.contains('@') && s.contains('.')),
        TypeCheck::Url => v
            .as_str()
            .is_some_and(|s| s.starts_with("http://") || s.starts_with("https://")),
        TypeCheck::Uuid => v.as_str().is_some_and(is_uuid_shape),
    }
}

fn is_uuid_shape(s: &str) -> bool {
    // 8-4-4-4-12 hex with `-` separators.
    let bytes = s.as_bytes();
    if bytes.len() != 36 {
        return false;
    }
    for (i, &b) in bytes.iter().enumerate() {
        match i {
            8 | 13 | 18 | 23 => {
                if b != b'-' {
                    return false;
                }
            },
            _ => {
                if !b.is_ascii_hexdigit() {
                    return false;
                }
            },
        }
    }
    true
}

fn value_kind(v: &serde_json::Value) -> &'static str {
    match v {
        serde_json::Value::Null => "null",
        serde_json::Value::Bool(_) => "bool",
        serde_json::Value::Number(n) if n.is_i64() => "int",
        serde_json::Value::Number(_) => "float",
        serde_json::Value::String(_) => "string",
        serde_json::Value::Array(_) => "array",
        serde_json::Value::Object(_) => "object",
    }
}

/// Stable byte representation of a value for hashing — `serde_json`'s
/// `to_string` is canonical enough for our use.
fn value_for_hash(v: &serde_json::Value) -> String {
    serde_json::to_string(v).unwrap_or_default()
}

#[cfg(test)]
#[allow(
    trivial_casts,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "tests"
)]
mod policy_tests;

#[cfg(test)]
#[allow(
    trivial_casts,
    unused_mut,
    clippy::useless_vec,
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
    use crate::step::{DelegationInvoker, NoopDelegationInvoker};
    use std::collections::HashSet;

    // Production `eval_*` return `Result` so an unorderable amount can
    // Deny the phase. Tests that are not probing that path unwrap.
    fn eval_condition(cond: &Condition, bag: &AttributeBag) -> bool {
        super::eval_condition(cond, bag).expect("test condition is orderable")
    }

    fn eval_expression(expr: &Expression, bag: &AttributeBag) -> bool {
        super::eval_expression(expr, bag).expect("test expression is orderable")
    }

    fn eval_comparison(key: &str, op: CompareOp, lit: &Literal, bag: &AttributeBag) -> bool {
        super::eval_comparison(key, op, lit, bag).expect("test comparison is orderable")
    }

    fn rule(condition: Expression, effect: Effect, source: &str) -> Rule {
        Rule::single(condition, effect, source)
    }

    // Wrap stateless test invokers in `Arc<dyn ...>` once per call. The
    // public evaluator API takes `&Arc<dyn PluginInvoker>` so internal
    // dispatch (notably `Effect::Parallel`) can `Arc::clone` an owned,
    // 'static reference into each spawned branch.
    fn null_pipe_plugins() -> Arc<dyn PluginInvoker> {
        Arc::new(NullPipelinePlugins)
    }
    fn null_plugins() -> Arc<dyn PluginInvoker> {
        Arc::new(NullPlugins)
    }
    fn noop_delegations() -> Arc<dyn DelegationInvoker> {
        Arc::new(NoopDelegationInvoker)
    }
    fn noop_elicitations() -> Arc<dyn crate::step::ElicitationInvoker> {
        Arc::new(crate::step::NoopElicitationInvoker)
    }
    fn auto_elicitations() -> Arc<dyn crate::step::ElicitationInvoker> {
        Arc::new(crate::step::AutoApprovingElicitor)
    }

    /// Two integers one apart, both above 2^53, are the same `f64`. Routing an
    /// ordering test through a double therefore answers "not greater" for a
    /// value that plainly is greater. Integer pairs take an exact path for that
    /// reason, and this pins it: the assertions below all fail if the exact
    /// branch is removed and both operands go through `coerce_f64_*`.
    #[test]
    #[allow(
        clippy::cast_precision_loss,
        clippy::float_cmp,
        reason = "the lossy conversion is the premise under test"
    )]
    fn large_integers_compare_exactly_not_through_f64() {
        let big = 9_007_199_254_740_993_i64; // 2^53 + 1
        let boundary = 9_007_199_254_740_992_i64; // 2^53
        assert_eq!(
            big as f64, boundary as f64,
            "premise: these are indistinguishable as doubles"
        );

        let mut bag = AttributeBag::default();
        bag.set("args.amount", AttributeValue::Int(big));

        assert!(
            eval_comparison("args.amount", CompareOp::Gt, &Literal::Int(boundary), &bag),
            "2^53+1 must compare greater than 2^53"
        );
        assert!(
            !eval_comparison("args.amount", CompareOp::Lt, &Literal::Int(boundary), &bag),
            "2^53+1 must not compare less than 2^53"
        );
        assert!(
            !eval_comparison(
                "args.amount",
                CompareOp::LtEq,
                &Literal::Int(boundary),
                &bag
            ),
            "2^53+1 must not compare less-or-equal to 2^53"
        );
        assert!(
            eval_comparison(
                "args.amount",
                CompareOp::GtEq,
                &Literal::Int(boundary),
                &bag
            ),
            "2^53+1 must compare greater-or-equal to 2^53"
        );
    }

    /// Mixed int/float order above 2^53 cannot go through `f64` without
    /// collapsing distinct amounts. Fail closed rather than answer wrong.
    #[test]
    #[allow(
        clippy::cast_precision_loss,
        clippy::float_cmp,
        reason = "the lossy conversion is the premise under test"
    )]
    fn mixed_int_float_order_on_large_integers_is_fail_closed() {
        let big = 9_007_199_254_740_993_i64; // 2^53 + 1
        let boundary = 9_007_199_254_740_992_i64; // 2^53
        assert_eq!(
            big as f64, boundary as f64,
            "premise: these are indistinguishable as doubles"
        );

        let mut bag = AttributeBag::default();
        bag.set("args.amount", AttributeValue::Int(big));
        let err = super::eval_comparison(
            "args.amount",
            CompareOp::Gt,
            &Literal::Float(boundary as f64),
            &bag,
        )
        .expect_err("mixed order past 2^53 must not become a boolean");
        assert!(
            err.reason().contains("fail-closed"),
            "reason must say fail-closed: {}",
            err.reason()
        );

        bag.set("args.amount", AttributeValue::Float(boundary as f64));
        let err = super::eval_comparison("args.amount", CompareOp::Lt, &Literal::Int(big), &bag)
            .expect_err("a large int literal must not coerce through f64 either");
        assert!(
            err.reason().contains("fail-closed"),
            "reason must say fail-closed: {}",
            err.reason()
        );
    }

    /// LLM tool arguments arrive as strings. `parse::<f64>()` rounds
    /// `"9007199254740993"` onto 2^53, so a max-amount deny against an
    /// int cap would skip. Integer spellings take the same exactness
    /// bound as `Int`.
    #[test]
    fn a_string_encoded_large_int_does_not_round_through_f64() {
        let rule = crate::parser::parse_rule("args.amount > 9007199254740992: deny", "test")
            .expect("parses");
        let mut bag = AttributeBag::new();
        bag.set("args.amount", "9007199254740993");
        match evaluate_rules(std::slice::from_ref(&rule), &bag) {
            Decision::Deny { .. } => {},
            other => panic!("2^53 + 1 as a string is over the cap, got {other:?}"),
        }

        bag.set("args.amount", "5000");
        match evaluate_rules(std::slice::from_ref(&rule), &bag) {
            Decision::Allow => {},
            other => panic!("a small string amount must still compare, got {other:?}"),
        }
    }

    /// Equal attributes can be stored in another order each time, so each
    /// question is put to newly built ones.
    #[test]
    fn a_comparison_says_the_same_every_time() {
        let attributes = || {
            let mut bag = AttributeBag::new();
            bag.set("bool", true);
            bag.set("int", 5_i64);
            bag.set("large", i64::MAX);
            bag.set("float", 5.5);
            bag.set("nan", f64::NAN);
            bag.set("text", "many");
            bag.set("digits", "5");
            bag.set("set", HashSet::from(["5".to_owned(), "many".to_owned()]));
            bag.set("object", AttributeValue::NonScalar);
            bag.set_rounded_list("rounded", HashSet::from(["5".to_owned()]));
            bag.set_ambiguous("doubled");
            bag.set("nested.5", "many");
            bag
        };
        let ask = |condition: &Condition| {
            let mut answers = std::iter::repeat_with(|| {
                super::eval_condition(condition, &attributes()).map_err(|err| err.reason())
            })
            .take(32);
            let first = answers.next();
            assert!(answers.all(|next| Some(next) == first), "{condition:?}");
        };
        let check = |source: &str| {
            let expr = crate::parser::parse_predicate(source).expect("it parses");
            let Expression::Condition(condition) = expr else {
                panic!("not a single condition: {source}");
            };
            ask(&condition);
        };
        for key in [
            "bool", "int", "large", "float", "nan", "text", "digits", "set", "object", "rounded",
            "doubled", "missing",
        ] {
            for op in ["==", "!=", "<", "<=", ">", ">=", "contains"] {
                for value in ["5", "5.5", "true", "\"many\"", "\"5\""] {
                    let source = format!("{key} {op} {value}");
                    if op == "contains" && !value.starts_with('"') {
                        continue;
                    }
                    check(&source);
                }
            }
            for list in ["set", "object", "rounded", "doubled", "text", "missing"] {
                check(&format!("{key} in {list}"));
                check(&format!("{key} not in {list}"));
            }
            check(key);
            // `require(key)` asks this one, which has no notation of its own.
            ask(&Condition::IsFalse {
                key: key.to_owned(),
            });
        }
        for source in [
            "exists(text)",
            "exists(missing)",
            "text starts_with \"ma\"",
            "nested[digits] == \"many\"",
            "nested[missing] == \"many\"",
            "nested[missing] != \"many\"",
            "nested[set] == \"many\"",
            "nested[large] == \"many\"",
            "nested[float] == \"many\"",
            "nested[doubled] == \"many\"",
            "exists(doubled)",
            "set starts_with \"ma\"",
        ] {
            check(source);
        }
    }

    /// The strings and floats here stand for whole numbers that differ from the
    /// literal and round onto it. Any answer could be the wrong one.
    #[test]
    #[allow(
        clippy::cast_precision_loss,
        reason = "the lossy conversion is the premise under test"
    )]
    fn numbers_that_rounding_made_equal_are_not_compared() {
        let order = [
            CompareOp::Gt,
            CompareOp::GtEq,
            CompareOp::Lt,
            CompareOp::LtEq,
        ];
        let boundary = 9_007_199_254_740_992_i64; // 2^53
        let from_json = u64::MAX as f64;
        let refused = [
            (
                AttributeValue::from("9007199254740993.0"),
                Literal::Int(boundary),
                &order[..],
            ),
            (
                AttributeValue::from("-9007199254740993.0"),
                Literal::Int(-boundary),
                &order[..],
            ),
            (
                AttributeValue::from("9223372036854775809"),
                Literal::Float(9.223_372_036_854_776e18),
                &order[..],
            ),
            (
                AttributeValue::Float(from_json),
                Literal::Float(from_json),
                &[
                    CompareOp::Gt,
                    CompareOp::GtEq,
                    CompareOp::Lt,
                    CompareOp::LtEq,
                    CompareOp::Eq,
                    CompareOp::NotEq,
                ][..],
            ),
        ];
        for (attr, lit, ops) in refused {
            let mut bag = AttributeBag::new();
            bag.set("args.amount", attr.clone());
            for op in ops {
                let answer = super::eval_comparison("args.amount", *op, &lit, &bag);
                assert!(answer.is_err(), "{attr:?} {op:?} {lit:?} gave {answer:?}");
            }
        }
    }

    /// Rounding keeps order, so a large number away from the literal has a
    /// certain answer and must not be refused.
    #[test]
    fn a_large_number_away_from_the_literal_still_compares() {
        let mut bag = AttributeBag::new();
        bag.set("args.text", "9223372036854775809");
        bag.set("args.float", 1.8e19);
        for key in ["args.text", "args.float"] {
            assert!(eval_comparison(
                key,
                CompareOp::Gt,
                &Literal::Int(10_000),
                &bag
            ));
            assert!(!eval_comparison(
                key,
                CompareOp::LtEq,
                &Literal::Int(10_000),
                &bag
            ));
        }
        let other = Literal::Float(1.9e19);
        assert!(!eval_comparison("args.float", CompareOp::Eq, &other, &bag));
        assert!(eval_comparison(
            "args.float",
            CompareOp::NotEq,
            &other,
            &bag
        ));
    }

    #[test]
    fn mixed_int_float_order_within_exact_range_still_compares() {
        let mut bag = AttributeBag::default();
        bag.set("args.amount", AttributeValue::Int(10_000));
        assert!(
            eval_comparison("args.amount", CompareOp::Gt, &Literal::Float(9999.5), &bag),
            "10000 > 9999.5 must hold"
        );
        assert!(
            eval_comparison(
                "args.amount",
                CompareOp::Lt,
                &Literal::Float(10_000.5),
                &bag
            ),
            "10000 < 10000.5 must hold"
        );
    }

    /// Mixed int/float `==` is exact, in either operand order. From 2^53 on, an
    /// integer and the float it rounds onto have no answer.
    #[test]
    #[allow(
        clippy::cast_precision_loss,
        reason = "the lossy conversion is the premise under test"
    )]
    fn mixed_int_float_equality_is_exact() {
        let big = 9_007_199_254_740_993_i64; // 2^53 + 1
        let boundary = 9_007_199_254_740_992_i64; // 2^53
        let eq_both_ways = |i: i64, f: f64| {
            let mut bag = AttributeBag::default();
            let mut ask = |attr: AttributeValue, op, lit: &Literal| {
                bag.set("args.n", attr);
                super::eval_comparison("args.n", op, lit, &bag).ok()
            };
            let (int, float) = (AttributeValue::Int(i), AttributeValue::Float(f));
            let answer = ask(int.clone(), CompareOp::Eq, &Literal::Float(f));
            assert_eq!(
                ask(float.clone(), CompareOp::Eq, &Literal::Int(i)),
                answer,
                "`==` must be symmetric for {i} and {f}"
            );
            for not_equal in [
                ask(int, CompareOp::NotEq, &Literal::Float(f)),
                ask(float, CompareOp::NotEq, &Literal::Int(i)),
            ] {
                assert_eq!(
                    not_equal,
                    answer.map(|equal| !equal),
                    "`!=` must negate `==` for {i} and {f}"
                );
            }
            answer
        };

        assert_eq!(eq_both_ways(1, 1.0), Some(true));
        assert_eq!(eq_both_ways(1, 1.5), Some(false));
        assert_eq!(eq_both_ways(0, -0.0), Some(true));
        assert_eq!(eq_both_ways(0, f64::NAN), Some(false));
        assert_eq!(eq_both_ways(i64::MAX, f64::INFINITY), Some(false));

        let below = boundary - 1;
        assert_eq!(eq_both_ways(below, below as f64), Some(true));
        assert_eq!(eq_both_ways(-below, -below as f64), Some(true));
        assert_eq!(eq_both_ways(below, boundary as f64), Some(false));
        assert_eq!(eq_both_ways(big, boundary as f64 + 2.0), Some(false));

        // `i64::MAX as f64` rounds up to 2^63, one past the i64 range, and
        // `i64::MIN as f64` could be the next integer below.
        for i in [boundary, big, -boundary, -big, i64::MAX, i64::MIN] {
            assert_eq!(eq_both_ways(i, i as f64), None, "{i}");
        }
    }

    fn deny(reason: &str) -> Effect {
        Effect::Deny {
            reason: Some(reason.into()),
            code: None,
        }
    }

    /// Build an `Effect::Elicit` with the given scope / `on_error` for the
    /// elicitation-arm tests. Channel/kind are fixed — the arm doesn't
    /// branch on them (that's the plugin's job, which the fakes stub).
    fn elicit_effect(scope: Option<&str>, on_error: Option<&str>) -> Effect {
        Effect::Elicit(crate::step::ElicitStep {
            kind: crate::step::ElicitKind::Approval,
            plugin_name: "manager-approver".into(),
            channel: Some("ciba".into()),
            from: "user.manager".into(),
            purpose: Some("approve payroll adjustment".into()),
            scope: scope.map(std::borrow::ToOwned::to_owned),
            timeout: None,
            config_override: None,
            on_error: on_error.map(std::borrow::ToOwned::to_owned),
            source: "route.test.policy[0]".into(),
        })
    }

    fn cond(c: Condition) -> Expression {
        Expression::Condition(c)
    }

    // ----- data.* path interpolation -----

    /// Parse a predicate and evaluate it against `bag`.
    fn eval_pred(src: &str, bag: &AttributeBag) -> bool {
        let expr = crate::parser::parse_predicate(src).expect("parse predicate");
        eval_expression(&expr, bag)
    }

    fn eu_tenant_bag() -> AttributeBag {
        let mut bag = AttributeBag::new();
        bag.set("subject.tenant", "acme-eu");
        bag.set("data.tenants.acme-eu.data_region", "eu");
        bag.set("data.tenants.acme-us.data_region", "us");
        bag.set("data.org.default_region", "us");
        bag
    }

    #[test]
    fn interpolation_resolves_request_value_into_path() {
        let bag = eu_tenant_bag();
        // subject.tenant = acme-eu → data.tenants.acme-eu.data_region = eu.
        assert!(eval_pred(
            "data.tenants[subject.tenant].data_region == 'eu'",
            &bag
        ));
        assert!(!eval_pred(
            "data.tenants[subject.tenant].data_region == 'us'",
            &bag
        ));
    }

    #[test]
    fn interpolation_picks_up_different_request_value() {
        let mut bag = eu_tenant_bag();
        bag.set("subject.tenant", "acme-us"); // now resolves to the US row
        assert!(eval_pred(
            "data.tenants[subject.tenant].data_region == 'us'",
            &bag
        ));
    }

    #[test]
    fn an_ambiguous_attribute_has_no_answer() {
        let mut bag = AttributeBag::new();
        bag.set("subject.id", "alice");
        bag.set("data.envs", HashSet::from(["prod".to_owned()]));
        bag.set_ambiguous("http.request_headers.env");
        for src in [
            "http.request_headers.env",
            "exists(http.request_headers.env)",
            "http.request_headers.env == 'prod'",
            "http.request_headers.env != 'prod'",
            "http.request_headers.env > 1",
            "http.request_headers.env contains 'prod'",
            "http.request_headers.env starts_with 'prod'",
            "http.request_headers.env in data.envs",
            "http.request_headers.env not in data.envs",
            "subject.id in http.request_headers.env",
            "exists(data.envs[http.request_headers.env])",
        ] {
            for rule in [
                format!("{src}: deny"),
                format!("!({src}): deny"),
                format!("require({src})"),
            ] {
                let rule = crate::parser::parse_rule(&rule, "test").unwrap();
                assert!(
                    matches!(
                        evaluate_rules(std::slice::from_ref(&rule), &bag),
                        Decision::Deny { .. }
                    ),
                    "{rule:?}"
                );
            }
        }
        let rule = crate::parser::parse_rule("subject.id == 'eve': deny", "test").unwrap();
        assert_eq!(
            evaluate_rules(&[rule], &bag),
            Decision::Allow,
            "a rule that does not read it still decides"
        );
    }

    /// An "I cannot tell" that turned into a yes or a no in one form of condition
    /// would let a caller lift the rules written in that form.
    #[test]
    fn no_form_of_condition_answers_for_a_value_it_cannot_judge() {
        const TWO_TO_THE_53: f64 = 9_007_199_254_740_992.0;
        let mut bag = AttributeBag::new();
        bag.set("subject.id", "alice");
        bag.set("args.text", "true");
        bag.set("args.large", TWO_TO_THE_53);
        bag.set("args.whole", 1_i64 << 53);
        bag.set("args.object", AttributeValue::NonScalar);
        bag.set("args.list", HashSet::from(["alice".to_owned()]));
        bag.set_rounded_list("args.rounded", HashSet::from(["1".to_owned()]));
        bag.set_ambiguous("http.request_headers.env");

        let is_true = |key: &str| Condition::IsTrue { key: key.into() };
        let is_false = |key: &str| Condition::IsFalse { key: key.into() };
        let compare = |key: &str, op, value: Literal| Condition::Comparison {
            key: key.into(),
            op,
            value,
        };
        let is_in = |value: &str, set: &str, negate| Condition::InSet {
            value_key: value.into(),
            set_key: set.into(),
            negate,
        };
        let text = || Literal::String("a".to_owned());
        let mut unanswered = Vec::new();

        // No form can read an ambiguous key, or one it cannot spell out.
        for key in [
            "http.request_headers.env",
            "data.acc[args.object].x",
            "data.acc[subject.id].x[args.object].x",
        ] {
            unanswered.extend([
                is_true(key),
                is_false(key),
                Condition::Exists { key: key.into() },
            ]);
            unanswered.extend(
                [
                    CompareOp::Eq,
                    CompareOp::NotEq,
                    CompareOp::Gt,
                    CompareOp::GtEq,
                    CompareOp::Lt,
                    CompareOp::LtEq,
                    CompareOp::Contains,
                    CompareOp::StartsWith,
                ]
                .map(|op| compare(key, op, text())),
            );
            for negate in [false, true] {
                unanswered.push(is_in(key, "args.list", negate));
                unanswered.push(is_in("subject.id", key, negate));
            }
        }
        // The rest depends on what the form needs to know.
        for key in ["args.text", "args.large", "args.object", "args.list"] {
            unanswered.extend([is_true(key), is_false(key)]);
        }
        for op in [
            CompareOp::Gt,
            CompareOp::GtEq,
            CompareOp::Lt,
            CompareOp::LtEq,
        ] {
            for key in ["args.text", "args.object", "args.list"] {
                unanswered.push(compare(key, op, Literal::Int(1)));
            }
            unanswered.push(compare("args.large", op, Literal::Int(1 << 53)));
            unanswered.push(compare("args.whole", op, Literal::Float(TWO_TO_THE_53)));
            let limit = Literal::String("9007199254740992.0".to_owned());
            unanswered.push(compare("args.whole", op, limit));
        }
        for op in [CompareOp::Eq, CompareOp::NotEq] {
            unanswered.push(compare("args.large", op, Literal::Int(1 << 53)));
            unanswered.push(compare("args.large", op, Literal::Float(TWO_TO_THE_53)));
            unanswered.push(compare("args.whole", op, Literal::Float(TWO_TO_THE_53)));
        }
        for list in ["args.object", "args.rounded"] {
            unanswered.extend(
                [
                    text(),
                    Literal::Int(1),
                    Literal::Int(5),
                    Literal::Float(1.0),
                    Literal::Bool(true),
                ]
                .map(|item| compare(list, CompareOp::Contains, item)),
            );
            for negate in [false, true] {
                unanswered.push(is_in("subject.id", list, negate));
            }
        }
        for item in [1.5, TWO_TO_THE_53] {
            unanswered.push(compare(
                "args.list",
                CompareOp::Contains,
                Literal::Float(item),
            ));
        }
        for value in ["args.large", "args.object", "args.list"] {
            for negate in [false, true] {
                unanswered.push(is_in(value, "args.list", negate));
            }
        }

        // Each path is also written so that its last part is looked up, since what
        // is known about a value is kept under the path that this leads to.
        for name in [
            "id", "text", "large", "whole", "object", "list", "rounded", "env", "x",
        ] {
            bag.set(format!("names.{name}"), name);
        }
        let looked_up = |path: &str| {
            let (start, name) = path.rsplit_once('.').expect("a path with two parts");
            format!("{start}[names.{name}]")
        };
        let written_with_brackets: Vec<Condition> = unanswered
            .iter()
            .cloned()
            .map(|mut condition| {
                match &mut condition {
                    Condition::IsTrue { key }
                    | Condition::IsFalse { key }
                    | Condition::Exists { key }
                    | Condition::Comparison { key, .. } => *key = looked_up(key),
                    Condition::InSet {
                        value_key, set_key, ..
                    } => {
                        *value_key = looked_up(value_key);
                        *set_key = looked_up(set_key);
                    },
                }
                condition
            })
            .collect();

        for condition in unanswered.into_iter().chain(written_with_brackets) {
            let plain = Expression::Condition(condition);
            let negated = Expression::Not(Box::new(plain.clone()));
            for expression in [plain, negated] {
                assert!(
                    super::eval_expression(&expression, &bag).is_err(),
                    "{expression:?}"
                );
            }
        }
    }

    #[test]
    fn a_bare_path_has_an_answer_only_for_a_boolean() {
        let allows = |rule: &str, bag: &AttributeBag| {
            let rule = crate::parser::parse_rule(rule, "test").unwrap();
            evaluate_rules(&[rule], bag) == Decision::Allow
        };
        let mut bag = AttributeBag::new();
        assert!(allows("args.flag: deny", &bag));
        assert!(allows("require(!args.flag)", &bag));
        assert!(!allows("require(args.flag)", &bag));

        for value in [true, false] {
            bag.set("args.flag", value);
            assert_eq!(allows("args.flag: deny", &bag), !value);
            assert_eq!(allows("require(!args.flag)", &bag), !value);
            assert_eq!(allows("require(args.flag)", &bag), value);
        }

        for value in [
            AttributeValue::from("true"),
            AttributeValue::from("false"),
            AttributeValue::from(""),
            AttributeValue::from(1_i64),
            AttributeValue::from(0_i64),
            AttributeValue::from(1.0),
            AttributeValue::from(HashSet::from(["true".to_owned()])),
            AttributeValue::NonScalar,
        ] {
            bag.set("args.flag", value.clone());
            for rule in [
                "args.flag: deny",
                "!args.flag: deny",
                "require(args.flag)",
                "require(!args.flag)",
                "args.flag | args.other: deny",
            ] {
                assert!(!allows(rule, &bag), "{rule} with {value:?}");
            }
            assert!(
                allows("args.flag & args.other: deny", &bag),
                "another part of the condition settles it: {value:?}"
            );
        }
    }

    #[test]
    fn an_inner_value_that_cannot_be_looked_up_has_no_answer() {
        let mut bag = AttributeBag::new();
        bag.set("data.ids", HashSet::from(["alice".to_owned()]));
        bag.set("subject.id", "alice");
        for value in [
            AttributeValue::NonScalar,
            AttributeValue::from(HashSet::from(["5".to_owned()])),
            AttributeValue::from(9_007_199_254_740_992.0),
        ] {
            bag.set("args.id", value.clone());
            for src in [
                "data.acc[args.id].blocked",
                "!data.acc[args.id].blocked",
                "exists(data.acc[args.id].owner)",
                "data.acc[args.id].owner == 'alice'",
                "data.acc[args.id].owner != 'alice'",
                "data.acc[args.id].limit < 5",
                "data.acc[args.id].tags contains 'x'",
                "data.acc[args.id].owner starts_with 'a'",
                "data.acc[args.id].owner in data.ids",
                "subject.id not in data.acc[args.id].banned",
            ] {
                for rule in [format!("{src}: deny"), format!("require({src})")] {
                    let rule = crate::parser::parse_rule(&rule, "test").unwrap();
                    assert!(
                        matches!(
                            evaluate_rules(std::slice::from_ref(&rule), &bag),
                            Decision::Deny { .. }
                        ),
                        "{rule:?} with {value:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn missing_inner_key_makes_comparison_false() {
        let mut bag = eu_tenant_bag();
        // Drop the request value the bracket indexes on.
        bag = {
            let mut b = AttributeBag::new();
            for (k, v) in bag.iter() {
                if k != "subject.tenant" {
                    b.set(k, v.clone());
                }
            }
            b
        };
        assert!(!eval_pred(
            "data.tenants[subject.tenant].data_region == 'eu'",
            &bag
        ));
        assert!(
            eval_pred("data.tenants[subject.tenant].data_region != 'eu'", &bag),
            "NotEq on an unresolvable path must match !(==), not fall through"
        );
    }

    #[test]
    fn a_path_with_brackets_exists_only_if_it_leads_to_a_value() {
        let mut bag = AttributeBag::new();
        bag.set("subject.id", "alice");
        bag.set("data.ids", HashSet::from(["alice".to_owned()]));
        for condition in [
            "exists(data.acc[args.id].owner)",
            "data.acc[args.id].owner in data.ids",
            "subject.id in data.acc[args.id].banned",
        ] {
            assert!(!eval_pred(condition, &bag), "{condition}");
        }
        for condition in [
            "data.acc[args.id].owner not in data.ids",
            "subject.id not in data.acc[args.id].banned",
        ] {
            assert!(eval_pred(condition, &bag), "{condition}");
        }

        // With the value there, the same paths lead somewhere.
        bag.set("args.id", "a");
        bag.set("data.acc.a.owner", "alice");
        bag.set("data.acc.a.teams.alice.role", "admin");
        bag.set("data.acc.a.banned", HashSet::from(["alice".to_owned()]));
        for condition in [
            "exists(data.acc[args.id].owner)",
            "data.acc[args.id].owner in data.ids",
            "subject.id in data.acc[args.id].banned",
            "exists(data.acc[args.id].teams[subject.id].role)",
        ] {
            assert!(eval_pred(condition, &bag), "{condition}");
        }
    }

    /// A limit that is off by one lets through the first value it should stop.
    #[test]
    fn a_number_at_the_limit_is_on_the_side_its_operator_says() {
        let mut bag = AttributeBag::new();
        for (value, limit) in [
            (AttributeValue::from(5_i64), "5"),
            (AttributeValue::from(5_i64), "5.0"),
            (AttributeValue::from(5.0), "5"),
            (AttributeValue::from(0.5), "0.5"),
            (AttributeValue::from("5"), "5"),
        ] {
            bag.set("args.n", value.clone());
            for (operator, holds) in [("<", false), ("<=", true), (">", false), (">=", true)] {
                assert_eq!(
                    eval_pred(&format!("args.n {operator} {limit}"), &bag),
                    holds,
                    "{value:?} {operator} {limit}"
                );
            }
            // Only order reads a text as a number.
            let is_number = !matches!(value, AttributeValue::String(_));
            assert_eq!(
                eval_pred(&format!("args.n == {limit}"), &bag),
                is_number,
                "{value:?} == {limit}"
            );
        }
    }

    #[test]
    fn missing_inner_key_keeps_require_fail_closed() {
        // `require(X)` desugars to a *rule* — condition `IsFalse(X)` + deny —
        // NOT a bare `IsTrue` predicate. An unresolvable interpolated path is
        // absent → falsy → `IsFalse(X)` is true → the rule fires → deny. This
        // is the invariant `require` exists for, so drive the real require
        // path (`parse_rule` + `evaluate_rules`), not `parse_predicate`.
        let rule =
            crate::parser::parse_rule("require(data.tenants[subject.tenant].data_region)", "test")
                .unwrap();
        let bag = AttributeBag::new(); // no subject.tenant, no data.*
        assert!(
            matches!(evaluate_rules(&[rule], &bag), Decision::Deny { .. }),
            "require over an unresolvable path must deny (fail closed)",
        );
    }

    #[test]
    fn require_over_resolvable_truthy_path_allows() {
        // Companion to the fail-closed case: when the interpolated path
        // resolves to a truthy boolean, `IsFalse(X)` is false → the require
        // rule does NOT fire → allow. Proves the deny above comes from
        // unresolvability, not from `require` always denying.
        let rule =
            crate::parser::parse_rule("require(data.tenants[subject.tenant].allowed)", "test")
                .unwrap();
        let mut bag = AttributeBag::new();
        bag.set("subject.tenant", "acme");
        bag.set("data.tenants.acme.allowed", true);
        assert_eq!(evaluate_rules(&[rule], &bag), Decision::Allow);
    }

    #[test]
    fn interpolation_works_with_contains_on_a_set() {
        let mut bag = AttributeBag::new();
        bag.set("subject.id", "support-bot");
        bag.set(
            "data.agents.support-bot.allowed_models",
            std::collections::HashSet::from(["vllm/*".to_owned(), "anthropic/*".to_owned()]),
        );
        assert!(eval_pred(
            "data.agents[subject.id].allowed_models contains 'vllm/*'",
            &bag
        ));
        assert!(!eval_pred(
            "data.agents[subject.id].allowed_models contains 'openai/*'",
            &bag
        ));
    }

    #[test]
    fn numeric_request_value_coerces_into_path() {
        let mut bag = AttributeBag::new();
        bag.set("subject.tier", 2_i64);
        bag.set("data.limits.2.max_cost", "cheap");
        assert!(eval_pred(
            "data.limits[subject.tier].max_cost == 'cheap'",
            &bag
        ));
    }

    #[test]
    fn non_interpolated_keys_still_work() {
        let bag = eu_tenant_bag();
        assert!(eval_pred("data.org.default_region == 'us'", &bag));
        assert!(eval_pred("subject.tenant == 'acme-eu'", &bag));
    }

    // ----- Decision-level semantics -----

    #[test]
    fn empty_rules_allow() {
        let mut bag = AttributeBag::new();
        assert_eq!(evaluate_rules(&[], &bag), Decision::Allow);
    }

    #[test]
    fn first_deny_halts() {
        let mut bag = AttributeBag::new();
        bag.set("a", true);
        bag.set("b", true);

        let rules = vec![
            rule(
                cond(Condition::IsTrue { key: "a".into() }),
                deny("first"),
                "r0",
            ),
            rule(
                cond(Condition::IsTrue { key: "b".into() }),
                deny("second"),
                "r1",
            ),
        ];

        match evaluate_rules(&rules, &bag) {
            Decision::Deny {
                reason,
                rule_source,
            } => {
                assert_eq!(reason.as_deref(), Some("first"));
                assert_eq!(rule_source, "r0");
            },
            d => panic!("expected Deny, got {d:?}"),
        }
    }

    #[test]
    fn allow_does_not_short_circuit() {
        // Explicit allow continues evaluation. A later deny still fires.
        let mut bag = AttributeBag::new();
        bag.set("ok", true);
        bag.set("bad", true);

        let rules = vec![
            rule(
                cond(Condition::IsTrue { key: "ok".into() }),
                Effect::Allow,
                "r0_allow",
            ),
            rule(
                cond(Condition::IsTrue { key: "bad".into() }),
                deny("later"),
                "r1_deny",
            ),
        ];

        match evaluate_rules(&rules, &bag) {
            Decision::Deny { rule_source, .. } => assert_eq!(rule_source, "r1_deny"),
            d => panic!("allow short-circuited; expected later deny, got {d:?}"),
        }
    }

    #[test]
    fn unmatched_rules_dont_fire() {
        let mut bag = AttributeBag::new(); // "denied" missing → false
        let rules = vec![rule(
            cond(Condition::IsTrue {
                key: "denied".into(),
            }),
            deny("shouldn't fire"),
            "r0",
        )];
        assert_eq!(evaluate_rules(&rules, &bag), Decision::Allow);
    }

    #[test]
    fn missing_key_matches_cmf_extensions_table() {
        tracing::debug!(
            "docs/content/concepts/cmf-extensions.md — APL missing-key row: \
             presence/equality/membership/order are false; negated forms are true"
        );
        let bag = AttributeBag::new();
        assert!(!eval_pred("authenticated", &bag));
        assert!(!eval_pred(r#"subject.id == "alice""#, &bag));
        assert!(!eval_pred(r#"subject.roles contains "hr""#, &bag));
        assert!(!eval_pred("http.status > 0", &bag));
        assert!(
            eval_pred(r#"subject.id != "alice""#, &bag),
            "!= on an absent key is true (duality with !(==))"
        );
        assert!(
            eval_pred("!authenticated", &bag),
            "negation of an absent key is true"
        );
        assert!(
            eval_pred(r#"!(subject.id == "alice")"#, &bag),
            "`!(...)` of a missing comparison is true"
        );
        assert!(
            eval_pred("subject.type not in blocked_types", &bag),
            "`not in` on a missing set is true"
        );
        let rule = crate::parser::parse_rule("require(authenticated)", "test")
            .expect("require(authenticated) parses");
        assert!(
            matches!(evaluate_rules(&[rule], &bag), Decision::Deny { .. }),
            "require(authenticated) fires on an empty bag"
        );
        let denylist =
            crate::parser::parse_rule("require(subject.type not in blocked_types)", "test")
                .expect("require(not in) parses");
        assert!(
            matches!(evaluate_rules(&[denylist], &bag), Decision::Allow),
            "require(subject.type not in blocked_types) Allows: missing-key `not in` is true, so require does not fire"
        );
    }

    #[test]
    fn missing_key_is_false() {
        let mut bag = AttributeBag::new();
        assert!(!eval_condition(
            &Condition::IsTrue {
                key: "missing".into()
            },
            &bag
        ));
        assert!(eval_condition(
            &Condition::IsFalse {
                key: "missing".into()
            },
            &bag
        ));
        // Comparison on missing: equality is false; `!=` is a separate test.
        assert!(!eval_condition(
            &Condition::Comparison {
                key: "missing".into(),
                op: CompareOp::Eq,
                value: 1_i64.into(),
            },
            &bag,
        ));
    }

    #[test]
    fn and_or_not_combinators() {
        let mut bag = AttributeBag::new();
        bag.set("a", true);
        bag.set("b", false);

        let a = cond(Condition::IsTrue { key: "a".into() });
        let b = cond(Condition::IsTrue { key: "b".into() });

        assert!(eval_expression(
            &Expression::And(vec![a.clone(), a.clone()]),
            &bag
        ));
        assert!(!eval_expression(
            &Expression::And(vec![a.clone(), b.clone()]),
            &bag
        ));
        assert!(eval_expression(
            &Expression::Or(vec![a.clone(), b.clone()]),
            &bag
        ));
        assert!(!eval_expression(
            &Expression::Or(vec![b.clone(), b.clone()]),
            &bag
        ));
        assert!(eval_expression(&Expression::Not(Box::new(b)), &bag));
    }

    #[test]
    fn and_or_ignore_unorderable_when_a_sibling_settles() {
        let mut bag = AttributeBag::new();
        bag.set("args.amount", "lots");
        bag.set("subject.role", "admin");

        let decide = |src: &str| {
            let rule = crate::parser::parse_rule(src, "test").expect("rule parses");
            evaluate_rules(std::slice::from_ref(&rule), &bag)
        };

        let allow = |src: &str| {
            assert_eq!(
                decide(src),
                Decision::Allow,
                "settled predicate should allow: {src}"
            );
        };
        let rule_fired = |src: &str| {
            assert_eq!(
                decide(src),
                Decision::Deny {
                    reason: Some("blocked".into()),
                    rule_source: "test".into(),
                },
                "true predicate should fire the deny rule: {src}"
            );
        };
        let still_unorderable = |src: &str| match decide(src) {
            Decision::Deny {
                reason,
                rule_source,
            } => {
                let reason = reason.expect("fail-closed deny carries a reason");
                assert!(
                    reason.contains("fail-closed"),
                    "unsettled predicate: {src}: {reason}"
                );
                assert!(
                    reason.contains("args.amount"),
                    "unorderable key: {src}: {reason}"
                );
                assert_eq!(rule_source, "test", "unsettled predicate source: {src}");
            },
            other => panic!("{src}: expected an unorderable deny, got {other:?}"),
        };

        allow(r#"args.amount > 10000 & subject.role == "guest": deny("blocked")"#);
        allow(r#"subject.role == "guest" & args.amount > 10000: deny("blocked")"#);
        rule_fired(r#"args.amount > 10000 | subject.role == "admin": deny("blocked")"#);
        rule_fired(r#"subject.role == "admin" | args.amount > 10000: deny("blocked")"#);

        still_unorderable(r#"args.amount > 10000 | subject.role == "guest": deny("blocked")"#);
        still_unorderable(r#"subject.role == "guest" | args.amount > 10000: deny("blocked")"#);
        still_unorderable(r#"args.amount > 10000 & subject.role == "admin": deny("blocked")"#);
        still_unorderable(r#"subject.role == "admin" & args.amount > 10000: deny("blocked")"#);

        allow(r#"require(args.amount <= 10000 | subject.role == "admin")"#);
        allow(r#"require(subject.role == "admin" | args.amount <= 10000)"#);
        allow(r#"!(args.amount > 10000 | subject.role == "admin"): deny("blocked")"#);
        rule_fired(r#"!(args.amount > 10000 & subject.role == "guest"): deny("blocked")"#);

        still_unorderable(r#"require(args.amount <= 10000, subject.role == "admin")"#);
        still_unorderable(r#"require(subject.role == "admin", args.amount <= 10000)"#);
    }

    #[test]
    fn int_comparisons() {
        let mut bag = AttributeBag::new();
        bag.set("delegation.depth", 3_i64);

        let cmp = |op| Condition::Comparison {
            key: "delegation.depth".into(),
            op,
            value: 2_i64.into(),
        };
        assert!(eval_condition(&cmp(CompareOp::Gt), &bag));
        assert!(eval_condition(&cmp(CompareOp::GtEq), &bag));
        assert!(!eval_condition(&cmp(CompareOp::Lt), &bag));
        assert!(!eval_condition(&cmp(CompareOp::Eq), &bag));
        assert!(eval_condition(&cmp(CompareOp::NotEq), &bag));
    }

    #[test]
    fn int_to_float_promotion_in_comparison() {
        let mut bag = AttributeBag::new();
        bag.set("delegation.depth", 2_i64);
        // `delegation.depth > 2.5` — int promotes to float for the compare.
        assert!(!eval_condition(
            &Condition::Comparison {
                key: "delegation.depth".into(),
                op: CompareOp::Gt,
                value: 2.5_f64.into(),
            },
            &bag,
        ));
        assert!(eval_condition(
            &Condition::Comparison {
                key: "delegation.depth".into(),
                op: CompareOp::Lt,
                value: 2.5_f64.into(),
            },
            &bag,
        ));
    }

    #[test]
    fn numeric_string_args_coerce_for_order_comparison() {
        // LLMs routinely send numeric tool-args as strings, e.g.
        // `args.amount = "25000"`. An order comparison must still fire so a
        // gate like `when: args.amount > 10000` (and the elicitation
        // `scope: args.amount <= 25000`) work. Regression for the demo bug
        // where a string amount slipped past the approval threshold.
        let mut bag = AttributeBag::new();
        bag.set("args.amount", "25000");
        let cmp = |op, v: i64| Condition::Comparison {
            key: "args.amount".into(),
            op,
            value: v.into(),
        };
        assert!(
            eval_condition(&cmp(CompareOp::Gt, 10000), &bag),
            "\"25000\" > 10000"
        );
        assert!(
            eval_condition(&cmp(CompareOp::LtEq, 25000), &bag),
            "\"25000\" <= 25000"
        );
        assert!(
            !eval_condition(&cmp(CompareOp::Gt, 25000), &bag),
            "\"25000\" > 25000 is false"
        );
    }

    #[test]
    fn equality_is_typed_while_ordering_coerces_numeric_strings() {
        let decide = |source: &str, value: AttributeValue| {
            let rule = crate::parser::parse_rule(source, "test").expect("the rule parses");
            let mut bag = AttributeBag::new();
            bag.set("args.amount", value);
            evaluate_rules(&[rule], &bag)
        };
        let denied = |source: &str, value: AttributeValue| {
            matches!(decide(source, value), Decision::Deny { .. })
        };
        let string = |s: &str| AttributeValue::String(s.to_owned());

        assert!(
            !denied("args.amount == 0: deny", string("0")),
            "`==` does not coerce: the string \"0\" is not the number 0"
        );
        assert!(
            !denied(r#"args.amount == "0": deny"#, AttributeValue::Int(0)),
            "`==` does not coerce: the number 0 is not the string \"0\""
        );
        assert!(
            !denied("args.amount == true: deny", string("true")),
            "`==` does not coerce: the string \"true\" is not the Boolean true"
        );
        assert!(
            denied("args.amount == 0: deny", AttributeValue::Float(0.0)),
            "`==` compares an integer and a float by value"
        );
        assert!(
            denied("args.amount != 0: deny", string("0")),
            "`!=` is the negation of `==`, so it holds across types"
        );
        assert!(
            denied("args.amount <= 0: deny", string("0")),
            "ordering coerces the numeric string \"0\""
        );
        assert!(
            !denied("args.amount < 0: deny", string("0")),
            "a coerced numeric string orders by value, not fail-closed"
        );
        assert!(
            denied("args.amount < 0: deny", AttributeValue::Bool(true)),
            "ordering a Boolean is unorderable and fails closed"
        );
    }

    #[test]
    fn missing_key_not_eq_is_true() {
        // Duality: `x != "admin"` must match `!(x == "admin")` when x
        // is absent. Returning false for NotEq let
        // `role != "admin": deny` fall through to Allow for a request
        // that simply omitted the attribute.
        let bag = AttributeBag::new();
        assert!(eval_condition(
            &Condition::Comparison {
                key: "subject.role".into(),
                op: CompareOp::NotEq,
                value: "admin".into(),
            },
            &bag,
        ));
        assert!(!eval_condition(
            &Condition::Comparison {
                key: "subject.role".into(),
                op: CompareOp::Eq,
                value: "admin".into(),
            },
            &bag,
        ));
    }

    #[test]
    fn missing_attribute_not_eq_deny_fails_closed() {
        let rule = crate::parser::parse_rule(r#"subject.role != "admin": deny"#, "test")
            .expect("a not-equal deny rule parses");
        let bag = AttributeBag::new();
        assert!(
            matches!(evaluate_rules(&[rule], &bag), Decision::Deny { .. }),
            "an allow-list deny must fire when the attribute is missing"
        );

        let rule = crate::parser::parse_rule(r#"subject.role != "admin": deny"#, "test")
            .expect("a not-equal deny rule parses");
        let mut bag = AttributeBag::new();
        bag.set("subject.role", "admin");
        assert_eq!(
            evaluate_rules(&[rule], &bag),
            Decision::Allow,
            "the matching role must not be denied"
        );
    }

    #[test]
    fn only_numbers_have_an_order() {
        let ask = |amount: AttributeValue, literal: &str| {
            let mut bag = AttributeBag::new();
            bag.set("args.amount", amount);
            ["<", "<=", ">", ">="].map(|op| {
                let source = format!("args.amount {op} {literal}");
                let condition = crate::parser::parse_predicate(&source).expect("it parses");
                (source, super::eval_expression(&condition, &bag).is_ok())
            })
        };
        // A list with one number in it is what a caller could send to slip
        // past a limit on the number.
        let no_numbers: [AttributeValue; 8] = [
            "".into(),
            "10k".into(),
            true.into(),
            false.into(),
            AttributeValue::StringSet(HashSet::new()),
            AttributeValue::StringSet(HashSet::from(["25000".to_owned()])),
            AttributeValue::StringSet(HashSet::from(["1".to_owned(), "2".to_owned()])),
            AttributeValue::NonScalar,
        ];
        for amount in no_numbers {
            for (source, has_answer) in ask(amount.clone(), "10") {
                assert!(!has_answer, "{source} for {amount:?}");
            }
        }
        for literal in ["''", "'10k'", "true", "false"] {
            for (source, has_answer) in ask(5.into(), literal) {
                assert!(!has_answer, "{source}");
            }
        }
        for amount in [AttributeValue::Int(5), 5.5.into(), "5".into()] {
            for (source, has_answer) in ask(amount.clone(), "10") {
                assert!(has_answer, "{source} for {amount:?}");
            }
        }
    }

    #[test]
    fn non_numeric_amount_order_deny_fails_closed() {
        // `args.amount > 10000: deny` that treats a failed order
        // comparison as false Allows `"NaN"` and `"-Infinity"` (IEEE
        // `>` is false) and `"Infinity"` / `"lots"` once they are
        // classified as non-numeric. Fail closed: the phase Denies,
        // including under `!(...)`, so there is no boolean that permits.
        let rule = crate::parser::parse_rule("args.amount > 10000: deny", "test")
            .expect("max-amount deny parses");
        let negated = crate::parser::parse_rule("!(args.amount > 10000): deny", "test")
            .expect("negated max-amount deny parses");

        let amounts: [AttributeValue; 10] = [
            "NaN".into(),
            "nan".into(),
            "inf".into(),
            "-inf".into(),
            "Infinity".into(),
            "-Infinity".into(),
            "lots".into(),
            f64::NAN.into(),
            f64::INFINITY.into(),
            f64::NEG_INFINITY.into(),
        ];
        let mut bag = AttributeBag::new();
        for amount in amounts {
            bag.set("args.amount", amount.clone());
            match evaluate_rules(std::slice::from_ref(&rule), &bag) {
                Decision::Deny { reason, .. } => {
                    let reason = reason.expect("fail-closed deny carries a reason");
                    assert!(
                        reason.contains("fail-closed"),
                        "{amount:?}: reason must say fail-closed: {reason}"
                    );
                    assert!(
                        reason.contains("args.amount"),
                        "{amount:?}: reason must name the key: {reason}"
                    );
                },
                d => panic!("{amount:?}: a non-numeric amount must deny, got {d:?}"),
            }
            match evaluate_rules(std::slice::from_ref(&negated), &bag) {
                Decision::Deny { reason, .. } => {
                    let reason = reason.expect("fail-closed deny carries a reason");
                    assert!(
                        reason.contains("fail-closed"),
                        "!(...): {amount:?}: {reason}"
                    );
                },
                d => panic!("!(...) {amount:?} must still deny, got {d:?}"),
            }
        }

        bag.set("args.amount", "5000");
        assert_eq!(
            evaluate_rules(std::slice::from_ref(&rule), &bag),
            Decision::Allow,
            "a finite amount under the cap must still allow"
        );

        bag.set("args.amount", "25000");
        match evaluate_rules(std::slice::from_ref(&rule), &bag) {
            Decision::Deny { reason, .. } => assert!(
                !reason.as_deref().is_some_and(|r| r.contains("fail-closed")),
                "a numeric over-cap deny is the rule, not Unorderable: {reason:?}"
            ),
            d => panic!("\"25000\" > 10000 must deny, got {d:?}"),
        }

        // Missing stays false: the cap does not fire.
        assert_eq!(
            evaluate_rules(std::slice::from_ref(&rule), &AttributeBag::new()),
            Decision::Allow,
            "a missing amount is not Unorderable"
        );
    }

    /// A delegation invoker that allows without minting a credential.
    struct AllowsWithoutCredential;

    #[async_trait::async_trait]
    impl DelegationInvoker for AllowsWithoutCredential {
        async fn delegate(
            &self,
            _step: &crate::step::DelegateStep,
        ) -> Result<crate::step::DelegationOutcome, crate::step::DelegationError> {
            Ok(crate::step::DelegationOutcome {
                decision: Decision::Allow,
                granted_permissions: vec!["read".into()],
                granted_audience: None,
                granted_expires_at: None,
            })
        }
    }

    /// An allow with no minted credential is a failed delegation: it grants
    /// nothing, clears earlier grant facts, and follows the step's `on_error`.
    #[tokio::test]
    async fn delegate_allow_without_credential_grants_nothing() {
        use crate::step::delegation_bag_keys as bk;

        for (on_error, denies) in [(None, true), (Some("continue".to_owned()), false)] {
            let mut bag = AttributeBag::new();
            bag.set(bk::GRANTED, true);
            bag.set(bk::GRANTED_AUDIENCE, "earlier-api");
            let steps = vec![Effect::Delegate(crate::step::DelegateStep {
                plugin_name: "idp".into(),
                config_override: None,
                on_error,
                source: "delegate.test".into(),
            })];
            let decision = evaluate_effects(
                &steps,
                &mut bag,
                &(Arc::new(FakePdp {
                    decision: Decision::Allow,
                }) as Arc<dyn PdpResolver>),
                &null_plugins(),
                &(Arc::new(AllowsWithoutCredential) as Arc<dyn DelegationInvoker>),
                &noop_elicitations(),
                crate::step::DispatchPhase::Pre,
                &mut crate::route::RoutePayload::new(serde_json::Value::Null),
            )
            .await
            .decision;

            assert_eq!(
                matches!(decision, Decision::Deny { .. }),
                denies,
                "{decision:?}"
            );
            assert!(!bag.contains(bk::GRANTED), "no credential, no grant");
            assert!(
                !bag.contains(bk::GRANTED_AUDIENCE),
                "earlier facts are cleared"
            );
            assert!(
                !bag.contains(bk::GRANTED_PERMISSIONS),
                "no credential, no permissions"
            );
        }
    }

    #[tokio::test]
    async fn when_unorderable_amount_is_fail_closed() {
        // `Effect::When` is a second evaluation entry: treating
        // Unorderable as false would skip the body and Allow.
        let mut bag = AttributeBag::new();
        bag.set("args.amount", "NaN");
        let steps = vec![Effect::When {
            condition: crate::parser::parse_predicate("args.amount > 10000")
                .expect("predicate parses"),
            body: vec![Effect::Deny {
                reason: Some("over cap".into()),
                code: None,
            }],
            source: "when.test".into(),
        }];
        match evaluate_effects(
            &steps,
            &mut bag,
            &(Arc::new(FakePdp {
                decision: Decision::Allow,
            }) as Arc<dyn PdpResolver>),
            &null_plugins(),
            &noop_delegations(),
            &noop_elicitations(),
            crate::step::DispatchPhase::Pre,
            &mut crate::route::RoutePayload::new(serde_json::Value::Null),
        )
        .await
        .decision
        {
            Decision::Deny {
                reason,
                rule_source,
            } => {
                let reason = reason.expect("fail-closed deny carries a reason");
                assert!(
                    reason.contains("fail-closed"),
                    "reason must say fail-closed: {reason}"
                );
                assert_eq!(rule_source, "when.test");
            },
            d => panic!("an unorderable When condition must deny, got {d:?}"),
        }
    }

    #[test]
    fn string_equality_no_ordering() {
        let mut bag = AttributeBag::new();
        bag.set("subject.id", "alice");

        assert!(eval_condition(
            &Condition::Comparison {
                key: "subject.id".into(),
                op: CompareOp::Eq,
                value: "alice".into(),
            },
            &bag,
        ));
        // Order operators on a non-numeric string cannot be a boolean:
        // `false` would skip a deny rule. The phase Denies instead.
        let rule = rule(
            Expression::Condition(Condition::Comparison {
                key: "subject.id".into(),
                op: CompareOp::Gt,
                value: "alice".into(),
            }),
            deny("ordered strings"),
            "test",
        );
        match evaluate_rules(&[rule], &bag) {
            Decision::Deny { reason, .. } => {
                let reason = reason.expect("fail-closed deny carries a reason");
                assert!(
                    reason.contains("fail-closed"),
                    "reason must say fail-closed: {reason}"
                );
            },
            d => panic!("order on a non-numeric string must deny, got {d:?}"),
        }
    }

    #[test]
    fn contains_set_membership() {
        let mut bag = AttributeBag::new();
        bag.set(
            "session.labels",
            HashSet::from(["PII".to_owned(), "financial".to_owned()]),
        );

        assert!(eval_condition(
            &Condition::Comparison {
                key: "session.labels".into(),
                op: CompareOp::Contains,
                value: "PII".into(),
            },
            &bag,
        ));
        assert!(!eval_condition(
            &Condition::Comparison {
                key: "session.labels".into(),
                op: CompareOp::Contains,
                value: "PHI".into(),
            },
            &bag,
        ));
        // Contains on a non-set attribute → false.
        bag.set("subject.id", "alice");
        assert!(!eval_condition(
            &Condition::Comparison {
                key: "subject.id".into(),
                op: CompareOp::Contains,
                value: "alice".into(),
            },
            &bag,
        ));
    }

    #[test]
    fn contains_has_no_answer_for_a_value_that_was_not_kept() {
        let mut bag = AttributeBag::new();
        bag.set("args.tags", AttributeValue::NonScalar);
        let has_secret = Expression::Condition(Condition::Comparison {
            key: "args.tags".into(),
            op: CompareOp::Contains,
            value: "secret".into(),
        });
        // Under a negation a "no" would grant what the rule withholds.
        for expr in [
            has_secret.clone(),
            Expression::Not(Box::new(has_secret.clone())),
        ] {
            let err = super::eval_expression(&expr, &bag).expect_err("no answer");
            assert!(err.reason().contains("`args.tags`"), "{}", err.reason());
            assert!(err.reason().contains("contains"), "{}", err.reason());
        }

        // An absent list holds nothing, so that is an answer.
        assert!(!eval_expression(&has_secret, &AttributeBag::new()));
    }

    #[test]
    fn in_has_no_answer_for_a_list_that_was_not_kept() {
        let mut bag = AttributeBag::new();
        bag.set("subject.id", "alice");
        bag.set("args.names", AttributeValue::NonScalar);
        let in_names = |value: &str, negate| {
            Expression::Condition(Condition::InSet {
                value_key: value.into(),
                set_key: "args.names".into(),
                negate,
            })
        };
        for negate in [false, true] {
            let expr = in_names("subject.id", negate);
            // Under a negation a guess would grant what the rule withholds.
            for expr in [expr.clone(), Expression::Not(Box::new(expr))] {
                let err = super::eval_expression(&expr, &bag).expect_err("no answer");
                assert!(err.reason().contains("`args.names`"), "{}", err.reason());
            }
            // An absent value is in no list, whatever the list holds.
            assert_eq!(
                eval_expression(&in_names("subject.absent", negate), &bag),
                negate
            );
        }

        // An absent list holds nothing, so that is an answer. So is a text,
        // which is not a list.
        let mut bag = AttributeBag::new();
        bag.set("subject.id", "alice");
        for _ in 0..2 {
            assert!(!eval_expression(&in_names("subject.id", false), &bag));
            assert!(eval_expression(&in_names("subject.id", true), &bag));
            bag.set("args.names", "alice");
        }
    }

    #[test]
    fn contains_looks_a_literal_up_as_the_list_keeps_it() {
        let mut bag = AttributeBag::new();
        let ids = ["5", "0", "true", "9007199254740993"].map(str::to_owned);
        bag.set("args.ids", HashSet::from(ids.clone()));
        bag.set("args.id", 5_i64);
        bag.set("args.object", AttributeValue::NonScalar);
        bag.set_rounded_list("args.rounded", HashSet::from(ids));
        for (literal, listed) in [
            ("'5'", Some(true)),
            ("5", Some(true)),
            ("5.0", Some(true)),
            ("-0.0", Some(true)),
            ("true", Some(true)),
            ("9007199254740993", Some(true)),
            ("'6'", Some(false)),
            ("6", Some(false)),
            ("-5", Some(false)),
            ("false", Some(false)),
            ("5.5", None),
            ("9007199254740993.0", None),
        ] {
            let ask = |list: &str| {
                // A policy built in code can hold a literal that the parser refuses.
                let condition = match literal.parse() {
                    Ok(number) if literal.contains('.') => {
                        Expression::Condition(Condition::Comparison {
                            key: list.to_owned(),
                            op: CompareOp::Contains,
                            value: Literal::Float(number),
                        })
                    },
                    _ => crate::parser::parse_predicate(&format!("{list} contains {literal}"))
                        .expect("a condition"),
                };
                super::eval_expression(&condition, &bag)
            };
            assert_eq!(ask("args.ids").ok(), listed, "{literal}");
            // A caller could otherwise hide a number behind `{}` or a rounded one.
            assert!(ask("args.object").is_err(), "{literal}");
            assert!(ask("args.rounded").is_err(), "{literal}");
            for no_list in ["args.id", "args.absent"] {
                assert_eq!(ask(no_list).ok(), Some(false), "{no_list}: {literal}");
            }
        }
    }

    #[test]
    fn in_looks_a_value_up_as_the_list_keeps_it() {
        let in_ids = |negate| {
            Expression::Condition(Condition::InSet {
                value_key: "args.id".into(),
                set_key: "args.ids".into(),
                negate,
            })
        };
        let two_to_the_53 = 9_007_199_254_740_992.0;
        for (value, listed) in [
            (AttributeValue::from("5"), Some(true)),
            (AttributeValue::from(5_i64), Some(true)),
            (AttributeValue::from(5.0), Some(true)),
            (AttributeValue::from(-0.0), Some(true)),
            (AttributeValue::from(true), Some(true)),
            (AttributeValue::from("6"), Some(false)),
            (AttributeValue::from(6_i64), Some(false)),
            (AttributeValue::from(false), Some(false)),
            (AttributeValue::from(5.5), None),
            (AttributeValue::from(f64::NAN), None),
            (AttributeValue::from(two_to_the_53), None),
            (AttributeValue::from(-two_to_the_53), None),
            (AttributeValue::StringSet(["5".to_owned()].into()), None),
            (AttributeValue::NonScalar, None),
        ] {
            let mut bag = AttributeBag::new();
            bag.set("args.id", value.clone());
            let ids = ["5", "0", "true", "9007199254740992"].map(str::to_owned);
            bag.set("args.ids", std::collections::HashSet::from(ids));
            for negate in [false, true] {
                let answer = super::eval_expression(&in_ids(negate), &bag);
                if let Some(listed) = listed {
                    assert_eq!(answer.expect("an answer"), listed != negate, "{value:?}");
                } else {
                    let reason = answer.expect_err("no answer").reason();
                    assert!(reason.contains("`args.id`"), "{reason}");
                }
            }
        }
    }

    #[test]
    fn starts_with_tests_a_string_prefix() {
        let mut bag = AttributeBag::new();
        bag.set("http.authorization.credentials", "sk-oai-abc");
        bag.set("session.labels", HashSet::from(["sk-oai-abc".to_owned()]));
        bag.set("delegation.depth", 2_i64);
        let starts_with = |key: &str, prefix: &str| {
            eval_condition(
                &Condition::Comparison {
                    key: key.into(),
                    op: CompareOp::StartsWith,
                    value: prefix.into(),
                },
                &bag,
            )
        };

        assert!(starts_with("http.authorization.credentials", "sk-oai-"));
        assert!(starts_with("http.authorization.credentials", ""));
        assert!(
            !starts_with("http.authorization.credentials", "SK-OAI-"),
            "the prefix is case-sensitive"
        );
        assert!(
            !starts_with("session.labels", "sk-oai-"),
            "a set is not a string"
        );
        assert!(
            !starts_with("delegation.depth", "2"),
            "an integer is not a string"
        );
        assert!(
            !starts_with("absent.key", ""),
            "an absent key starts with nothing"
        );
    }

    /// A GET to `/health`: `http.method > 1` cannot be ordered, and every
    /// other operand below is definite.
    fn health_check_bag() -> AttributeBag {
        let mut bag = AttributeBag::new();
        bag.set("http.method", "GET");
        bag.set("http.path", "/health");
        bag
    }

    #[test]
    fn a_condition_error_is_never_absorbed_by_a_definite_operand() {
        let bag = health_check_bag();
        for predicate in [
            "http.method > 1 & http.path == '/admin'",
            "http.path == '/admin' & http.method > 1",
            "http.method > 1 | http.path == '/health'",
            "http.path == '/health' | http.method > 1",
            "!(http.method > 1)",
            "!(http.method > 1 & http.path == '/admin')",
        ] {
            let expr = crate::parser::parse_predicate(predicate).expect(predicate);
            let err = evaluate_condition(&expr, &bag).expect_err(predicate);
            assert!(err.reason.contains("`http.method`"), "{predicate}: {err}");
        }
    }

    #[test]
    fn authorization_still_lets_a_definite_operand_settle_the_result() {
        let bag = health_check_bag();
        for (predicate, settled) in [
            ("http.method > 1 & http.path == '/admin'", false),
            ("http.path == '/admin' & http.method > 1", false),
            ("http.method > 1 | http.path == '/health'", true),
            ("http.path == '/health' | http.method > 1", true),
        ] {
            let expr = crate::parser::parse_predicate(predicate).expect(predicate);
            assert_eq!(
                super::eval_expression(&expr, &bag).ok(),
                Some(settled),
                "{predicate}"
            );
        }
    }

    #[test]
    fn a_condition_without_errors_evaluates_as_authorization_does() {
        let bag = health_check_bag();
        for (predicate, expected) in [
            ("http.method == 'GET' & http.path == '/health'", true),
            ("http.method == 'POST' | http.path == '/admin'", false),
            ("!(http.method == 'POST')", true),
            ("exists(http.request_headers['x-api-key'])", false),
        ] {
            let expr = crate::parser::parse_predicate(predicate).expect(predicate);
            assert_eq!(evaluate_condition(&expr, &bag), Ok(expected), "{predicate}");
        }
    }

    #[test]
    fn a_quoted_subscript_reads_the_literal_bag_key() {
        let mut bag = AttributeBag::new();
        bag.set("http.request_headers.x-api-key", "sk-oai-abc");

        for predicate in [
            "exists(http.request_headers['x-api-key'])",
            "http.request_headers[\"x-api-key\"] starts_with 'sk-oai-'",
            "http.request_headers['x-api-key'] == 'sk-oai-abc'",
        ] {
            let expr = crate::parser::parse_predicate(predicate).expect("predicate parses");
            assert!(eval_expression(&expr, &bag), "{predicate} must hold");
        }
    }

    #[test]
    fn hr_compensation_scenario() {
        // From the HR demo: alice (hr role + view_ssn perm) requests compensation
        // with delegation.depth = 1. Rules:
        //   1. require(authenticated)
        //   2. require(role.hr | role.finance)
        //   3. delegation.depth > 2 & include_ssn: deny
        //   4. !perm.view_ssn & include_ssn: deny
        let mut bag = AttributeBag::new();
        bag.set("authenticated", true);
        bag.set("role.hr", true);
        bag.set("perm.view_ssn", true);
        bag.set("delegation.depth", 1_i64);
        bag.set("include_ssn", true);

        let rules = vec![
            // require(authenticated) → deny if !authenticated
            rule(
                Expression::Not(Box::new(cond(Condition::IsTrue {
                    key: "authenticated".into(),
                }))),
                deny("not authenticated"),
                "r0",
            ),
            // require(role.hr | role.finance) → deny if neither
            // Desugars to: when !(role.hr | role.finance) do deny
            //             = when (role.hr is false) AND (role.finance is false), deny
            rule(
                Expression::And(vec![
                    cond(Condition::IsFalse {
                        key: "role.hr".into(),
                    }),
                    cond(Condition::IsFalse {
                        key: "role.finance".into(),
                    }),
                ]),
                deny("not in hr/finance"),
                "r1",
            ),
            // delegation.depth > 2 & include_ssn: deny
            rule(
                Expression::And(vec![
                    cond(Condition::Comparison {
                        key: "delegation.depth".into(),
                        op: CompareOp::Gt,
                        value: 2_i64.into(),
                    }),
                    cond(Condition::IsTrue {
                        key: "include_ssn".into(),
                    }),
                ]),
                deny("delegation too deep for SSN"),
                "r2",
            ),
        ];

        assert_eq!(evaluate_rules(&rules, &bag), Decision::Allow);

        // Now make Alice undelegated-but-deep — should still allow at depth=1.
        // Change to depth=3 and the SSN rule fires.
        bag.set("delegation.depth", 3_i64);
        match evaluate_rules(&rules, &bag) {
            Decision::Deny { rule_source, .. } => assert_eq!(rule_source, "r2"),
            d => panic!("expected r2 deny, got {d:?}"),
        }
    }

    use serde_json::json;

    fn make_pipeline(stages: Vec<Stage>) -> crate::pipeline::Pipeline {
        crate::pipeline::Pipeline { stages }
    }

    // Helper: a plugin invoker that's never expected to fire (pipelines
    // without `run(...)` stages). Panics if called. Defined alongside
    // the other null fixtures further down in this module.

    async fn run_pipeline(
        p: &crate::pipeline::Pipeline,
        v: &serde_json::Value,
        bag: &AttributeBag,
    ) -> FieldOutcome {
        evaluate_pipeline(
            p,
            v,
            bag,
            &null_pipe_plugins(),
            "test_field",
            crate::step::DispatchPhase::Pre,
        )
        .await
        .outcome
    }

    /// Pipeline-test null invoker — distinct from the step-test `NullPlugins`
    /// so each test can panic with a clearer "wrong fixture" message if it
    /// ever does dispatch a plugin call by accident.
    struct NullPipelinePlugins;
    #[async_trait]
    impl PluginInvoker for NullPipelinePlugins {
        async fn invoke(
            &self,
            name: &str,
            _bag: &AttributeBag,
            _invocation: PluginInvocation<'_>,
        ) -> Result<PluginOutcome, PluginError> {
            panic!("NullPipelinePlugins should not dispatch; got run({name})");
        }

        async fn take_plugin_edits(
            &self,
            _phase: crate::step::DispatchPhase,
            _added: crate::step::AddedPart,
        ) -> Result<Option<serde_json::Value>, crate::evaluator::Decision> {
            Ok(None)
        }

        async fn field_after_plugins(
            &self,
            _phase: crate::step::DispatchPhase,
            _location: crate::step::FieldLocation<'_>,
        ) -> crate::step::FieldAfterPlugins {
            crate::step::FieldAfterPlugins::Unknown
        }
    }

    #[tokio::test]
    async fn pipeline_empty_is_pass() {
        let mut bag = AttributeBag::new();
        let p = make_pipeline(vec![]);
        assert_eq!(
            run_pipeline(&p, &json!("anything"), &bag).await,
            FieldOutcome::Pass
        );
    }

    #[tokio::test]
    async fn pipeline_type_check_passes_and_denies() {
        let mut bag = AttributeBag::new();
        let p = make_pipeline(vec![Stage::Type(TypeCheck::Str)]);
        assert_eq!(
            run_pipeline(&p, &json!("hello"), &bag).await,
            FieldOutcome::Pass
        );
        match run_pipeline(&p, &json!(42), &bag).await {
            FieldOutcome::Deny {
                reason,
                stage_index,
            } => {
                assert!(reason.contains("expected Str"));
                assert_eq!(stage_index, 0);
            },
            other => panic!("expected Deny, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn pipeline_mask_preserves_last_n() {
        let mut bag = AttributeBag::new();
        let p = make_pipeline(vec![Stage::Mask { keep_last: 4 }]);
        match run_pipeline(&p, &json!("123-45-6789"), &bag).await {
            FieldOutcome::Replace(v) => assert_eq!(v, json!("*******6789")),
            other => panic!("expected Replace, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn pipeline_mask_handles_short_strings() {
        let mut bag = AttributeBag::new();
        let p = make_pipeline(vec![Stage::Mask { keep_last: 4 }]);
        // keep_last >= length → no mask chars; full string preserved.
        match run_pipeline(&p, &json!("ab"), &bag).await {
            FieldOutcome::Replace(v) => assert_eq!(v, json!("ab")),
            other => panic!("expected Replace, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn pipeline_unconditional_redact() {
        let mut bag = AttributeBag::new();
        let p = make_pipeline(vec![Stage::Redact { condition: None }]);
        match run_pipeline(&p, &json!("secret"), &bag).await {
            FieldOutcome::Replace(v) => assert_eq!(v, json!("[REDACTED]")),
            other => panic!("expected Replace, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn pipeline_conditional_redact_fires_when_condition_true() {
        // redact(!perm.view_ssn): condition is `!perm.view_ssn`. Missing key
        // → IsTrue is false → `!IsTrue` is true → redact fires.
        let mut bag = AttributeBag::new();
        let cond = Expression::Not(Box::new(Expression::Condition(Condition::IsTrue {
            key: "perm.view_ssn".into(),
        })));
        let p = make_pipeline(vec![Stage::Redact {
            condition: Some(cond),
        }]);
        match run_pipeline(&p, &json!("123-45-6789"), &bag).await {
            FieldOutcome::Replace(v) => assert_eq!(v, json!("[REDACTED]")),
            other => panic!("expected Replace (redact fired), got {other:?}"),
        }
    }

    #[tokio::test]
    async fn pipeline_conditional_redact_skips_when_condition_false() {
        let mut bag = AttributeBag::new();
        bag.set("perm.view_ssn", true);
        let cond = Expression::Not(Box::new(Expression::Condition(Condition::IsTrue {
            key: "perm.view_ssn".into(),
        })));
        let p = make_pipeline(vec![Stage::Redact {
            condition: Some(cond),
        }]);
        // perm.view_ssn=true → !true=false → redact skipped → Pass.
        assert_eq!(
            run_pipeline(&p, &json!("123-45-6789"), &bag).await,
            FieldOutcome::Pass,
        );
    }

    /// Passing the value on would show what the policy may want hidden.
    #[tokio::test]
    async fn pipeline_conditional_redact_without_an_answer_denies() {
        let mut bag = AttributeBag::new();
        bag.set("args.amount", "many");
        for condition in ["args.amount > 10", "!(args.amount > 10)"] {
            let pipeline = make_pipeline(vec![Stage::Redact {
                condition: Some(crate::parser::parse_predicate(condition).expect("it parses")),
            }]);
            let outcome = run_pipeline(&pipeline, &json!("123-45-6789"), &bag).await;
            assert!(
                matches!(&outcome, FieldOutcome::Deny { reason, stage_index: 0 }
                    if reason.contains("args.amount")),
                "{condition}: {outcome:?}"
            );
        }
    }

    #[tokio::test]
    async fn pipeline_omit_short_circuits() {
        let mut bag = AttributeBag::new();
        let p = make_pipeline(vec![
            Stage::Omit,
            // This stage should never run.
            Stage::Type(TypeCheck::Int),
        ]);
        assert_eq!(
            run_pipeline(&p, &json!("anything"), &bag).await,
            FieldOutcome::Omit
        );
    }

    #[tokio::test]
    async fn pipeline_range_validator() {
        let mut bag = AttributeBag::new();
        let p = make_pipeline(vec![
            Stage::Type(TypeCheck::Int),
            Stage::Range {
                min: Some(0),
                max: Some(1_000_000),
            },
        ]);
        assert_eq!(
            run_pipeline(&p, &json!(500_000), &bag).await,
            FieldOutcome::Pass
        );
        // Above max → deny.
        match run_pipeline(&p, &json!(2_000_000), &bag).await {
            FieldOutcome::Deny {
                reason,
                stage_index,
            } => {
                assert!(reason.contains("outside"));
                assert_eq!(stage_index, 1);
            },
            other => panic!("expected Deny, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn a_refused_value_is_not_in_the_reason() {
        let text = || json!("secret-31337");
        let number = || json!(31_337);
        for (stage, value) in [
            (Stage::Type(TypeCheck::Int), text()),
            (Stage::Type(TypeCheck::Str), number()),
            (Stage::Type(TypeCheck::Email), text()),
            (
                Stage::Length {
                    min: None,
                    max: Some(5),
                },
                text(),
            ),
            (
                Stage::Length {
                    min: None,
                    max: Some(5),
                },
                number(),
            ),
            (
                Stage::Range {
                    min: Some(0),
                    max: Some(10),
                },
                number(),
            ),
            (
                Stage::Range {
                    min: Some(0),
                    max: Some(10),
                },
                text(),
            ),
            (
                Stage::Enum {
                    values: vec!["low".to_owned()],
                },
                text(),
            ),
            (
                Stage::Enum {
                    values: vec!["low".to_owned()],
                },
                number(),
            ),
            (
                Stage::Regex {
                    pattern: "^[a-z]+$".to_owned(),
                },
                text(),
            ),
            (
                Stage::Regex {
                    pattern: "^[a-z]+$".to_owned(),
                },
                number(),
            ),
            (Stage::Mask { keep_last: 2 }, number()),
        ] {
            let pipeline = make_pipeline(vec![stage]);
            match run_pipeline(&pipeline, &value, &AttributeBag::new()).await {
                FieldOutcome::Deny { reason, .. } => assert!(
                    !reason.contains("31337"),
                    "{pipeline:?} shows the value: {reason}"
                ),
                other => panic!("{pipeline:?}: expected Deny, got {other:?}"),
            }
        }
    }

    #[tokio::test]
    async fn pipeline_length_validator() {
        let mut bag = AttributeBag::new();
        let p = make_pipeline(vec![Stage::Length {
            min: None,
            max: Some(5),
        }]);
        assert_eq!(
            run_pipeline(&p, &json!("hi"), &bag).await,
            FieldOutcome::Pass
        );
        assert!(matches!(
            run_pipeline(&p, &json!("too long"), &bag).await,
            FieldOutcome::Deny { .. },
        ));
    }

    #[tokio::test]
    async fn pipeline_enum_validator() {
        let mut bag = AttributeBag::new();
        let p = make_pipeline(vec![Stage::Enum {
            values: vec!["low".into(), "medium".into(), "high".into()],
        }]);
        assert_eq!(
            run_pipeline(&p, &json!("medium"), &bag).await,
            FieldOutcome::Pass
        );
        assert!(matches!(
            run_pipeline(&p, &json!("extreme"), &bag).await,
            FieldOutcome::Deny { .. },
        ));
    }

    #[tokio::test]
    async fn pipeline_uuid_validator() {
        let mut bag = AttributeBag::new();
        let p = make_pipeline(vec![Stage::Type(TypeCheck::Uuid)]);
        assert_eq!(
            run_pipeline(&p, &json!("550e8400-e29b-41d4-a716-446655440000"), &bag).await,
            FieldOutcome::Pass,
        );
        assert!(matches!(
            run_pipeline(&p, &json!("not-a-uuid"), &bag).await,
            FieldOutcome::Deny { .. },
        ));
    }

    #[tokio::test]
    async fn pipeline_hash_replaces_value() {
        let mut bag = AttributeBag::new();
        let p = make_pipeline(vec![Stage::Hash]);
        match run_pipeline(&p, &json!("secret"), &bag).await {
            FieldOutcome::Replace(v) => {
                let s = v.as_str().unwrap();
                assert!(s.starts_with("hash:"));
                assert_eq!(s.len(), "hash:".len() + 16);
            },
            other => panic!("expected Replace, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn pipeline_validate_named_denies_at_runtime() {
        // `validate(name)` is unimplemented in this build. The parser
        // rejects it at compile time; this test exercises the runtime
        // defense-in-depth path for IR built programmatically. The
        // deny message points operators at the working alternatives
        // (`regex(...)` / `run(...)`).
        let mut bag = AttributeBag::new();
        let p = make_pipeline(vec![
            Stage::Type(TypeCheck::Str),
            Stage::Validate {
                name: "ssn_format".into(),
            },
            Stage::Mask { keep_last: 4 },
        ]);
        match run_pipeline(&p, &json!("123-45-6789"), &bag).await {
            FieldOutcome::Deny {
                reason,
                stage_index,
            } => {
                assert_eq!(stage_index, 1, "validate stage is at index 1");
                assert!(
                    reason.contains("not implemented"),
                    "deny reason should explain that validate is unimplemented: {reason}",
                );
                assert!(
                    reason.contains("regex") || reason.contains("plugin"),
                    "deny reason should point at alternatives: {reason}",
                );
            },
            other => panic!("expected Deny on validate(...) stage, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn pipeline_validator_short_circuits_before_transform() {
        // If the validator fails, the transform never runs.
        let mut bag = AttributeBag::new();
        let p = make_pipeline(vec![
            Stage::Type(TypeCheck::Int), // will fail on a string
            Stage::Mask { keep_last: 4 },
        ]);
        match run_pipeline(&p, &json!("hello"), &bag).await {
            FieldOutcome::Deny { stage_index, .. } => assert_eq!(stage_index, 0),
            other => panic!("expected Deny at stage 0, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn pipeline_regex_match_passes() {
        let mut bag = AttributeBag::new();
        let p = make_pipeline(vec![Stage::Regex {
            pattern: r"^\d{3}-\d{2}-\d{4}$".into(),
        }]);
        assert_eq!(
            run_pipeline(&p, &json!("123-45-6789"), &bag).await,
            FieldOutcome::Pass
        );
    }

    #[tokio::test]
    async fn pipeline_regex_no_match_denies() {
        let mut bag = AttributeBag::new();
        let p = make_pipeline(vec![Stage::Regex {
            pattern: r"^\d{3}-\d{2}-\d{4}$".into(),
        }]);
        match run_pipeline(&p, &json!("not an ssn"), &bag).await {
            FieldOutcome::Deny {
                reason,
                stage_index,
            } => {
                assert!(reason.contains("did not match"));
                assert_eq!(stage_index, 0);
            },
            other => panic!("expected Deny, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn pipeline_regex_invalid_pattern_denies() {
        let mut bag = AttributeBag::new();
        let p = make_pipeline(vec![Stage::Regex {
            pattern: "(unclosed".into(),
        }]);
        match run_pipeline(&p, &json!("anything"), &bag).await {
            FieldOutcome::Deny { reason, .. } => {
                assert!(reason.contains("invalid regex"));
            },
            other => panic!("expected Deny, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn pipeline_regex_non_string_denies() {
        let mut bag = AttributeBag::new();
        let p = make_pipeline(vec![Stage::Regex {
            pattern: r"^\d+$".into(),
        }]);
        match run_pipeline(&p, &json!(42), &bag).await {
            FieldOutcome::Deny { reason, .. } => {
                assert!(reason.contains("requires string"));
            },
            other => panic!("expected Deny on non-string regex input, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn pipeline_taint_records_event() {
        let mut bag = AttributeBag::new();
        let p = make_pipeline(vec![
            Stage::Type(TypeCheck::Str),
            Stage::Taint {
                label: "PII".into(),
                scopes: vec![TaintScope::Session],
            },
            Stage::Mask { keep_last: 4 },
        ]);
        let result = evaluate_pipeline(
            &p,
            &json!("123-45-6789"),
            &bag,
            &null_pipe_plugins(),
            "test_field",
            crate::step::DispatchPhase::Pre,
        )
        .await;
        assert_eq!(result.outcome, FieldOutcome::Replace(json!("*******6789")));
        assert_eq!(
            result.taints,
            vec![TaintEvent {
                label: "PII".into(),
                scopes: vec![TaintScope::Session],
            }]
        );
    }

    #[tokio::test]
    async fn pipeline_scan_pii_detect_emits_taint() {
        let mut bag = AttributeBag::new();
        let p = make_pipeline(vec![Stage::Scan {
            kind: ScanKind::PiiDetect,
        }]);
        let result = evaluate_pipeline(
            &p,
            &json!("some text"),
            &bag,
            &null_pipe_plugins(),
            "test_field",
            crate::step::DispatchPhase::Pre,
        )
        .await;
        // PII detect: value unchanged, one taint event emitted.
        assert_eq!(result.outcome, FieldOutcome::Pass);
        assert_eq!(
            result.taints,
            vec![TaintEvent {
                label: "PII".into(),
                scopes: vec![TaintScope::Session],
            }]
        );
    }

    #[tokio::test]
    async fn pipeline_scan_pii_redact_replaces_and_taints() {
        let mut bag = AttributeBag::new();
        let p = make_pipeline(vec![Stage::Scan {
            kind: ScanKind::PiiRedact,
        }]);
        let result = evaluate_pipeline(
            &p,
            &json!("123-45-6789"),
            &bag,
            &null_pipe_plugins(),
            "test_field",
            crate::step::DispatchPhase::Pre,
        )
        .await;
        assert_eq!(result.outcome, FieldOutcome::Replace(json!("[REDACTED]")));
        assert_eq!(result.taints.len(), 1);
        assert_eq!(result.taints[0].label, "PII");
    }

    #[tokio::test]
    async fn pipeline_scan_injection_emits_injection_taint() {
        let mut bag = AttributeBag::new();
        let p = make_pipeline(vec![Stage::Scan {
            kind: ScanKind::InjectionScan,
        }]);
        let result = evaluate_pipeline(
            &p,
            &json!("user input"),
            &bag,
            &null_pipe_plugins(),
            "test_field",
            crate::step::DispatchPhase::Pre,
        )
        .await;
        assert_eq!(result.outcome, FieldOutcome::Pass);
        assert_eq!(result.taints[0].label, "injection");
    }

    #[tokio::test]
    async fn pipeline_deny_does_not_accumulate_later_taints() {
        // Pipeline halts at the first failing validator; taints emitted
        // before the failure stick, taints after do not.
        let mut bag = AttributeBag::new();
        let p = make_pipeline(vec![
            Stage::Taint {
                label: "before".into(),
                scopes: vec![TaintScope::Session],
            },
            Stage::Type(TypeCheck::Int), // fails on string input
            Stage::Taint {
                label: "after".into(),
                scopes: vec![TaintScope::Session],
            },
        ]);
        let result = evaluate_pipeline(
            &p,
            &json!("hello"),
            &bag,
            &null_pipe_plugins(),
            "test_field",
            crate::step::DispatchPhase::Pre,
        )
        .await;
        assert!(matches!(result.outcome, FieldOutcome::Deny { .. }));
        assert_eq!(
            result.taints,
            vec![TaintEvent {
                label: "before".into(),
                scopes: vec![TaintScope::Session],
            }]
        );
    }

    /// Pipe-context plugin invoker that returns canned outcomes by name.
    struct PipePlugin {
        outcomes: std::collections::HashMap<String, PluginOutcome>,
    }
    #[async_trait]
    impl PluginInvoker for PipePlugin {
        async fn invoke(
            &self,
            name: &str,
            _bag: &AttributeBag,
            _invocation: PluginInvocation<'_>,
        ) -> Result<PluginOutcome, PluginError> {
            self.outcomes
                .get(name)
                .cloned()
                .ok_or_else(|| PluginError::NotFound(name.into()))
        }

        async fn take_plugin_edits(
            &self,
            _phase: crate::step::DispatchPhase,
            _added: crate::step::AddedPart,
        ) -> Result<Option<serde_json::Value>, crate::evaluator::Decision> {
            Ok(None)
        }

        async fn field_after_plugins(
            &self,
            _phase: crate::step::DispatchPhase,
            _location: crate::step::FieldLocation<'_>,
        ) -> crate::step::FieldAfterPlugins {
            crate::step::FieldAfterPlugins::Unknown
        }
    }

    #[tokio::test]
    async fn pipeline_plugin_allow_continues() {
        let mut bag = AttributeBag::new();
        let plugins: std::sync::Arc<dyn PluginInvoker> = std::sync::Arc::new(PipePlugin {
            outcomes: std::collections::HashMap::from([(
                "noop".to_owned(),
                PluginOutcome::allow(),
            )]),
        });
        let p = make_pipeline(vec![
            Stage::Type(TypeCheck::Str),
            Stage::Plugin {
                name: "noop".into(),
            },
            Stage::Mask { keep_last: 4 },
        ]);
        let result = evaluate_pipeline(
            &p,
            &json!("123-45-6789"),
            &bag,
            &plugins,
            "compensation",
            crate::step::DispatchPhase::Pre,
        )
        .await;
        assert_eq!(result.outcome, FieldOutcome::Replace(json!("*******6789")));
        assert!(result.taints.is_empty());
    }

    #[tokio::test]
    async fn pipeline_plugin_can_replace_value() {
        let mut bag = AttributeBag::new();
        let plugins: std::sync::Arc<dyn PluginInvoker> = std::sync::Arc::new(PipePlugin {
            outcomes: std::collections::HashMap::from([(
                "scrubber".to_owned(),
                PluginOutcome {
                    decision: Decision::Allow,
                    taints: vec![TaintEvent {
                        label: "PII".to_owned(),
                        scopes: vec![TaintScope::Session],
                    }],
                    modified_value: Some(json!("***scrubbed***")),
                },
            )]),
        });
        let p = make_pipeline(vec![Stage::Plugin {
            name: "scrubber".into(),
        }]);
        let result = evaluate_pipeline(
            &p,
            &json!("sensitive data"),
            &bag,
            &plugins,
            "notes",
            crate::step::DispatchPhase::Pre,
        )
        .await;
        assert_eq!(
            result.outcome,
            FieldOutcome::Replace(json!("***scrubbed***"))
        );
        assert_eq!(
            result.taints,
            vec![TaintEvent {
                label: "PII".into(),
                scopes: vec![TaintScope::Session],
            }]
        );
    }

    /// A plugin reads the field as it was before the pipeline, so what it
    /// returns has to be hidden again.
    #[tokio::test]
    async fn what_a_stage_hides_stays_hidden_after_a_plugin() {
        let new_value = |value: serde_json::Value| PluginOutcome {
            decision: Decision::Allow,
            taints: Vec::new(),
            modified_value: Some(value),
        };
        let plugins: Arc<dyn PluginInvoker> = Arc::new(PipePlugin {
            outcomes: std::collections::HashMap::from([
                ("a".to_owned(), new_value(json!("a-secret"))),
                ("b".to_owned(), new_value(json!("b-secret"))),
                ("number".to_owned(), new_value(json!(5))),
            ]),
        });
        let run = |name: &str| Stage::Plugin { name: name.into() };
        let redact_if = |key: &str| Stage::Redact {
            condition: Some(Expression::Condition(Condition::IsTrue {
                key: key.to_owned(),
            })),
        };
        let scan = Stage::Scan {
            kind: ScanKind::PiiRedact,
        };
        let digest = {
            let hashed = hide(&Stage::Hash, &json!("a-secret"), &AttributeBag::new());
            hashed.expect("a digest").expect("a new value")
        };
        let mut bag = AttributeBag::new();
        bag.set("yes", true);
        bag.set("no", false);

        for (stages, expected) in [
            (
                vec![Stage::Redact { condition: None }, run("a")],
                json!("[REDACTED]"),
            ),
            (vec![redact_if("yes"), run("a")], json!("[REDACTED]")),
            (vec![redact_if("no"), run("a")], json!("a-secret")),
            (vec![scan, run("a")], json!("[REDACTED]")),
            (vec![Stage::Hash, run("a")], digest),
            (
                vec![Stage::Mask { keep_last: 2 }, run("a")],
                json!("******et"),
            ),
            (
                vec![
                    Stage::Mask { keep_last: 4 },
                    run("a"),
                    Stage::Mask { keep_last: 2 },
                    run("b"),
                ],
                json!("******et"),
            ),
            // A check looks at the value that it was written for.
            (
                vec![
                    Stage::Length {
                        min: None,
                        max: Some(3),
                    },
                    run("a"),
                ],
                json!("a-secret"),
            ),
        ] {
            let result = evaluate_pipeline(
                &make_pipeline(stages.clone()),
                &json!("raw"),
                &bag,
                &plugins,
                "note",
                crate::step::DispatchPhase::Pre,
            )
            .await;
            assert_eq!(
                result.outcome,
                FieldOutcome::Replace(expected),
                "{stages:?}"
            );
        }

        let stages = vec![Stage::Mask { keep_last: 2 }, run("number")];
        let result = evaluate_pipeline(
            &make_pipeline(stages),
            &json!("raw"),
            &bag,
            &plugins,
            "note",
            crate::step::DispatchPhase::Pre,
        )
        .await;
        assert!(
            matches!(result.outcome, FieldOutcome::Deny { stage_index: 1, .. }),
            "a number cannot be masked: {:?}",
            result.outcome
        );
    }

    #[tokio::test]
    async fn pipeline_plugin_deny_halts() {
        let mut bag = AttributeBag::new();
        let plugins: std::sync::Arc<dyn PluginInvoker> = std::sync::Arc::new(PipePlugin {
            outcomes: std::collections::HashMap::from([(
                "guard".to_owned(),
                PluginOutcome {
                    decision: Decision::Deny {
                        reason: Some("policy violation".into()),
                        rule_source: "guard".into(),
                    },
                    taints: vec![],
                    modified_value: None,
                },
            )]),
        });
        let p = make_pipeline(vec![
            Stage::Plugin {
                name: "guard".into(),
            },
            // Should never run.
            Stage::Mask { keep_last: 4 },
        ]);
        let result = evaluate_pipeline(
            &p,
            &json!("data"),
            &bag,
            &plugins,
            "payload",
            crate::step::DispatchPhase::Pre,
        )
        .await;
        match result.outcome {
            FieldOutcome::Deny {
                reason,
                stage_index,
            } => {
                assert_eq!(reason, "policy violation");
                assert_eq!(stage_index, 0);
            },
            other => panic!("expected Deny, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn pipeline_plugin_missing_fails_closed() {
        let mut bag = AttributeBag::new();
        let plugins: std::sync::Arc<dyn PluginInvoker> = std::sync::Arc::new(PipePlugin {
            outcomes: Default::default(),
        });
        let p = make_pipeline(vec![Stage::Plugin {
            name: "missing".into(),
        }]);
        let result = evaluate_pipeline(
            &p,
            &json!("data"),
            &bag,
            &plugins,
            "payload",
            crate::step::DispatchPhase::Pre,
        )
        .await;
        match result.outcome {
            FieldOutcome::Deny { reason, .. } => assert!(reason.contains("missing")),
            other => panic!("expected Deny on missing plugin, got {other:?}"),
        }
    }

    #[test]
    fn exists_distinguishes_missing_from_falsy() {
        let mut bag = AttributeBag::new();
        bag.set("args.flag", false);
        // Key is present with a falsy value — IsTrue says false, Exists says true.
        assert!(!eval_condition(
            &Condition::IsTrue {
                key: "args.flag".into()
            },
            &bag
        ));
        assert!(eval_condition(
            &Condition::Exists {
                key: "args.flag".into()
            },
            &bag
        ));
        // Missing key — Exists is false.
        assert!(!eval_condition(
            &Condition::Exists {
                key: "args.nonexistent".into()
            },
            &bag
        ));
    }

    #[test]
    fn in_set_member_and_non_member() {
        let mut bag = AttributeBag::new();
        bag.set("subject.type", "user");
        bag.set(
            "allowed_types",
            std::collections::HashSet::from(["user".to_owned(), "service".to_owned()]),
        );

        assert!(eval_condition(
            &Condition::InSet {
                value_key: "subject.type".into(),
                set_key: "allowed_types".into(),
                negate: false,
            },
            &bag
        ));

        bag.set("subject.type", "agent");
        assert!(!eval_condition(
            &Condition::InSet {
                value_key: "subject.type".into(),
                set_key: "allowed_types".into(),
                negate: false,
            },
            &bag
        ));
    }

    #[test]
    fn in_set_negate() {
        let mut bag = AttributeBag::new();
        bag.set("subject.type", "agent");
        bag.set(
            "blocked_types",
            std::collections::HashSet::from(["service".to_owned()]),
        );

        // agent is not in blocked_types → not in → true
        assert!(eval_condition(
            &Condition::InSet {
                value_key: "subject.type".into(),
                set_key: "blocked_types".into(),
                negate: true,
            },
            &bag
        ));
    }

    #[test]
    fn in_set_missing_keys_resolve_to_false() {
        let mut bag = AttributeBag::new();
        // Both missing → in = false → not in = true (missing→false
        // applies to the underlying `in` lookup; negate flips it).
        assert!(!eval_condition(
            &Condition::InSet {
                value_key: "x".into(),
                set_key: "y".into(),
                negate: false,
            },
            &bag
        ));
        assert!(eval_condition(
            &Condition::InSet {
                value_key: "x".into(),
                set_key: "y".into(),
                negate: true,
            },
            &bag
        ));
    }

    #[test]
    fn always_evaluates_true() {
        let mut bag = AttributeBag::new();
        assert!(eval_expression(&Expression::Always, &bag));
    }

    #[test]
    fn always_rule_unconditional_deny() {
        let mut bag = AttributeBag::new();
        let r = Rule {
            condition: Expression::Always,
            effects: vec![Effect::Deny {
                reason: Some("unconditional".into()),
                code: None,
            }],
            source: "test".into(),
        };
        match evaluate_rules(&[r], &bag) {
            Decision::Deny { reason, .. } => assert_eq!(reason.as_deref(), Some("unconditional")),
            d => panic!("expected Deny, got {d:?}"),
        }
    }

    use crate::step::{PdpCall, PdpDecision, PdpDialect, PdpError, PluginError, PluginOutcome};
    use async_trait::async_trait;

    /// PDP resolver that returns the decision baked into it. Doesn't
    /// inspect call.args — tests assert on call.dialect / on the decision
    /// flow, not on Cedar/OPA-specific arg parsing.
    struct FakePdp {
        decision: Decision,
    }
    #[async_trait]
    impl PdpResolver for FakePdp {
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
                decision: self.decision.clone(),
                diagnostics: vec![],
            })
        }
    }

    /// PDP resolver that returns an error — exercises fail-closed path.
    struct ErroringPdp;
    #[async_trait]
    impl PdpResolver for ErroringPdp {
        fn dialect(&self) -> PdpDialect {
            PdpDialect::Cedar
        }
        async fn evaluate(
            &self,
            _call: &PdpCall,
            _bag: &AttributeBag,
        ) -> Result<PdpDecision, PdpError> {
            Err(PdpError::Dispatch("simulated PDP outage".into()))
        }
    }

    /// Elicitation invoker that dispatches fine but resolves to a human
    /// *denial* — exercises the "genuine no halts unconditionally" path.
    struct DenyingElicitor;
    #[async_trait]
    impl crate::step::ElicitationInvoker for DenyingElicitor {
        async fn dispatch(
            &self,
            _step: &crate::step::ElicitStep,
            resolved_from: &str,
        ) -> Result<crate::step::ElicitationDispatch, crate::step::ElicitationError> {
            Ok(crate::step::ElicitationDispatch {
                id: "deny-1".into(),
                approver: Some(resolved_from.to_owned()),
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
            Ok(crate::step::ElicitationStatus::Resolved {
                outcome: crate::step::ElicitationOutcome::Denied,
            })
        }
        async fn validate(
            &self,
            _step: &crate::step::ElicitStep,
            _id: &str,
            _resolved_from: &str,
        ) -> Result<crate::step::ElicitationValidation, crate::step::ElicitationError> {
            // Never reached on a denial — the arm halts before validate.
            unreachable!("validate must not run on a denied elicitation")
        }
    }

    /// Elicitation invoker that dispatches fine but never resolves —
    /// every `check` returns Pending. Exercises the suspend path.
    struct StillPendingElicitor;
    #[async_trait]
    impl crate::step::ElicitationInvoker for StillPendingElicitor {
        async fn dispatch(
            &self,
            _step: &crate::step::ElicitStep,
            resolved_from: &str,
        ) -> Result<crate::step::ElicitationDispatch, crate::step::ElicitationError> {
            Ok(crate::step::ElicitationDispatch {
                id: "pending-1".into(),
                approver: Some(resolved_from.to_owned()),
                intent_id: Some("intent-xyz".into()),
                expires_at: Some("2026-12-31T00:00:00Z".into()),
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

    /// Each operation can encounter an unavailable correlation store. Even
    /// with `on_error: continue`, none may authorize the tool call.
    struct UnavailableElicitor {
        failed_operation: &'static str,
    }

    #[async_trait]
    impl crate::step::ElicitationInvoker for UnavailableElicitor {
        async fn dispatch(
            &self,
            _step: &crate::step::ElicitStep,
            _resolved_from: &str,
        ) -> Result<crate::step::ElicitationDispatch, crate::step::ElicitationError> {
            if self.failed_operation == "dispatch" {
                return Err(unavailable_error());
            }
            Ok(crate::step::ElicitationDispatch {
                id: "req-1".into(),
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
            if self.failed_operation == "check" {
                return Err(unavailable_error());
            }
            Ok(crate::step::ElicitationStatus::Resolved {
                outcome: crate::step::ElicitationOutcome::Approved,
            })
        }

        async fn validate(
            &self,
            _step: &crate::step::ElicitStep,
            _id: &str,
            _resolved_from: &str,
        ) -> Result<crate::step::ElicitationValidation, crate::step::ElicitationError> {
            Err(unavailable_error())
        }
    }

    /// Elicitation invoker for a retry: `check` answers as scripted and
    /// `validate` returns `valid`. Dispatch never runs, since the bag
    /// already carries the caller's id.
    struct RetryElicitor {
        check: fn() -> Result<crate::step::ElicitationStatus, crate::step::ElicitationError>,
        valid: bool,
    }

    #[async_trait]
    impl crate::step::ElicitationInvoker for RetryElicitor {
        async fn dispatch(
            &self,
            _step: &crate::step::ElicitStep,
            _resolved_from: &str,
        ) -> Result<crate::step::ElicitationDispatch, crate::step::ElicitationError> {
            unreachable!("a retry carries its id")
        }

        async fn check(
            &self,
            _step: &crate::step::ElicitStep,
            _id: &str,
            _resolved_from: &str,
        ) -> Result<crate::step::ElicitationStatus, crate::step::ElicitationError> {
            (self.check)()
        }

        async fn validate(
            &self,
            _step: &crate::step::ElicitStep,
            _id: &str,
            _resolved_from: &str,
        ) -> Result<crate::step::ElicitationValidation, crate::step::ElicitationError> {
            Ok(crate::step::ElicitationValidation {
                valid: self.valid,
                // The approver `run_elicit` selects.
                approver: Some("manager@corp.com".to_owned()),
                intent_id: None,
                reason: None,
            })
        }
    }

    fn approved() -> crate::step::ElicitationStatus {
        crate::step::ElicitationStatus::Resolved {
            outcome: crate::step::ElicitationOutcome::Approved,
        }
    }

    /// Run `effect` as a retry that echoes a caller-supplied id.
    async fn run_retry(
        effect: Effect,
        invoker: RetryElicitor,
        bag: &mut AttributeBag,
    ) -> StepsEvaluation {
        bag.set("elicitation.id", "caller-supplied");
        let invoker: Arc<dyn crate::step::ElicitationInvoker> = Arc::new(invoker);
        run_elicit(effect, &invoker, bag).await
    }

    fn unavailable_error() -> crate::step::ElicitationError {
        crate::step::ElicitationError::StoreUnavailable {
            code: "elicitation.store_unavailable".into(),
            reason: "approval state is unavailable".into(),
        }
    }

    /// Plugin invoker keyed by name → outcome.
    struct FakePlugin {
        decisions: std::collections::HashMap<String, Decision>,
    }
    #[async_trait]
    impl PluginInvoker for FakePlugin {
        async fn invoke(
            &self,
            name: &str,
            _bag: &AttributeBag,
            _invocation: PluginInvocation<'_>,
        ) -> Result<PluginOutcome, PluginError> {
            match self.decisions.get(name) {
                Some(d) => Ok(PluginOutcome {
                    decision: d.clone(),
                    taints: vec![],
                    modified_value: None,
                }),
                None => Err(PluginError::NotFound(name.into())),
            }
        }

        async fn take_plugin_edits(
            &self,
            _phase: crate::step::DispatchPhase,
            _added: crate::step::AddedPart,
        ) -> Result<Option<serde_json::Value>, crate::evaluator::Decision> {
            Ok(None)
        }

        async fn field_after_plugins(
            &self,
            _phase: crate::step::DispatchPhase,
            _location: crate::step::FieldLocation<'_>,
        ) -> crate::step::FieldAfterPlugins {
            crate::step::FieldAfterPlugins::Unknown
        }
    }

    /// Null invoker — fails any plugin call (for PDP-only tests).
    struct NullPlugins;
    #[async_trait]
    impl PluginInvoker for NullPlugins {
        async fn invoke(
            &self,
            name: &str,
            _bag: &AttributeBag,
            _invocation: PluginInvocation<'_>,
        ) -> Result<PluginOutcome, PluginError> {
            Err(PluginError::NotFound(name.into()))
        }

        async fn take_plugin_edits(
            &self,
            _phase: crate::step::DispatchPhase,
            _added: crate::step::AddedPart,
        ) -> Result<Option<serde_json::Value>, crate::evaluator::Decision> {
            Ok(None)
        }

        async fn field_after_plugins(
            &self,
            _phase: crate::step::DispatchPhase,
            _location: crate::step::FieldLocation<'_>,
        ) -> crate::step::FieldAfterPlugins {
            crate::step::FieldAfterPlugins::Unknown
        }
    }

    /// Invoker that panics on every plugin call.
    struct PanicPlugins;
    #[async_trait]
    impl PluginInvoker for PanicPlugins {
        async fn invoke(
            &self,
            _name: &str,
            _bag: &AttributeBag,
            _invocation: PluginInvocation<'_>,
        ) -> Result<PluginOutcome, PluginError> {
            panic!("plugin blew up mid-branch");
        }

        async fn take_plugin_edits(
            &self,
            _phase: crate::step::DispatchPhase,
            _added: crate::step::AddedPart,
        ) -> Result<Option<serde_json::Value>, crate::evaluator::Decision> {
            Ok(None)
        }

        async fn field_after_plugins(
            &self,
            _phase: crate::step::DispatchPhase,
            _location: crate::step::FieldLocation<'_>,
        ) -> crate::step::FieldAfterPlugins {
            crate::step::FieldAfterPlugins::Unknown
        }
    }

    fn pdp_step(decision_diagnostic_label: &str) -> Effect {
        Effect::Pdp {
            call: PdpCall {
                dialect: PdpDialect::Cedar,
                args: serde_yaml::Value::String(decision_diagnostic_label.into()),
            },
            on_deny: vec![],
            on_allow: vec![],
        }
    }

    /// PDP that records the structured input it was handed.
    #[derive(Default)]
    struct StructuredRecordingPdp {
        seen: std::sync::Mutex<Vec<crate::route::StructuredInput>>,
    }
    #[async_trait]
    impl PdpResolver for StructuredRecordingPdp {
        fn dialect(&self) -> PdpDialect {
            PdpDialect::Cedar
        }
        async fn evaluate(
            &self,
            _call: &PdpCall,
            _bag: &AttributeBag,
        ) -> Result<PdpDecision, PdpError> {
            unreachable!("the evaluator calls evaluate_structured")
        }
        async fn evaluate_structured(
            &self,
            _call: &PdpCall,
            _bag: &AttributeBag,
            structured: &crate::route::StructuredInput,
        ) -> Result<PdpDecision, PdpError> {
            self.seen.lock().unwrap().push(structured.clone());
            Ok(PdpDecision {
                cacheable: true,
                decision: Decision::Allow,
                diagnostics: vec![],
            })
        }
    }

    async fn run_structured(
        effects: &[Effect],
    ) -> (
        Arc<StructuredRecordingPdp>,
        Arc<serde_json::Value>,
        Arc<serde_json::Value>,
    ) {
        let request = Arc::new(serde_json::json!({"tools": [{"name": "search"}]}));
        let args = Arc::new(serde_json::json!({"items": [{"classification": "secret"}]}));
        let mut payload = crate::route::RoutePayload::new(serde_json::Value::Null).with_structured(
            crate::route::StructuredInput::new(Some(Arc::clone(&request)), Some(Arc::clone(&args))),
        );
        let recorder = Arc::new(StructuredRecordingPdp::default());
        let pdp: Arc<dyn PdpResolver> = recorder.clone();
        let r = evaluate_effects(
            effects,
            &mut AttributeBag::new(),
            &pdp,
            &null_plugins(),
            &noop_delegations(),
            &noop_elicitations(),
            crate::step::DispatchPhase::Pre,
            &mut payload,
        )
        .await;
        assert_eq!(r.decision, Decision::Allow);
        (recorder, request, args)
    }

    #[tokio::test]
    async fn pdp_step_receives_shared_structured_input() {
        let (recorder, request, args) = run_structured(&[pdp_step("one")]).await;
        let seen = recorder.seen.lock().unwrap();
        assert_eq!(seen.len(), 1);
        assert!(Arc::ptr_eq(seen[0].llm_request().unwrap(), &request));
        assert!(Arc::ptr_eq(seen[0].args().unwrap(), &args));
    }

    #[tokio::test]
    async fn parallel_pdp_branches_share_structured_input() {
        let effects = [Effect::Parallel(vec![pdp_step("a"), pdp_step("b")])];
        let (recorder, request, args) = run_structured(&effects).await;
        let seen = recorder.seen.lock().unwrap();
        assert_eq!(seen.len(), 2);
        for s in seen.iter() {
            assert!(Arc::ptr_eq(s.llm_request().unwrap(), &request));
            assert!(Arc::ptr_eq(s.args().unwrap(), &args));
        }
    }

    /// PDP that fails the test if the evaluator ever calls it.
    struct UnreachablePdp;
    #[async_trait]
    impl PdpResolver for UnreachablePdp {
        fn dialect(&self) -> PdpDialect {
            PdpDialect::Cedar
        }
        async fn evaluate(
            &self,
            _call: &PdpCall,
            _bag: &AttributeBag,
        ) -> Result<PdpDecision, PdpError> {
            panic!("the PDP must not run");
        }
    }

    const DEEP_KEY: &str = "deep-key-marker";
    const DEEP_LEAF: &str = "deep-leaf-marker";

    /// Objects nested so the value has `depth`, built without recursion.
    fn nested_object(depth: usize) -> serde_json::Value {
        let mut value = serde_json::json!(DEEP_LEAF);
        for _ in 1..depth {
            let mut map = serde_json::Map::new();
            map.insert(DEEP_KEY.to_owned(), value);
            value = serde_json::Value::Object(map);
        }
        value
    }

    async fn run_with_args(
        effects: &[Effect],
        pdp: Arc<dyn PdpResolver>,
        args: serde_json::Value,
    ) -> Decision {
        let mut payload = crate::route::RoutePayload::new(serde_json::Value::Null).with_structured(
            crate::route::StructuredInput::new(None, Some(Arc::new(args))),
        );
        evaluate_effects(
            effects,
            &mut AttributeBag::new(),
            &pdp,
            &null_plugins(),
            &noop_delegations(),
            &noop_elicitations(),
            crate::step::DispatchPhase::Pre,
            &mut payload,
        )
        .await
        .decision
    }

    #[tokio::test]
    async fn input_at_the_depth_limit_reaches_the_pdp() {
        let recorder = Arc::new(StructuredRecordingPdp::default());
        let args = nested_object(crate::route::MAX_STRUCTURED_DEPTH);
        let decision = run_with_args(&[pdp_step("one")], recorder.clone(), args).await;
        assert_eq!(decision, Decision::Allow);
        assert_eq!(recorder.seen.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn too_deep_input_denies_without_calling_the_pdp() {
        let args = nested_object(crate::route::MAX_STRUCTURED_DEPTH + 1);
        let effects = [Effect::Parallel(vec![pdp_step("a"), pdp_step("b")])];
        let decision = run_with_args(&effects, Arc::new(UnreachablePdp), args).await;
        let Decision::Deny {
            reason,
            rule_source,
        } = decision
        else {
            panic!("expected deny, got {decision:?}");
        };
        assert_eq!(rule_source, crate::route::INPUT_TOO_DEEP_CODE);
        let reason = reason.unwrap();
        assert_eq!(
            reason,
            format!(
                "PDP step denied: input nests deeper than {} levels",
                crate::route::MAX_STRUCTURED_DEPTH
            ),
            "the reason covers a deep value and a deep dotted key alike"
        );
        assert!(!reason.contains(DEEP_KEY), "{reason}");
        assert!(!reason.contains(DEEP_LEAF), "{reason}");
    }

    #[tokio::test]
    async fn too_deep_input_denies_a_condition_that_a_pdp_would_judge() {
        let args = nested_object(crate::route::MAX_STRUCTURED_DEPTH + 1);
        let effects = [Effect::WhenPdp {
            call: PdpCall {
                dialect: PdpDialect::Cedar,
                args: serde_yaml::Value::Null,
            },
            body: vec![Effect::Deny {
                reason: Some("the condition held".to_owned()),
                code: None,
            }],
            source: "when".to_owned(),
        }];
        let decision = run_with_args(&effects, Arc::new(UnreachablePdp), args).await;
        let Decision::Deny { reason, .. } = decision else {
            panic!("expected deny, got {decision:?}");
        };
        assert!(reason.is_some_and(|reason| reason.contains("nests deeper")));
    }

    #[tokio::test(start_paused = true)]
    async fn a_pdp_call_that_never_ends_denies_after_thirty_seconds() {
        struct NeverEnds;
        #[async_trait]
        impl PdpResolver for NeverEnds {
            fn dialect(&self) -> PdpDialect {
                PdpDialect::Cedar
            }
            async fn evaluate(
                &self,
                _call: &PdpCall,
                _bag: &AttributeBag,
            ) -> Result<PdpDecision, PdpError> {
                std::future::pending().await
            }
        }
        let start = tokio::time::Instant::now();
        let decision = run_with_args(&[pdp_step("a")], Arc::new(NeverEnds), json!({})).await;
        assert!(matches!(decision, Decision::Deny { .. }), "{decision:?}");
        assert_eq!(start.elapsed().as_secs(), 30);
    }

    /// A runtime that has shut down loses the task of the call.
    #[test]
    fn a_lost_pdp_call_denies() {
        let stopped = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("the runtime starts")
            .handle()
            .clone();
        let _context = stopped.enter();
        let call = PdpCall {
            dialect: PdpDialect::Cedar,
            args: serde_yaml::Value::Null,
        };
        for effect in [
            Effect::Pdp {
                call: call.clone(),
                on_allow: vec![],
                on_deny: vec![],
            },
            Effect::WhenPdp {
                call,
                body: vec![],
                source: "when".to_owned(),
            },
        ] {
            let decision = futures::executor::block_on(run_with_args(
                &[effect],
                Arc::new(FakePdp {
                    decision: Decision::Allow,
                }),
                json!({}),
            ));
            let Decision::Deny { reason, .. } = decision else {
                panic!("expected deny, got {decision:?}");
            };
            assert!(reason.is_some_and(|reason| reason.contains("PDP task cancelled")));
        }
    }

    #[tokio::test]
    async fn an_ambiguous_attribute_denies_without_calling_the_pdp() {
        let when = when_pdp("subject.id", vec![Effect::Allow]);
        for effect in [
            pdp_step("a"),
            Effect::Parallel(vec![pdp_step("a"), pdp_step("b")]),
            when,
        ] {
            let mut bag = AttributeBag::new();
            bag.set("subject.id", "alice");
            bag.set_ambiguous("http.request_headers.name-marker");
            let is_condition = matches!(effect, Effect::WhenPdp { .. });
            let evaluation = evaluate_effects(
                &[effect],
                &mut bag,
                &(Arc::new(UnreachablePdp) as Arc<dyn PdpResolver>),
                &null_plugins(),
                &noop_delegations(),
                &noop_elicitations(),
                crate::step::DispatchPhase::Pre,
                &mut crate::route::RoutePayload::new(serde_json::Value::Null),
            )
            .await;
            let Decision::Deny {
                reason,
                rule_source,
            } = evaluation.decision
            else {
                panic!("expected deny, got {:?}", evaluation.decision);
            };
            let reason = reason.unwrap();
            assert!(reason.contains("more than one value"), "{reason}");
            assert!(!reason.contains("name-marker"), "{reason}");
            if !is_condition {
                assert_eq!(rule_source, crate::route::AMBIGUOUS_ATTRIBUTE_CODE);
            }
        }
    }

    #[tokio::test]
    async fn required_missing_request_denies_without_calling_the_pdp() {
        let mut args = serde_yaml::Mapping::new();
        args.insert("require_llm_request".into(), true.into());
        let effects = [Effect::Pdp {
            call: PdpCall {
                dialect: PdpDialect::Cedar,
                args: serde_yaml::Value::Mapping(args),
            },
            on_deny: vec![],
            on_allow: vec![],
        }];
        let decision =
            run_with_args(&effects, Arc::new(UnreachablePdp), serde_json::json!({})).await;
        let Decision::Deny { rule_source, .. } = decision else {
            panic!("expected deny, got {decision:?}");
        };
        assert_eq!(rule_source, crate::route::LLM_REQUEST_MISSING_CODE);
    }

    #[tokio::test]
    async fn a_denial_without_a_call_still_runs_on_deny() {
        let shallow = serde_json::json!({});
        let too_deep = nested_object(crate::route::MAX_STRUCTURED_DEPTH + 1);
        let mut needs_request = serde_yaml::Mapping::new();
        needs_request.insert("require_llm_request".into(), true.into());

        for (ambiguous, input, call_args) in [
            (
                Some("http.request_headers.x"),
                &shallow,
                serde_yaml::Value::Null,
            ),
            (
                Some("http.response_headers.x"),
                &shallow,
                serde_yaml::Value::Null,
            ),
            (None, &too_deep, serde_yaml::Value::Null),
            (None, &shallow, serde_yaml::Value::Mapping(needs_request)),
        ] {
            // A reaction may change the reason, but not undo the denial.
            for changes_reason in [true, false] {
                let reaction = if changes_reason {
                    Effect::Deny {
                        reason: Some("changed".to_owned()),
                        code: None,
                    }
                } else {
                    Effect::Allow
                };
                let step = Effect::Pdp {
                    call: PdpCall {
                        dialect: PdpDialect::Cedar,
                        args: call_args.clone(),
                    },
                    on_deny: vec![reaction],
                    on_allow: vec![],
                };
                let mut bag = AttributeBag::new();
                if let Some(key) = ambiguous {
                    bag.set_ambiguous(key);
                }
                let mut payload =
                    crate::route::RoutePayload::new(serde_json::Value::Null).with_structured(
                        crate::route::StructuredInput::new(None, Some(Arc::new(input.clone()))),
                    );

                let decision = evaluate_effects(
                    &[step],
                    &mut bag,
                    &(Arc::new(UnreachablePdp) as Arc<dyn PdpResolver>),
                    &null_plugins(),
                    &noop_delegations(),
                    &noop_elicitations(),
                    crate::step::DispatchPhase::Pre,
                    &mut payload,
                )
                .await
                .decision;

                let Decision::Deny { reason, .. } = decision else {
                    panic!("expected deny, got {decision:?} for {ambiguous:?} {call_args:?}");
                };
                assert_eq!(
                    reason.as_deref() == Some("changed"),
                    changes_reason,
                    "{reason:?} for {ambiguous:?} {call_args:?}"
                );
            }
        }
    }

    #[tokio::test]
    async fn apl_only_steps_ignore_too_deep_input() {
        let steps = [Effect::When {
            condition: Expression::Always,
            body: vec![Effect::Allow],
            source: "test".into(),
        }];
        let args = nested_object(crate::route::MAX_STRUCTURED_DEPTH + 1);
        let decision = run_with_args(&steps, Arc::new(UnreachablePdp), args).await;
        assert_eq!(decision, Decision::Allow);
    }

    #[tokio::test]
    async fn steps_rule_only_path() {
        let mut bag = AttributeBag::new();
        let steps = vec![Effect::When {
            condition: Expression::Always,
            body: vec![Effect::Allow],
            source: "test".into(),
        }];
        let r = evaluate_effects(
            &steps,
            &mut bag,
            &(Arc::new(FakePdp {
                decision: Decision::Allow,
            }) as Arc<dyn PdpResolver>),
            &null_plugins(),
            &noop_delegations(),
            &noop_elicitations(),
            crate::step::DispatchPhase::Pre,
            &mut crate::route::RoutePayload::new(serde_json::Value::Null),
        )
        .await;
        assert_eq!(r.decision, Decision::Allow);
    }

    /// A decision point whose condition is a bag key, which holds when the key
    /// is present. `error` cannot be evaluated, `panic` panics and `hang` never
    /// returns. Its steps would allow.
    struct ConditionPdp;
    #[async_trait]
    impl PdpResolver for ConditionPdp {
        fn dialect(&self) -> PdpDialect {
            PdpDialect::Cel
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
        async fn evaluate_condition(
            &self,
            call: &PdpCall,
            bag: &AttributeBag,
            _structured: &crate::route::StructuredInput,
        ) -> Result<bool, PdpError> {
            match call.args.as_str().unwrap() {
                "error" => Err(PdpError::Dispatch("no such key".into())),
                "panic" => panic!("condition panicked"),
                "hang" => std::future::pending().await,
                key => Ok(bag.contains(key)),
            }
        }
    }

    fn when_pdp(condition: &str, body: Vec<Effect>) -> Effect {
        Effect::WhenPdp {
            call: PdpCall {
                dialect: PdpDialect::Cel,
                args: condition.into(),
            },
            body,
            source: "route.pre_invocation[0]".into(),
        }
    }

    async fn run_conditions(effects: &[Effect], bag: &mut AttributeBag) -> StepsEvaluation {
        evaluate_effects(
            effects,
            bag,
            &(Arc::new(ConditionPdp) as Arc<dyn PdpResolver>),
            &null_plugins(),
            &noop_delegations(),
            &noop_elicitations(),
            crate::step::DispatchPhase::Pre,
            &mut crate::route::RoutePayload::new(serde_json::Value::Null),
        )
        .await
    }

    #[tokio::test]
    async fn a_decision_point_condition_runs_its_body_only_when_true() {
        let mut bag = AttributeBag::new();
        bag.set("subject.id", "alice");

        let held = run_conditions(&[when_pdp("subject.id", vec![deny("held")])], &mut bag).await;
        let Decision::Deny {
            reason,
            rule_source,
        } = held.decision
        else {
            panic!("the body runs when the condition holds");
        };
        assert_eq!(reason.as_deref(), Some("held"));
        assert_eq!(rule_source, "route.pre_invocation[0]");

        let skipped =
            run_conditions(&[when_pdp("subject.missing", vec![deny("held")])], &mut bag).await;
        assert_eq!(skipped.decision, Decision::Allow);
    }

    #[tokio::test]
    async fn a_decision_point_condition_that_cannot_be_decided_denies() {
        for condition in ["error", "panic"] {
            let r = run_conditions(
                &[when_pdp(condition, vec![Effect::Allow])],
                &mut AttributeBag::new(),
            )
            .await;
            let Decision::Deny {
                reason,
                rule_source,
            } = r.decision
            else {
                panic!("{condition}: an undecided condition denies");
            };
            let reason = reason.unwrap();
            assert!(
                reason.contains("`cel` condition could not be evaluated"),
                "{reason}"
            );
            assert_eq!(rule_source, "route.pre_invocation[0]");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_decision_point_condition_that_hangs_denies() {
        let r = run_conditions(
            &[when_pdp("hang", vec![Effect::Allow])],
            &mut AttributeBag::new(),
        )
        .await;
        let Decision::Deny { reason, .. } = r.decision else {
            panic!("a hung condition denies");
        };
        assert!(reason.unwrap().contains("timed out"));
    }

    #[tokio::test]
    async fn pdp_allow_continues() {
        let mut bag = AttributeBag::new();
        let steps = vec![pdp_step("dummy")];
        let pdp: Arc<dyn PdpResolver> = Arc::new(FakePdp {
            decision: Decision::Allow,
        });
        assert_eq!(
            evaluate_effects(
                &steps,
                &mut bag,
                &pdp,
                &null_plugins(),
                &noop_delegations(),
                &noop_elicitations(),
                crate::step::DispatchPhase::Pre,
                &mut crate::route::RoutePayload::new(serde_json::Value::Null)
            )
            .await
            .decision,
            Decision::Allow,
        );
    }

    #[tokio::test]
    async fn pdp_deny_returns_deny() {
        let mut bag = AttributeBag::new();
        let steps = vec![pdp_step("dummy")];
        let pdp: Arc<dyn PdpResolver> = Arc::new(FakePdp {
            decision: Decision::Deny {
                reason: Some("forbidden".into()),
                rule_source: "pdp".into(),
            },
        });
        match evaluate_effects(
            &steps,
            &mut bag,
            &pdp,
            &null_plugins(),
            &noop_delegations(),
            &noop_elicitations(),
            crate::step::DispatchPhase::Pre,
            &mut crate::route::RoutePayload::new(serde_json::Value::Null),
        )
        .await
        .decision
        {
            Decision::Deny { reason, .. } => assert_eq!(reason.as_deref(), Some("forbidden")),
            d => panic!("expected Deny, got {d:?}"),
        }
    }

    #[tokio::test]
    async fn pdp_on_deny_reaction_can_override_reason() {
        // PDP denies, on_deny reaction includes a more specific deny rule that
        // fires before the PDP's deny is returned.
        let mut bag = AttributeBag::new();
        let steps = vec![Effect::Pdp {
            call: PdpCall {
                dialect: PdpDialect::Cedar,
                args: serde_yaml::Value::Null,
            },
            on_deny: vec![Effect::When {
                condition: Expression::Always,
                body: vec![Effect::Deny {
                    reason: Some("reaction took over".into()),
                    code: None,
                }],
                source: "on_deny[0]".into(),
            }],
            on_allow: vec![],
        }];
        let pdp: Arc<dyn PdpResolver> = Arc::new(FakePdp {
            decision: Decision::Deny {
                reason: Some("pdp original".into()),
                rule_source: "p".into(),
            },
        });
        match evaluate_effects(
            &steps,
            &mut bag,
            &pdp,
            &null_plugins(),
            &noop_delegations(),
            &noop_elicitations(),
            crate::step::DispatchPhase::Pre,
            &mut crate::route::RoutePayload::new(serde_json::Value::Null),
        )
        .await
        .decision
        {
            Decision::Deny {
                reason,
                rule_source,
            } => {
                assert_eq!(reason.as_deref(), Some("reaction took over"));
                assert_eq!(rule_source, "on_deny[0]");
            },
            d => panic!("expected Deny, got {d:?}"),
        }
    }

    #[tokio::test]
    async fn pdp_on_allow_can_deny() {
        // PDP allows, but an on_allow reaction can still deny (e.g., a
        // taint check that fails). Outcome: deny.
        let mut bag = AttributeBag::new();
        let steps = vec![Effect::Pdp {
            call: PdpCall {
                dialect: PdpDialect::Cedar,
                args: serde_yaml::Value::Null,
            },
            on_deny: vec![],
            on_allow: vec![Effect::When {
                condition: Expression::Always,
                body: vec![Effect::Deny {
                    reason: Some("reaction veto".into()),
                    code: None,
                }],
                source: "on_allow[0]".into(),
            }],
        }];
        let pdp: Arc<dyn PdpResolver> = Arc::new(FakePdp {
            decision: Decision::Allow,
        });
        match evaluate_effects(
            &steps,
            &mut bag,
            &pdp,
            &null_plugins(),
            &noop_delegations(),
            &noop_elicitations(),
            crate::step::DispatchPhase::Pre,
            &mut crate::route::RoutePayload::new(serde_json::Value::Null),
        )
        .await
        .decision
        {
            Decision::Deny { reason, .. } => assert_eq!(reason.as_deref(), Some("reaction veto")),
            d => panic!("expected Deny, got {d:?}"),
        }
    }

    #[tokio::test]
    async fn pdp_error_is_fail_closed() {
        let mut bag = AttributeBag::new();
        let steps = vec![pdp_step("dummy")];
        match evaluate_effects(
            &steps,
            &mut bag,
            &(Arc::new(ErroringPdp) as Arc<dyn PdpResolver>),
            &null_plugins(),
            &noop_delegations(),
            &noop_elicitations(),
            crate::step::DispatchPhase::Pre,
            &mut crate::route::RoutePayload::new(serde_json::Value::Null),
        )
        .await
        .decision
        {
            Decision::Deny { reason, .. } => {
                assert!(reason.unwrap().contains("PDP error"));
            },
            d => panic!("expected Deny on PDP error, got {d:?}"),
        }
    }

    #[tokio::test]
    async fn plugin_allow_continues_deny_halts() {
        let mut bag = AttributeBag::new();
        let plugins: std::sync::Arc<dyn PluginInvoker> = std::sync::Arc::new(FakePlugin {
            decisions: std::collections::HashMap::from([
                ("ok_plugin".to_owned(), Decision::Allow),
                (
                    "blocking_plugin".to_owned(),
                    Decision::Deny {
                        reason: Some("rate limit hit".into()),
                        rule_source: "plugin".into(),
                    },
                ),
            ]),
        });

        let allow_only = vec![Effect::Plugin {
            name: "ok_plugin".into(),
        }];
        assert_eq!(
            evaluate_effects(
                &allow_only,
                &mut bag,
                &(Arc::new(FakePdp {
                    decision: Decision::Allow
                }) as Arc<dyn PdpResolver>),
                &plugins,
                &noop_delegations(),
                &noop_elicitations(),
                crate::step::DispatchPhase::Pre,
                &mut crate::route::RoutePayload::new(serde_json::Value::Null)
            )
            .await
            .decision,
            Decision::Allow,
        );

        let with_deny = vec![
            Effect::Plugin {
                name: "ok_plugin".into(),
            },
            Effect::Plugin {
                name: "blocking_plugin".into(),
            },
        ];
        match evaluate_effects(
            &with_deny,
            &mut bag,
            &(Arc::new(FakePdp {
                decision: Decision::Allow,
            }) as Arc<dyn PdpResolver>),
            &plugins,
            &noop_delegations(),
            &noop_elicitations(),
            crate::step::DispatchPhase::Pre,
            &mut crate::route::RoutePayload::new(serde_json::Value::Null),
        )
        .await
        .decision
        {
            Decision::Deny { reason, .. } => assert_eq!(reason.as_deref(), Some("rate limit hit")),
            d => panic!("expected Deny from blocking_plugin, got {d:?}"),
        }
    }

    #[tokio::test]
    async fn plugin_error_is_fail_closed() {
        let mut bag = AttributeBag::new();
        let plugins: std::sync::Arc<dyn PluginInvoker> = std::sync::Arc::new(FakePlugin {
            decisions: Default::default(),
        });
        let steps = vec![Effect::Plugin {
            name: "missing".into(),
        }];
        match evaluate_effects(
            &steps,
            &mut bag,
            &(Arc::new(FakePdp {
                decision: Decision::Allow,
            }) as Arc<dyn PdpResolver>),
            &plugins,
            &noop_delegations(),
            &noop_elicitations(),
            crate::step::DispatchPhase::Pre,
            &mut crate::route::RoutePayload::new(serde_json::Value::Null),
        )
        .await
        .decision
        {
            Decision::Deny {
                reason,
                rule_source,
            } => {
                assert!(reason.unwrap().contains("missing"));
                assert!(rule_source.contains("missing"));
            },
            d => panic!("expected Deny, got {d:?}"),
        }
    }

    #[tokio::test]
    async fn taint_step_always_continues_and_accumulates() {
        let mut bag = AttributeBag::new();
        let steps = vec![
            Effect::Taint {
                label: "PII".into(),
                scopes: vec![crate::pipeline::TaintScope::Session],
            },
            // A later rule should still fire — taint doesn't short-circuit.
            Effect::When {
                condition: Expression::Always,
                body: vec![Effect::Deny {
                    reason: Some("after taint".into()),
                    code: None,
                }],
                source: "p[1]".into(),
            },
        ];
        let eval = evaluate_effects(
            &steps,
            &mut bag,
            &(Arc::new(FakePdp {
                decision: Decision::Allow,
            }) as Arc<dyn PdpResolver>),
            &null_plugins(),
            &noop_delegations(),
            &noop_elicitations(),
            crate::step::DispatchPhase::Pre,
            &mut crate::route::RoutePayload::new(serde_json::Value::Null),
        )
        .await;
        match eval.decision {
            Decision::Deny { reason, .. } => assert_eq!(reason.as_deref(), Some("after taint")),
            d => panic!("expected Deny from rule after Taint, got {d:?}"),
        }
        // Step::Taint should have been accumulated into the phase's taints
        // before the deny landed — audit needs to see what tainted before
        // the policy halted.
        assert_eq!(eval.taints.len(), 1);
        assert_eq!(eval.taints[0].label, "PII");
        assert_eq!(
            eval.taints[0].scopes,
            vec![crate::pipeline::TaintScope::Session]
        );
    }

    // ----- restrict effect accumulation -----

    fn restrict_regions(regions: &[&str]) -> Effect {
        use crate::constraint::{RestrictSpec, StringSetSpec};
        Effect::Restrict {
            spec: RestrictSpec {
                allow_regions: Some(StringSetSpec::Literal(
                    regions
                        .iter()
                        .map(std::string::ToString::to_string)
                        .collect(),
                )),
                ..Default::default()
            },
        }
    }

    async fn eval(effects: &[Effect], bag: &mut AttributeBag) -> StepsEvaluation {
        evaluate_effects(
            effects,
            bag,
            &(Arc::new(FakePdp {
                decision: Decision::Allow,
            }) as Arc<dyn PdpResolver>),
            &null_plugins(),
            &noop_delegations(),
            &noop_elicitations(),
            crate::step::DispatchPhase::Pre,
            &mut crate::route::RoutePayload::new(serde_json::Value::Null),
        )
        .await
    }

    #[tokio::test]
    async fn restrict_accumulates_and_continues() {
        // `restrict` never halts; a later rule still runs, and the
        // constraint lands in `constraints`.
        let mut bag = AttributeBag::new();
        let effects = vec![restrict_regions(&["eu"]), Effect::Allow];
        let e = eval(&effects, &mut bag).await;
        assert_eq!(e.decision, Decision::Allow);
        assert_eq!(e.constraints.len(), 1);
        assert_eq!(
            e.constraints[0].allow_regions.as_deref(),
            Some(&["eu".to_owned()][..])
        );
    }

    #[tokio::test]
    async fn restrict_accumulates_even_when_phase_denies() {
        // Same discipline as taint — a constraint emitted before a deny
        // still surfaces (audit / the host may still want it).
        let mut bag = AttributeBag::new();
        let effects = vec![
            restrict_regions(&["eu"]),
            Effect::Deny {
                reason: Some("later".into()),
                code: None,
            },
        ];
        let e = eval(&effects, &mut bag).await;
        assert!(matches!(e.decision, Decision::Deny { .. }));
        assert_eq!(e.constraints.len(), 1);
    }

    #[tokio::test]
    async fn restrict_gated_by_when_only_fires_when_true() {
        // The composition-layer gate: constraint emits only if `when` holds.
        let gated = |key: &str| Effect::When {
            condition: Expression::Condition(Condition::IsTrue { key: key.into() }),
            body: vec![restrict_regions(&["eu"])],
            source: "p[0]".into(),
        };

        let mut off = AttributeBag::new();
        assert!(
            eval(&[gated("eu_resident")], &mut off)
                .await
                .constraints
                .is_empty()
        );

        let mut on = AttributeBag::new();
        on.set("eu_resident", true);
        assert_eq!(
            eval(&[gated("eu_resident")], &mut on)
                .await
                .constraints
                .len(),
            1
        );
    }

    #[tokio::test]
    async fn restrict_inside_parallel_merges_back() {
        // A `restrict` in one parallel branch merges into the outer
        // accumulator, alongside a sibling branch's work.
        let mut bag = AttributeBag::new();
        let effects = vec![Effect::Parallel(vec![
            Effect::Allow,
            restrict_regions(&["eu"]),
        ])];
        let e = eval(&effects, &mut bag).await;
        assert_eq!(e.decision, Decision::Allow);
        assert_eq!(e.constraints.len(), 1);
        assert_eq!(
            e.constraints[0].allow_regions.as_deref(),
            Some(&["eu".to_owned()][..])
        );
    }

    fn restrict_allow_models_ref(path: &str) -> Effect {
        use crate::constraint::{RestrictSpec, StringSetSpec};
        Effect::Restrict {
            spec: RestrictSpec {
                allow_models: Some(StringSetSpec::Ref(path.to_owned())),
                ..Default::default()
            },
        }
    }

    #[tokio::test]
    async fn restrict_ref_resolves_from_data_tree() {
        // A `data.*` reference resolves the caller's allow-list from the
        // static tree at eval time — one rule, per-caller value.
        let mut bag = AttributeBag::new();
        bag.set("subject.id", "support-bot");
        bag.set(
            "data.agents.support-bot.allowed_models",
            std::collections::HashSet::from(["vllm/*".to_owned(), "anthropic/*".to_owned()]),
        );
        let effects = vec![restrict_allow_models_ref(
            "data.agents[subject.id].allowed_models",
        )];
        let e = eval(&effects, &mut bag).await;
        assert_eq!(e.constraints.len(), 1);
        // Resolved to the tree's set (sorted).
        assert_eq!(
            e.constraints[0].allow_models.as_deref(),
            Some(&["anthropic/*".to_owned(), "vllm/*".to_owned()][..])
        );
    }

    #[tokio::test]
    async fn restrict_ref_picks_up_different_caller() {
        let mut bag = AttributeBag::new();
        bag.set("subject.id", "research-bot");
        bag.set(
            "data.agents.research-bot.allowed_models",
            std::collections::HashSet::from(["openai/*".to_owned()]),
        );
        let effects = vec![restrict_allow_models_ref(
            "data.agents[subject.id].allowed_models",
        )];
        let e = eval(&effects, &mut bag).await;
        assert_eq!(
            e.constraints[0].allow_models.as_deref(),
            Some(&["openai/*".to_owned()][..])
        );
    }

    #[tokio::test]
    async fn restrict_ref_absent_resolves_to_empty_fail_closed() {
        // No subject.id / no tree entry → the allow-list resolves to the
        // empty set: a real (impossible) constraint that the host's
        // on_empty then decides, never silently unconstrained.
        let mut bag = AttributeBag::new();
        let effects = vec![restrict_allow_models_ref(
            "data.agents[subject.id].allowed_models",
        )];
        let e = eval(&effects, &mut bag).await;
        assert_eq!(e.constraints.len(), 1);
        assert_eq!(e.constraints[0].allow_models.as_deref(), Some(&[][..]));
    }

    // ----- deny_models references fail closed -----

    fn restrict_deny_models_ref(path: &str) -> Effect {
        use crate::constraint::{RestrictSpec, StringSetSpec};
        Effect::Restrict {
            spec: RestrictSpec {
                deny_models: Some(StringSetSpec::Ref(path.to_owned())),
                ..Default::default()
            },
        }
    }

    fn restrict_deny_models_literal(models: &[&str]) -> Effect {
        use crate::constraint::{RestrictSpec, StringSetSpec};
        Effect::Restrict {
            spec: RestrictSpec {
                deny_models: Some(StringSetSpec::Literal(
                    models
                        .iter()
                        .map(std::string::ToString::to_string)
                        .collect(),
                )),
                ..Default::default()
            },
        }
    }

    #[tokio::test]
    async fn restrict_deny_ref_resolves_and_accumulates() {
        // A deny-list `data.*` reference that resolves lands in the
        // constraint like any other field — refs stay supported on deny.
        let mut bag = AttributeBag::new();
        bag.set("subject.id", "support-bot");
        bag.set(
            "data.agents.support-bot.banned_models",
            std::collections::HashSet::from(["openai/*".to_owned()]),
        );
        let effects = vec![restrict_deny_models_ref(
            "data.agents[subject.id].banned_models",
        )];
        let e = eval(&effects, &mut bag).await;
        assert_eq!(e.decision, Decision::Allow);
        assert_eq!(e.constraints.len(), 1);
        assert_eq!(e.constraints[0].deny_models, vec!["openai/*".to_owned()]);
    }

    #[tokio::test]
    async fn restrict_deny_ref_unresolvable_denies() {
        // The fail-closed fix: a deny-list reference that can't resolve
        // (missing subject.id / no tree entry) denies the request rather
        // than routing with an empty — and thus fail-open — deny-list.
        let mut bag = AttributeBag::new();
        let effects = vec![restrict_deny_models_ref(
            "data.agents[subject.id].banned_models",
        )];
        let e = eval(&effects, &mut bag).await;
        assert!(
            matches!(e.decision, Decision::Deny { .. }),
            "got {:?}",
            e.decision
        );
        assert!(e.constraints.is_empty());
    }

    #[tokio::test]
    async fn restrict_deny_ref_shape_mismatch_denies() {
        // A deny reference pointing at a non-set value (here an integer) is a
        // shape mismatch — unresolved, so it denies rather than silently
        // vanishing into an empty deny-list.
        let mut bag = AttributeBag::new();
        bag.set("subject.id", "support-bot");
        bag.set("data.agents.support-bot.banned_models", 7_i64);
        let effects = vec![restrict_deny_models_ref(
            "data.agents[subject.id].banned_models",
        )];
        let e = eval(&effects, &mut bag).await;
        assert!(
            matches!(e.decision, Decision::Deny { .. }),
            "got {:?}",
            e.decision
        );
    }

    #[tokio::test]
    async fn restrict_deny_literal_accumulates() {
        // A literal deny-list has no resolution step, so it can never fail
        // open — it simply accumulates.
        let mut bag = AttributeBag::new();
        let e = eval(&[restrict_deny_models_literal(&["deprecated/*"])], &mut bag).await;
        assert_eq!(e.decision, Decision::Allow);
        assert_eq!(e.constraints.len(), 1);
        assert_eq!(
            e.constraints[0].deny_models,
            vec!["deprecated/*".to_owned()]
        );
    }

    // ----- E2: FieldOp end-to-end through evaluate_steps -----

    #[tokio::test]
    async fn field_op_in_do_redacts_args_during_pre_phase() {
        // Sketches the demo case: when condition holds, redact args.ssn
        // — verifies the dispatcher walks effects, lifts the FieldOp
        // out, and rewrites the payload.
        let mut bag = AttributeBag::new();
        // Predicate is the rule's `when:`; here we make it always true.
        let stages = vec![Stage::Redact { condition: None }];
        let rule = Rule {
            condition: Expression::Always,
            effects: vec![Effect::FieldOp {
                path: "args.ssn".into(),
                stages,
            }],
            source: "demo.policy[0]".into(),
        };
        let steps = vec![Effect::from(rule)];
        let mut payload = crate::route::RoutePayload::new(json!({
            "ssn": "123-45-6789",
            "name": "Jane",
        }));

        let eval = evaluate_effects(
            &steps,
            &mut bag,
            &(Arc::new(FakePdp {
                decision: Decision::Allow,
            }) as Arc<dyn PdpResolver>),
            &null_plugins(),
            &noop_delegations(),
            &noop_elicitations(),
            crate::step::DispatchPhase::Pre,
            &mut payload,
        )
        .await;

        assert_eq!(eval.decision, Decision::Allow);
        assert!(eval.args_modified, "FieldOp should flag args_modified");
        // The ssn field should now read `[REDACTED]` (the stock value
        // the Stage::Redact applier writes when no when-clause is set).
        assert_eq!(
            payload.args.get("ssn").and_then(|v| v.as_str()),
            Some("[REDACTED]")
        );
        // Other fields untouched.
        assert_eq!(
            payload.args.get("name").and_then(|v| v.as_str()),
            Some("Jane")
        );
    }

    #[tokio::test]
    async fn field_op_over_a_dotted_member_name_denies() {
        let rule = Rule {
            condition: Expression::Always,
            effects: vec![Effect::FieldOp {
                path: "result.user.ssn".into(),
                stages: vec![Stage::Redact { condition: None }],
            }],
            source: "demo.policy[0]".into(),
        };
        let steps = vec![Effect::from(rule)];
        let mut payload =
            crate::route::RoutePayload::with_result(json!({}), json!({ "user.ssn": "x" }));

        let eval = evaluate_effects(
            &steps,
            &mut AttributeBag::new(),
            &(Arc::new(FakePdp {
                decision: Decision::Allow,
            }) as Arc<dyn PdpResolver>),
            &null_plugins(),
            &noop_delegations(),
            &noop_elicitations(),
            crate::step::DispatchPhase::Post,
            &mut payload,
        )
        .await;

        assert!(
            matches!(
                &eval.decision,
                Decision::Deny { rule_source, .. }
                    if rule_source == crate::route::RESULT_DOTTED_FIELD_CODE
            ),
            "a FieldOp must not skip a dotted spelling of its field: {:?}",
            eval.decision
        );
        assert_eq!(payload.result, Some(json!({ "user.ssn": "x" })));
    }

    /// A plugin stage learns which field it's operating on from the
    /// invocation's `name`. That name is relative to the args / result
    /// root at every call site, so an invoker can look the field up in
    /// its own payload projection without having to strip a prefix —
    /// which it couldn't do safely anyway, since `args` is a legal
    /// argument name.
    #[tokio::test]
    async fn field_op_reports_a_root_relative_field_name_to_plugins() {
        /// Captures the field name the pipeline passed down.
        struct NameRecorder {
            seen: std::sync::Mutex<Vec<String>>,
        }
        #[async_trait]
        impl PluginInvoker for NameRecorder {
            async fn invoke(
                &self,
                _name: &str,
                _bag: &AttributeBag,
                invocation: PluginInvocation<'_>,
            ) -> Result<PluginOutcome, PluginError> {
                if let PluginInvocation::Field { name, .. } = invocation {
                    self.seen.lock().unwrap().push(name.to_owned());
                }
                Ok(PluginOutcome::allow())
            }

            async fn take_plugin_edits(
                &self,
                _phase: crate::step::DispatchPhase,
                _added: crate::step::AddedPart,
            ) -> Result<Option<serde_json::Value>, crate::evaluator::Decision> {
                Ok(None)
            }

            async fn field_after_plugins(
                &self,
                _phase: crate::step::DispatchPhase,
                _location: crate::step::FieldLocation<'_>,
            ) -> crate::step::FieldAfterPlugins {
                crate::step::FieldAfterPlugins::Unknown
            }
        }

        let recorder = Arc::new(NameRecorder {
            seen: std::sync::Mutex::new(Vec::new()),
        });
        let plugins: Arc<dyn PluginInvoker> = recorder.clone();

        let rule = Rule {
            condition: Expression::Always,
            effects: vec![Effect::FieldOp {
                path: "args.user.ssn".into(),
                stages: vec![Stage::Plugin {
                    name: "scrubber".into(),
                }],
            }],
            source: "demo.policy[0]".into(),
        };
        let mut bag = AttributeBag::new();
        let mut payload = crate::route::RoutePayload::new(json!({
            "user": {"ssn": "123-45-6789"},
        }));

        let _ = evaluate_effects(
            &[Effect::from(rule)],
            &mut bag,
            &(Arc::new(FakePdp {
                decision: Decision::Allow,
            }) as Arc<dyn PdpResolver>),
            &plugins,
            &noop_delegations(),
            &noop_elicitations(),
            crate::step::DispatchPhase::Pre,
            &mut payload,
        )
        .await;

        assert_eq!(
            recorder.seen.lock().unwrap().as_slice(),
            ["user.ssn".to_owned()],
            "the `args.` prefix belongs to the config path, not the field name"
        );
    }

    #[tokio::test]
    async fn field_op_targeting_result_in_pre_phase_is_skipped() {
        // A `result.X | ...` op encountered during the Pre phase is a
        // no-op — the result hasn't been produced yet. Same rule body
        // can be reused across phases without branching.
        let mut bag = AttributeBag::new();
        let stages = vec![Stage::Redact { condition: None }];
        let rule = Rule {
            condition: Expression::Always,
            effects: vec![Effect::FieldOp {
                path: "result.ssn".into(),
                stages,
            }],
            source: "demo.policy[0]".into(),
        };
        let mut payload = crate::route::RoutePayload::new(json!({}));
        let eval = evaluate_effects(
            &vec![Effect::from(rule)],
            &mut bag,
            &(Arc::new(FakePdp {
                decision: Decision::Allow,
            }) as Arc<dyn PdpResolver>),
            &null_plugins(),
            &noop_delegations(),
            &noop_elicitations(),
            crate::step::DispatchPhase::Pre,
            &mut payload,
        )
        .await;
        assert_eq!(eval.decision, Decision::Allow);
        assert!(!eval.args_modified);
        assert!(!eval.result_modified);
    }

    #[tokio::test]
    async fn field_op_with_invalid_path_denies() {
        // Path missing the `args.` / `result.` prefix is an author bug
        // — fail closed with a clear violation rather than silently
        // doing nothing.
        let mut bag = AttributeBag::new();
        let stages = vec![Stage::Redact { condition: None }];
        let rule = Rule {
            condition: Expression::Always,
            effects: vec![Effect::FieldOp {
                path: "ssn".into(), // missing prefix
                stages,
            }],
            source: "demo.policy[0]".into(),
        };
        let mut payload = crate::route::RoutePayload::new(json!({"ssn": "x"}));
        let eval = evaluate_effects(
            &vec![Effect::from(rule)],
            &mut bag,
            &(Arc::new(FakePdp {
                decision: Decision::Allow,
            }) as Arc<dyn PdpResolver>),
            &null_plugins(),
            &noop_delegations(),
            &noop_elicitations(),
            crate::step::DispatchPhase::Pre,
            &mut payload,
        )
        .await;
        match eval.decision {
            Decision::Deny {
                reason,
                rule_source,
            } => {
                assert!(reason.unwrap_or_default().contains("must start with"));
                assert_eq!(rule_source, "demo.policy[0]");
            },
            other => panic!("expected Deny, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn sequential_runs_effects_in_order_until_deny() {
        // A Sequential block runs each effect in order. Allow-only
        // effects pass through; the first Deny halts the rest of the
        // sequential body AND the parent step.
        let mut bag = AttributeBag::new();
        let mut payload = crate::route::RoutePayload::new(json!({}));

        let rule = Rule {
            condition: Expression::Always,
            effects: vec![Effect::Sequential(vec![
                Effect::Allow,
                Effect::Deny {
                    reason: Some("blocked by sequential".into()),
                    code: Some("seq.test".into()),
                },
                Effect::Allow, // unreachable
            ])],
            source: "test.policy[0]".into(),
        };

        let eval = evaluate_effects(
            &vec![Effect::from(rule)],
            &mut bag,
            &(Arc::new(FakePdp {
                decision: Decision::Allow,
            }) as Arc<dyn PdpResolver>),
            &null_plugins(),
            &noop_delegations(),
            &noop_elicitations(),
            crate::step::DispatchPhase::Pre,
            &mut payload,
        )
        .await;

        match eval.decision {
            Decision::Deny {
                reason,
                rule_source,
            } => {
                assert_eq!(reason.as_deref(), Some("blocked by sequential"));
                // The `code` override on the effect won — `seq.test`
                // rather than the rule's `test.policy[0]` source.
                assert_eq!(rule_source, "seq.test");
            },
            other => panic!("expected Deny, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn parallel_panic_is_fail_closed() {
        // A panicking parallel branch used to be dropped, so a sibling
        // Allow became the block's result — a gate that never finished
        // opened the route. Fail closed: the panic is a Deny.
        struct PanickingPlugin;
        #[async_trait]
        impl PluginInvoker for PanickingPlugin {
            async fn invoke(
                &self,
                _name: &str,
                _bag: &AttributeBag,
                _invocation: PluginInvocation<'_>,
            ) -> Result<PluginOutcome, PluginError> {
                panic!("simulated plugin panic");
            }

            async fn take_plugin_edits(
                &self,
                _phase: crate::step::DispatchPhase,
                _added: crate::step::AddedPart,
            ) -> Result<Option<serde_json::Value>, crate::evaluator::Decision> {
                Ok(None)
            }

            async fn field_after_plugins(
                &self,
                _phase: crate::step::DispatchPhase,
                _location: crate::step::FieldLocation<'_>,
            ) -> crate::step::FieldAfterPlugins {
                crate::step::FieldAfterPlugins::Unknown
            }
        }

        let mut bag = AttributeBag::new();
        let plugins: Arc<dyn PluginInvoker> = Arc::new(PanickingPlugin);
        let steps = vec![Effect::Parallel(vec![
            Effect::Allow,
            Effect::Plugin {
                name: "boom".into(),
            },
        ])];
        match evaluate_effects(
            &steps,
            &mut bag,
            &(Arc::new(FakePdp {
                decision: Decision::Allow,
            }) as Arc<dyn PdpResolver>),
            &plugins,
            &noop_delegations(),
            &noop_elicitations(),
            crate::step::DispatchPhase::Pre,
            &mut crate::route::RoutePayload::new(serde_json::Value::Null),
        )
        .await
        .decision
        {
            Decision::Deny { reason, .. } => {
                let reason = reason.expect("fail-closed deny carries a reason");
                assert!(
                    reason.contains("fail-closed"),
                    "reason must say fail-closed: {reason}"
                );
                assert!(
                    reason.contains("panic"),
                    "reason must name the panic: {reason}"
                );
                assert!(
                    reason.contains("plugin(boom)"),
                    "reason must name the panicking effect: {reason}"
                );
                assert!(
                    reason.contains("branch 1"),
                    "reason must name the branch index: {reason}"
                );
            },
            d => panic!("a panicking parallel branch must deny, got {d:?}"),
        }
    }

    #[tokio::test]
    async fn parallel_allows_when_no_branch_denies() {
        // Both branches are no-op Allow → overall Continue → route Allow.
        let mut bag = AttributeBag::new();
        let mut payload = crate::route::RoutePayload::new(json!({}));

        let rule = Rule {
            condition: Expression::Always,
            effects: vec![Effect::Parallel(vec![
                Effect::Allow,
                Effect::Taint {
                    label: "audit_branch".into(),
                    scopes: vec![crate::pipeline::TaintScope::Session],
                },
            ])],
            source: "test.policy[0]".into(),
        };

        let eval = evaluate_effects(
            &vec![Effect::from(rule)],
            &mut bag,
            &(Arc::new(FakePdp {
                decision: Decision::Allow,
            }) as Arc<dyn PdpResolver>),
            &null_plugins(),
            &noop_delegations(),
            &noop_elicitations(),
            crate::step::DispatchPhase::Pre,
            &mut payload,
        )
        .await;

        assert_eq!(eval.decision, Decision::Allow);
        // Taints from parallel branches accumulate into the outer.
        assert_eq!(eval.taints.len(), 1);
        assert_eq!(eval.taints[0].label, "audit_branch");
    }

    #[tokio::test]
    async fn parallel_denies_when_any_branch_denies() {
        // One Allow, one Deny — overall Deny.
        let mut bag = AttributeBag::new();
        let mut payload = crate::route::RoutePayload::new(json!({}));

        let rule = Rule {
            condition: Expression::Always,
            effects: vec![Effect::Parallel(vec![
                Effect::Allow,
                Effect::Deny {
                    reason: Some("branch 1 denied".into()),
                    code: None,
                },
            ])],
            source: "test.policy[0]".into(),
        };

        let eval = evaluate_effects(
            &vec![Effect::from(rule)],
            &mut bag,
            &(Arc::new(FakePdp {
                decision: Decision::Allow,
            }) as Arc<dyn PdpResolver>),
            &null_plugins(),
            &noop_delegations(),
            &noop_elicitations(),
            crate::step::DispatchPhase::Pre,
            &mut payload,
        )
        .await;

        match eval.decision {
            Decision::Deny { reason, .. } => {
                assert_eq!(reason.as_deref(), Some("branch 1 denied"));
            },
            other => panic!("expected Deny, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn parallel_panicked_branch_fails_closed() {
        let mut bag = AttributeBag::new();
        let mut payload = crate::route::RoutePayload::new(json!({}));

        let rule = Rule {
            condition: Expression::Always,
            effects: vec![Effect::Parallel(vec![
                Effect::Plugin {
                    name: "guard".into(),
                },
                Effect::Allow,
            ])],
            source: "test.policy[0]".into(),
        };

        let eval = evaluate_effects(
            &vec![Effect::from(rule)],
            &mut bag,
            &(Arc::new(FakePdp {
                decision: Decision::Allow,
            }) as Arc<dyn PdpResolver>),
            &(Arc::new(PanicPlugins) as Arc<dyn PluginInvoker>),
            &noop_delegations(),
            &noop_elicitations(),
            crate::step::DispatchPhase::Pre,
            &mut payload,
        )
        .await;

        match eval.decision {
            Decision::Deny { rule_source, .. } => {
                assert_eq!(rule_source, "parallel.branch_panic");
            },
            other => panic!("panicked branch must deny, got {other:?}"),
        }
    }

    /// A runtime that is shutting down drops a branch before it ends.
    #[test]
    fn parallel_lost_branch_fails_closed() {
        let stopped = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("the runtime starts")
            .handle()
            .clone();
        let _context = stopped.enter();

        let eval = futures::executor::block_on(evaluate_effects(
            &[Effect::Parallel(vec![Effect::Allow])],
            &mut AttributeBag::new(),
            &(Arc::new(FakePdp {
                decision: Decision::Allow,
            }) as Arc<dyn PdpResolver>),
            &(Arc::new(PanicPlugins) as Arc<dyn PluginInvoker>),
            &noop_delegations(),
            &noop_elicitations(),
            crate::step::DispatchPhase::Pre,
            &mut crate::route::RoutePayload::new(json!({})),
        ));

        match eval.decision {
            Decision::Deny {
                reason: Some(reason),
                ..
            } => assert!(reason.contains("branch 0 (allow)"), "{reason}"),
            other => panic!("a lost branch must deny, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn parallel_picks_first_index_halt_not_first_to_complete() {
        // When two branches both deny, the one with the lower index
        // in the effects list wins — not the one that physically
        // finishes first.
        let mut bag = AttributeBag::new();
        let mut payload = crate::route::RoutePayload::new(json!({}));

        let rule = Rule {
            condition: Expression::Always,
            effects: vec![Effect::Parallel(vec![
                Effect::Deny {
                    reason: Some("idx-0".into()),
                    code: None,
                },
                Effect::Deny {
                    reason: Some("idx-1".into()),
                    code: None,
                },
            ])],
            source: "test.policy[0]".into(),
        };

        let eval = evaluate_effects(
            &vec![Effect::from(rule)],
            &mut bag,
            &(Arc::new(FakePdp {
                decision: Decision::Allow,
            }) as Arc<dyn PdpResolver>),
            &null_plugins(),
            &noop_delegations(),
            &noop_elicitations(),
            crate::step::DispatchPhase::Pre,
            &mut payload,
        )
        .await;

        match eval.decision {
            Decision::Deny { reason, .. } => {
                assert_eq!(reason.as_deref(), Some("idx-0"), "lower-index halt wins");
            },
            other => panic!("expected Deny, got {other:?}"),
        }
    }

    /// Run a single `Effect::Elicit` against the given invoker + bag.
    /// Seeds the `user.manager` attribute (the `from` these tests use) so
    /// it resolves — an unresolved attribute `from` now fails closed, which
    /// its own dedicated test covers.
    async fn run_elicit(
        effect: Effect,
        elicitations: &Arc<dyn crate::step::ElicitationInvoker>,
        bag: &mut AttributeBag,
    ) -> StepsEvaluation {
        if bag.get_string("user.manager").is_none() {
            bag.set("user.manager", "manager@corp.com");
        }
        evaluate_effects(
            &[effect],
            bag,
            &(Arc::new(FakePdp {
                decision: Decision::Allow,
            }) as Arc<dyn PdpResolver>),
            &null_plugins(),
            &noop_delegations(),
            elicitations,
            crate::step::DispatchPhase::Pre,
            &mut crate::route::RoutePayload::new(serde_json::Value::Null),
        )
        .await
    }

    #[tokio::test]
    async fn elicit_auto_approve_allows_and_records_facts() {
        let mut bag = AttributeBag::new();
        let eval = run_elicit(elicit_effect(None, None), &auto_elicitations(), &mut bag).await;
        assert_eq!(eval.decision, Decision::Allow);
        // Resolved facts land in the bag for downstream rules / audit.
        assert_eq!(bag.get_string("elicitation.status"), Some("resolved"));
        assert_eq!(bag.get_string("elicitation.outcome"), Some("approved"));
        assert_eq!(
            bag.get_string("elicitation.approver"),
            Some("manager@corp.com")
        );
        assert_eq!(bag.get_string("elicitation.intent_id"), Some("auto-intent"));
    }

    #[tokio::test]
    async fn elicit_scope_satisfied_allows() {
        // Sufficiency check passes: amount within the approved bound.
        let mut bag = AttributeBag::new();
        bag.set("args.amount", 100_i64);
        let eval = run_elicit(
            elicit_effect(Some("args.amount <= 25000"), None),
            &auto_elicitations(),
            &mut bag,
        )
        .await;
        assert_eq!(eval.decision, Decision::Allow);
    }

    #[tokio::test]
    async fn elicit_scope_unsatisfied_denies_even_when_approved() {
        // The human approved, but the live args exceed scope — the runtime
        // sufficiency check fails closed regardless of the genuine approval.
        let mut bag = AttributeBag::new();
        bag.set("args.amount", 50_000_i64);
        let eval = run_elicit(
            elicit_effect(Some("args.amount <= 25000"), None),
            &auto_elicitations(),
            &mut bag,
        )
        .await;
        match eval.decision {
            Decision::Deny { reason, .. } => {
                assert!(
                    reason
                        .as_deref()
                        .unwrap_or("")
                        .contains("scope not satisfied"),
                    "got: {reason:?}"
                );
            },
            d => panic!("expected scope Deny, got {d:?}"),
        }
    }

    /// Neither the approval nor `on_error: continue` stands in for an answer.
    #[tokio::test]
    async fn elicit_scope_without_an_answer_denies_even_when_approved() {
        for scope in ["args.amount <= 25000", "!(args.amount > 25000)"] {
            let mut bag = AttributeBag::new();
            bag.set("args.amount", "many");
            let eval = run_elicit(
                elicit_effect(Some(scope), Some("continue")),
                &auto_elicitations(),
                &mut bag,
            )
            .await;
            assert!(
                matches!(&eval.decision, Decision::Deny { reason: Some(reason), .. }
                    if reason.contains("args.amount")),
                "{scope}: {:?}",
                eval.decision
            );
        }
    }

    /// The approver may still be deciding, so the scope is not needed yet.
    #[tokio::test]
    async fn elicit_scope_without_an_answer_waits_for_the_approval() {
        let pending: Arc<dyn crate::step::ElicitationInvoker> = Arc::new(StillPendingElicitor);
        let mut bag = AttributeBag::new();
        bag.set("args.amount", "many");
        let eval = run_elicit(
            elicit_effect(Some("args.amount <= 25000"), None),
            &pending,
            &mut bag,
        )
        .await;
        assert!(eval.pending.is_some(), "{:?}", eval.decision);
    }

    #[tokio::test]
    async fn elicit_noop_dispatch_fails_closed() {
        // No channel wired → dispatch errors → fail closed (default deny).
        let mut bag = AttributeBag::new();
        let eval = run_elicit(elicit_effect(None, None), &noop_elicitations(), &mut bag).await;
        match eval.decision {
            Decision::Deny {
                reason,
                rule_source,
            } => {
                assert!(reason.as_deref().unwrap_or("").contains("dispatch failed"));
                assert_eq!(rule_source, "route.test.policy[0]");
            },
            d => panic!("expected fail-closed Deny, got {d:?}"),
        }
    }

    #[tokio::test]
    async fn elicit_on_error_continue_allows_on_dispatch_failure() {
        // Same noop failure, but on_error=continue lets the pipeline pass.
        let mut bag = AttributeBag::new();
        let eval = run_elicit(
            elicit_effect(None, Some("continue")),
            &noop_elicitations(),
            &mut bag,
        )
        .await;
        assert_eq!(eval.decision, Decision::Allow);
    }

    #[tokio::test]
    async fn unavailable_approval_state_halts_at_every_operation() {
        for failed_operation in ["dispatch", "check", "validate"] {
            let invoker: Arc<dyn crate::step::ElicitationInvoker> =
                Arc::new(UnavailableElicitor { failed_operation });
            let mut bag = AttributeBag::new();
            let eval = run_elicit(elicit_effect(None, Some("continue")), &invoker, &mut bag).await;
            assert!(
                matches!(&eval.decision, Decision::Deny { rule_source, .. } if rule_source == "elicitation.store_unavailable"),
                "{failed_operation}: {:?}",
                eval.decision
            );
            if failed_operation == "check" {
                assert_eq!(bag.get_string("elicitation.id"), Some("req-1"));
            }
        }
    }

    #[tokio::test]
    async fn two_presented_ids_halt_without_asking_the_approver() {
        // `dispatch` of this one panics.
        let elicitations: Arc<dyn crate::step::ElicitationInvoker> = Arc::new(RetryElicitor {
            check: || Ok(approved()),
            valid: true,
        });
        let mut bag = AttributeBag::new();
        bag.set_ambiguous(crate::step::elicitation_bag_keys::ID);
        let eval = run_elicit(
            elicit_effect(None, Some("continue")),
            &elicitations,
            &mut bag,
        )
        .await;
        let Decision::Deny { rule_source, .. } = eval.decision else {
            panic!("expected a denial, got {:?}", eval.decision);
        };
        assert_eq!(rule_source, "elicitation.invalid");
    }

    #[tokio::test]
    async fn a_presented_id_that_does_not_hold_halts_despite_on_error_continue() {
        let cases: [(&str, RetryElicitor, Option<&str>, &str); 5] = [
            (
                "unknown id",
                RetryElicitor {
                    check: || {
                        Err(crate::step::ElicitationError::Rejected {
                            code: "elicitation.unknown_id".into(),
                            reason: "unknown elicitation id".into(),
                        })
                    },
                    valid: true,
                },
                None,
                "elicitation.unknown_id",
            ),
            (
                "expired",
                RetryElicitor {
                    check: || Ok(crate::step::ElicitationStatus::Expired),
                    valid: true,
                },
                None,
                "elicitation.expired",
            ),
            (
                "invalid",
                RetryElicitor {
                    check: || Ok(approved()),
                    valid: false,
                },
                None,
                "elicitation.invalid",
            ),
            (
                "scope unmet",
                RetryElicitor {
                    check: || Ok(approved()),
                    valid: true,
                },
                Some("args.amount <= 25000"),
                "elicitation.scope_not_satisfied",
            ),
            (
                "scope unresolvable",
                RetryElicitor {
                    check: || Ok(approved()),
                    valid: true,
                },
                Some("args.missing <= 25000"),
                "elicitation.scope_not_satisfied",
            ),
        ];
        for (case, invoker, scope, code) in cases {
            let mut bag = AttributeBag::new();
            bag.set("args.amount", 90_000_i64);
            let eval = run_retry(elicit_effect(scope, Some("continue")), invoker, &mut bag).await;
            assert!(
                matches!(&eval.decision, Decision::Deny { rule_source, .. } if rule_source == code),
                "{case}: {:?}",
                eval.decision
            );
        }
    }

    #[tokio::test]
    async fn a_channel_failure_on_retry_still_honors_on_error_continue() {
        let invoker = RetryElicitor {
            check: || {
                Err(crate::step::ElicitationError::HandlerViolation {
                    code: "elicitation.op_unreachable".into(),
                    reason: "OP unreachable".into(),
                })
            },
            valid: true,
        };
        let mut bag = AttributeBag::new();
        let eval = run_retry(elicit_effect(None, Some("continue")), invoker, &mut bag).await;
        assert_eq!(eval.decision, Decision::Allow);

        let invoker = RetryElicitor {
            check: || {
                Err(crate::step::ElicitationError::HandlerViolation {
                    code: "elicitation.op_unreachable".into(),
                    reason: "OP unreachable".into(),
                })
            },
            valid: true,
        };
        let mut bag = AttributeBag::new();
        let eval = run_retry(elicit_effect(None, None), invoker, &mut bag).await;
        assert!(
            matches!(&eval.decision, Decision::Deny { rule_source, .. } if rule_source == "elicitation.op_unreachable"),
            "{:?}",
            eval.decision
        );
    }

    /// Elicitation invoker that, like CIBA, binds the approval to the
    /// approver asked at dispatch and reports that approver on validate.
    struct StoredApproverElicitor {
        asked: std::sync::Mutex<Option<String>>,
    }

    #[async_trait]
    impl crate::step::ElicitationInvoker for StoredApproverElicitor {
        async fn dispatch(
            &self,
            _step: &crate::step::ElicitStep,
            resolved_from: &str,
        ) -> Result<crate::step::ElicitationDispatch, crate::step::ElicitationError> {
            *self.asked.lock().unwrap() = Some(resolved_from.to_owned());
            Ok(crate::step::ElicitationDispatch {
                id: "elic-1".into(),
                approver: Some(resolved_from.to_owned()),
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
            Ok(approved())
        }

        async fn validate(
            &self,
            _step: &crate::step::ElicitStep,
            _id: &str,
            _resolved_from: &str,
        ) -> Result<crate::step::ElicitationValidation, crate::step::ElicitationError> {
            Ok(crate::step::ElicitationValidation {
                valid: true,
                approver: self.asked.lock().unwrap().clone(),
                intent_id: None,
                reason: None,
            })
        }
    }

    #[tokio::test]
    async fn a_retry_denies_when_the_live_request_selects_another_approver() {
        for on_error in [None, Some("continue")] {
            let elicitor = Arc::new(StoredApproverElicitor {
                asked: std::sync::Mutex::new(None),
            });
            let elicitations: Arc<dyn crate::step::ElicitationInvoker> = elicitor.clone();

            // The first call selects alice, who approves.
            let mut first = AttributeBag::new();
            first.set("user.manager", "alice");
            let eval = run_elicit(elicit_effect(None, on_error), &elicitations, &mut first).await;
            assert_eq!(eval.decision, Decision::Allow, "{on_error:?}");

            // The retry echoes alice's id, but its `from` now selects bob.
            let mut retry = AttributeBag::new();
            retry.set("user.manager", "bob");
            retry.set("elicitation.id", "elic-1");
            let eval = run_elicit(elicit_effect(None, on_error), &elicitations, &mut retry).await;
            assert!(
                matches!(&eval.decision, Decision::Deny { rule_source, .. } if rule_source == "elicitation.approver_mismatch"),
                "{on_error:?}: {:?}",
                eval.decision
            );
        }
    }

    #[tokio::test]
    async fn a_retry_without_a_live_or_reported_approver_denies() {
        // `from` does not resolve for the retry, so the approval cannot be
        // matched to anyone. `continue` must not skip it.
        let mut bag = AttributeBag::new();
        bag.set("elicitation.id", "elic-1");
        let invoker: Arc<dyn crate::step::ElicitationInvoker> = Arc::new(RetryElicitor {
            check: || Ok(approved()),
            valid: true,
        });
        let eval = evaluate_effects(
            &[elicit_effect(None, Some("continue"))],
            &mut bag,
            &(Arc::new(FakePdp {
                decision: Decision::Allow,
            }) as Arc<dyn PdpResolver>),
            &null_plugins(),
            &noop_delegations(),
            &invoker,
            crate::step::DispatchPhase::Pre,
            &mut crate::route::RoutePayload::new(serde_json::Value::Null),
        )
        .await;
        assert!(
            matches!(&eval.decision, Decision::Deny { rule_source, .. } if rule_source == "elicitation.approver_mismatch"),
            "{:?}",
            eval.decision
        );

        // The channel validates the presented id but names no approver.
        let elicitor = Arc::new(StoredApproverElicitor {
            asked: std::sync::Mutex::new(None),
        });
        let invoker: Arc<dyn crate::step::ElicitationInvoker> = elicitor;
        let mut bag = AttributeBag::new();
        bag.set("elicitation.id", "elic-1");
        let eval = run_elicit(elicit_effect(None, Some("continue")), &invoker, &mut bag).await;
        assert!(
            matches!(&eval.decision, Decision::Deny { rule_source, .. } if rule_source == "elicitation.approver_mismatch"),
            "{:?}",
            eval.decision
        );
    }

    #[tokio::test]
    async fn elicit_denied_halts_regardless_of_on_error() {
        // A genuine human "no" halts even with on_error=continue — on_error
        // governs failures, not a valid denial.
        let denier: Arc<dyn crate::step::ElicitationInvoker> = Arc::new(DenyingElicitor);
        let mut bag = AttributeBag::new();
        let eval = run_elicit(elicit_effect(None, Some("continue")), &denier, &mut bag).await;
        match eval.decision {
            Decision::Deny { reason, .. } => {
                assert!(
                    reason
                        .as_deref()
                        .unwrap_or("")
                        .contains("denied by approver")
                );
            },
            d => panic!("expected denial Deny, got {d:?}"),
        }
        assert_eq!(bag.get_string("elicitation.outcome"), Some("denied"));
    }

    #[tokio::test]
    async fn elicit_pending_suspends_not_denies() {
        // Unresolved elicitation → the phase suspends: decision stays Allow
        // and a pending bundle is carried out (the host emits -32120). This
        // is the key difference from the fail-closed placeholder.
        let pending: Arc<dyn crate::step::ElicitationInvoker> = Arc::new(StillPendingElicitor);
        let mut bag = AttributeBag::new();
        let eval = run_elicit(elicit_effect(None, None), &pending, &mut bag).await;

        assert_eq!(eval.decision, Decision::Allow, "pending is not a deny");
        let bundle = eval.pending.expect("pending bundle carried out");
        assert_eq!(bundle.id, "pending-1");
        assert_eq!(bundle.plugin_name, "manager-approver");
        assert_eq!(bundle.approver.as_deref(), Some("manager@corp.com"));
        assert_eq!(bundle.intent_id.as_deref(), Some("intent-xyz"));
        assert_eq!(bundle.channel.as_deref(), Some("ciba"));
        assert_eq!(bundle.expires_at.as_deref(), Some("2026-12-31T00:00:00Z"));
        assert_eq!(bundle.source, "route.test.policy[0]");
        // Bag reflects the in-flight state for audit.
        assert_eq!(bag.get_string("elicitation.status"), Some("pending"));
    }

    #[tokio::test]
    async fn elicit_pending_even_with_on_error_continue() {
        // on_error governs *failures*; a genuine pending is not a failure,
        // so on_error=continue must NOT collapse it into a plain allow —
        // the bundle still surfaces so the host suspends.
        let pending: Arc<dyn crate::step::ElicitationInvoker> = Arc::new(StillPendingElicitor);
        let mut bag = AttributeBag::new();
        let eval = run_elicit(elicit_effect(None, Some("continue")), &pending, &mut bag).await;
        assert_eq!(eval.decision, Decision::Allow);
        assert!(
            eval.pending.is_some(),
            "pending must survive on_error=continue"
        );
    }

    /// Config-load rejects these, so only a policy built in code gets here. The
    /// unanswered approval must not read as a branch that let the call go on.
    #[tokio::test]
    async fn an_approval_left_waiting_inside_parallel_denies() {
        let pending: Arc<dyn crate::step::ElicitationInvoker> = Arc::new(StillPendingElicitor);
        let approval = elicit_effect(None, Some("continue"));
        for branch in [
            approval.clone(),
            Effect::Sequential(vec![Effect::Allow, approval.clone()]),
            Effect::Parallel(vec![approval]),
        ] {
            let block = Effect::Parallel(vec![Effect::Allow, branch]);
            let eval = run_elicit(block, &pending, &mut AttributeBag::new()).await;
            match eval.decision {
                Decision::Deny {
                    reason: Some(reason),
                    ..
                } => assert!(reason.contains("manager-approver"), "{reason}"),
                other => panic!("an unanswered approval must deny, got {other:?}"),
            }
            assert!(eval.pending.is_none(), "a denied request is not waiting");
        }
    }

    #[tokio::test]
    async fn elicit_pending_short_circuits_later_effects() {
        // A pending elicitation suspends the phase: effects after it in the
        // list do not run this pass. A trailing `deny` proves it — if the
        // phase kept walking, the decision would be Deny, not Allow+pending.
        let pending: Arc<dyn crate::step::ElicitationInvoker> = Arc::new(StillPendingElicitor);
        let mut bag = AttributeBag::new();
        bag.set("user.manager", "manager@corp.com");
        let effects = vec![elicit_effect(None, None), deny("should not run")];
        let eval = evaluate_effects(
            &effects,
            &mut bag,
            &(Arc::new(FakePdp {
                decision: Decision::Allow,
            }) as Arc<dyn PdpResolver>),
            &null_plugins(),
            &noop_delegations(),
            &pending,
            crate::step::DispatchPhase::Pre,
            &mut crate::route::RoutePayload::new(serde_json::Value::Null),
        )
        .await;
        assert_eq!(eval.decision, Decision::Allow, "trailing deny must not run");
        assert!(eval.pending.is_some());
    }

    #[tokio::test]
    async fn elicit_unresolved_from_attribute_fails_closed() {
        // `from` is an attribute reference (`user.manager`) that isn't in
        // the bag. It must fail closed BEFORE dispatch — never send the
        // literal `"user.manager"` to the channel as a bogus login_hint.
        let mut bag = AttributeBag::new(); // note: no user.manager seeded
        let eval = evaluate_effects(
            &[elicit_effect(None, None)],
            &mut bag,
            &(Arc::new(FakePdp {
                decision: Decision::Allow,
            }) as Arc<dyn PdpResolver>),
            &null_plugins(),
            &noop_delegations(),
            &auto_elicitations(),
            crate::step::DispatchPhase::Pre,
            &mut crate::route::RoutePayload::new(serde_json::Value::Null),
        )
        .await;
        match eval.decision {
            Decision::Deny { reason, .. } => {
                let r = reason.as_deref().unwrap_or("");
                assert!(r.contains("did not resolve"), "got: {r}");
                assert!(r.contains("user.manager"), "got: {r}");
            },
            d => panic!("expected fail-closed Deny on unresolved `from`, got {d:?}"),
        }
        // Nothing was dispatched, so no elicitation id was recorded.
        assert!(bag.get_string("elicitation.id").is_none());
    }

    #[tokio::test]
    async fn elicit_unresolved_from_attribute_denies_despite_on_error_continue() {
        // No `user.manager` in the bag, so `from` does not resolve. That is
        // not a channel failure, so `on_error: continue` must not skip it.
        let mut bag = AttributeBag::new();
        let eval = evaluate_effects(
            &[elicit_effect(None, Some("continue"))],
            &mut bag,
            &(Arc::new(FakePdp {
                decision: Decision::Allow,
            }) as Arc<dyn PdpResolver>),
            &null_plugins(),
            &noop_delegations(),
            &auto_elicitations(),
            crate::step::DispatchPhase::Pre,
            &mut crate::route::RoutePayload::new(serde_json::Value::Null),
        )
        .await;
        assert!(
            matches!(&eval.decision, Decision::Deny { rule_source, .. } if rule_source == "elicitation.approver_mismatch"),
            "{:?}",
            eval.decision
        );
        assert!(bag.get_string("elicitation.id").is_none());
    }

    #[tokio::test]
    async fn elicit_literal_from_passes_through_unresolved() {
        // A `from` that is a literal identity (an email — not an attribute
        // reference) is used verbatim even when it isn't a bag key.
        let mut bag = AttributeBag::new();
        let effect = Effect::Elicit(crate::step::ElicitStep {
            from: "alice@corp.com".into(),
            ..match elicit_effect(None, None) {
                Effect::Elicit(e) => e,
                _ => unreachable!(),
            }
        });
        let eval = evaluate_effects(
            &[effect],
            &mut bag,
            &(Arc::new(FakePdp {
                decision: Decision::Allow,
            }) as Arc<dyn PdpResolver>),
            &null_plugins(),
            &noop_delegations(),
            &auto_elicitations(),
            crate::step::DispatchPhase::Pre,
            &mut crate::route::RoutePayload::new(serde_json::Value::Null),
        )
        .await;
        assert_eq!(eval.decision, Decision::Allow);
        // The literal identity flowed through as the resolved approver.
        assert_eq!(
            bag.get_string("elicitation.approver"),
            Some("alice@corp.com")
        );
    }

    #[test]
    fn looks_like_attribute_ref_classification() {
        // Attribute references: dotted identifier paths.
        assert!(looks_like_attribute_ref("user.manager"));
        assert!(looks_like_attribute_ref("claim.manager"));
        assert!(looks_like_attribute_ref("user.sub"));
        // Literals: emails, display names, bare tokens.
        assert!(!looks_like_attribute_ref("alice@corp.com"));
        assert!(!looks_like_attribute_ref("Alice Smith"));
        assert!(!looks_like_attribute_ref("alice"));
        assert!(!looks_like_attribute_ref(""));
    }

    // ---- pipeline stages against the wrong input type ---------------------
    //
    // Four stages require a particular JSON type and deny when the value is
    // something else. Every pipeline test feeds a well-typed value, so all four
    // guards were dark. They matter because the alternative to denying is
    // passing the value through unchecked: a `mask(4)` that silently skipped a
    // non-string would forward the very field the operator was masking.

    /// A stage guard has to deny, and the reason has to name the type it got, or
    /// an operator cannot tell a wrongly-typed field from a failing bound.
    async fn deny_reason_for(stage: Stage, value: serde_json::Value) -> String {
        let bag = AttributeBag::new();
        let p = make_pipeline(vec![stage]);
        match run_pipeline(&p, &value, &bag).await {
            FieldOutcome::Deny { reason, .. } => reason,
            other => panic!("expected a Deny for a wrongly-typed value, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn len_denies_a_non_string_and_names_the_type_it_got() {
        let reason = deny_reason_for(
            Stage::Length {
                min: Some(1),
                max: Some(5),
            },
            json!(42),
        )
        .await;
        assert!(reason.contains("len("), "{reason}");
        assert!(
            reason.contains("int"),
            "the reason must name the offending type: {reason}"
        );
    }

    #[tokio::test]
    async fn range_denies_a_non_integer_and_names_the_type_it_got() {
        let reason = deny_reason_for(
            Stage::Range {
                min: Some(0),
                max: Some(10),
            },
            json!("not a number"),
        )
        .await;
        assert!(
            reason.contains("string"),
            "the reason must name the offending type: {reason}"
        );
    }

    #[tokio::test]
    async fn enum_denies_a_non_string_and_names_the_type_it_got() {
        let reason = deny_reason_for(
            Stage::Enum {
                values: vec!["a".to_owned(), "b".to_owned()],
            },
            json!(true),
        )
        .await;
        assert!(
            reason.contains("bool"),
            "the reason must name the offending type: {reason}"
        );
    }

    /// The most consequential of the four. A mask that skipped a non-string
    /// would forward the field it was configured to hide.
    #[tokio::test]
    async fn mask_denies_a_non_string_rather_than_passing_it_through() {
        let reason = deny_reason_for(Stage::Mask { keep_last: 4 }, json!(123_456_789)).await;
        assert!(
            reason.contains("int"),
            "the reason must name the offending type: {reason}"
        );
    }

    // ---- the pure classification helpers ----------------------------------

    /// `value_kind` is the string every one of those denials embeds, so a wrong
    /// answer here mislabels the diagnosis rather than changing the decision.
    #[test]
    fn value_kind_names_each_json_shape() {
        assert_eq!(value_kind(&json!(null)), "null");
        assert_eq!(value_kind(&json!(true)), "bool");
        assert_eq!(value_kind(&json!(7)), "int");
        assert_eq!(value_kind(&json!(1.5)), "float");
        assert_eq!(value_kind(&json!("s")), "string");
        assert_eq!(value_kind(&json!([1])), "array");
        assert_eq!(value_kind(&json!({"a": 1})), "object");
    }

    /// `type_check` decides whether a `type(...)` stage passes. Both directions
    /// per variant, since a check that always answered true would let every
    /// wrongly-typed field through.
    #[test]
    fn type_check_accepts_only_its_own_shape() {
        assert!(type_check(&TypeCheck::Str, &json!("s")));
        assert!(!type_check(&TypeCheck::Str, &json!(1)));

        assert!(type_check(&TypeCheck::Int, &json!(1)));
        assert!(!type_check(&TypeCheck::Int, &json!("1")));
        assert!(
            !type_check(&TypeCheck::Int, &json!(1.5)),
            "a float is not an int"
        );

        assert!(type_check(&TypeCheck::Bool, &json!(false)));
        assert!(!type_check(&TypeCheck::Bool, &json!(0)));

        // Float accepts an integer too: JSON has one number type and an
        // operator writing `type(float)` means "numeric".
        assert!(type_check(&TypeCheck::Float, &json!(1.5)));
        assert!(type_check(&TypeCheck::Float, &json!(2)));
        assert!(!type_check(&TypeCheck::Float, &json!("2")));
    }

    /// The three shape checks are deliberately cheap rather than
    /// specification-complete. These pin what they do accept and reject so the
    /// looseness is a recorded decision rather than a surprise.
    #[test]
    fn the_shape_checks_are_permissive_but_not_vacuous() {
        assert!(type_check(&TypeCheck::Email, &json!("a@b.com")));
        assert!(!type_check(&TypeCheck::Email, &json!("no-at-sign")));
        assert!(
            !type_check(&TypeCheck::Email, &json!("missing-dot@example")),
            "the check requires both an @ and a dot"
        );
        assert!(!type_check(&TypeCheck::Email, &json!(42)));

        assert!(type_check(&TypeCheck::Url, &json!("https://example.com")));
        assert!(type_check(&TypeCheck::Url, &json!("http://example.com")));
        assert!(
            !type_check(&TypeCheck::Url, &json!("ftp://example.com")),
            "only http and https are recognized"
        );

        assert!(type_check(
            &TypeCheck::Uuid,
            &json!("123e4567-e89b-12d3-a456-426614174000")
        ));
        assert!(!type_check(&TypeCheck::Uuid, &json!("not-a-uuid")));
        assert!(!type_check(&TypeCheck::Uuid, &json!(42)));
    }

    /// Two conditions with no answer, joined in every way that is at most two
    /// levels deep with conditions that hold, do not hold, and always hold.
    #[test]
    fn an_answer_does_not_depend_on_a_condition_without_one() {
        const UNANSWERABLE: [&str; 2] = ["x", "y"];
        let unanswerable = |key: &str| {
            Expression::Condition(Condition::Comparison {
                key: key.to_owned(),
                op: CompareOp::Gt,
                value: Literal::Int(5),
            })
        };
        let is_true = |key: &str| {
            Expression::Condition(Condition::IsTrue {
                key: key.to_owned(),
            })
        };
        let mut bag = AttributeBag::new();
        bag.set("holds", true);
        for key in UNANSWERABLE {
            bag.set(key, "many".to_owned());
        }

        /// What `expr` says if `x` and `y` were answered as in `guess`.
        fn says(expr: &Expression, guess: [bool; 2]) -> bool {
            match expr {
                Expression::Condition(Condition::Comparison { key, .. }) => {
                    guess[usize::from(key == UNANSWERABLE[1])]
                },
                Expression::Condition(Condition::IsTrue { key }) => key == "holds",
                Expression::Condition(_) => unreachable!("not generated"),
                Expression::And(parts) => parts.iter().all(|part| says(part, guess)),
                Expression::Or(parts) => parts.iter().any(|part| says(part, guess)),
                Expression::Not(inner) => !says(inner, guess),
                Expression::Always => true,
            }
        }
        fn is_answerable(expr: &Expression) -> bool {
            match expr {
                Expression::Condition(condition) => {
                    !matches!(condition, Condition::Comparison { .. })
                },
                Expression::And(parts) | Expression::Or(parts) => parts.iter().all(is_answerable),
                Expression::Not(inner) => is_answerable(inner),
                Expression::Always => true,
            }
        }
        let joined = |parts: &[Expression]| -> Vec<Expression> {
            let mut all = vec![Expression::And(vec![]), Expression::Or(vec![])];
            for one in parts {
                all.push(Expression::Not(Box::new(one.clone())));
                for two in parts {
                    all.push(Expression::And(vec![one.clone(), two.clone()]));
                    all.push(Expression::Or(vec![one.clone(), two.clone()]));
                }
            }
            all
        };

        let mut exprs = vec![
            Expression::Always,
            is_true("holds"),
            is_true("missing"),
            unanswerable(UNANSWERABLE[0]),
            unanswerable(UNANSWERABLE[1]),
        ];
        exprs.extend(joined(&exprs));
        exprs.extend(joined(&exprs));

        let guesses = [[false, false], [false, true], [true, false], [true, true]];
        let (mut settled, mut unsettled) = (0, 0);
        for expr in &exprs {
            let strict = evaluate_condition(expr, &bag);
            assert_eq!(strict.is_ok(), is_answerable(expr), "{expr:?}");
            if let Ok(answer) = super::eval_expression(expr, &bag) {
                for guess in guesses {
                    assert_eq!(says(expr, guess), answer, "{expr:?} with {guess:?}");
                }
                assert!(strict.is_err() || strict == Ok(answer), "{expr:?}");
                settled += usize::from(strict.is_err());
            } else {
                assert!(strict.is_err(), "{expr:?}");
                unsettled += 1;
            }
        }
        assert!(settled > 100 && unsettled > 100, "{settled}, {unsettled}");
    }
}
