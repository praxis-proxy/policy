// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Vocabulary for the proofs about conditions.

use vstd::prelude::*;

use crate::attributes::AttributeBag;
use crate::rules::{Condition, Expression};

verus! {

/// What a single condition says about these attributes. `None` if it compares
/// something that has no order.
pub uninterp spec fn answer(condition: Condition, bag: AttributeBag) -> Option<bool>;

/// Whether an expression holds, when `guess` answers for every condition that
/// has no answer of its own.
pub open spec fn holds_given(expr: Expression, bag: AttributeBag, guess: spec_fn(Condition) -> bool) -> bool
    decreases expr,
{
    match expr {
        Expression::Condition(condition) => match answer(condition, bag) {
            Some(says) => says,
            None => guess(condition),
        },
        Expression::And(parts) => forall|i: int| 0 <= i < parts@.len() ==> holds_given(#[trigger] parts@[i], bag, guess),
        Expression::Or(parts) => exists|i: int| 0 <= i < parts@.len() && holds_given(#[trigger] parts@[i], bag, guess),
        Expression::Not(inner) => !holds_given(*inner, bag, guess),
        Expression::Always => true,
    }
}

/// The expression is these parts, joined by `&`.
pub open spec fn is_all_of(expr: Expression, parts: Seq<Expression>) -> bool {
    match expr {
        Expression::And(own) => own@ == parts,
        _ => false,
    }
}

/// The expression is these parts, joined by `|`.
pub open spec fn is_any_of(expr: Expression, parts: Seq<Expression>) -> bool {
    match expr {
        Expression::Or(own) => own@ == parts,
        _ => false,
    }
}

/// The expression holds, or does not, whatever is guessed.
pub open spec fn is_settled(expr: Expression, bag: AttributeBag, says: bool) -> bool {
    forall|guess: spec_fn(Condition) -> bool| #[trigger] holds_given(expr, bag, guess) == says
}

/// Every condition in the expression has an answer.
pub open spec fn is_answerable(expr: Expression, bag: AttributeBag) -> bool
    decreases expr,
{
    match expr {
        Expression::Condition(condition) => answer(condition, bag) is Some,
        Expression::And(parts) => forall|i: int| 0 <= i < parts@.len() ==> is_answerable(#[trigger] parts@[i], bag),
        Expression::Or(parts) => forall|i: int| 0 <= i < parts@.len() ==> is_answerable(#[trigger] parts@[i], bag),
        Expression::Not(inner) => is_answerable(*inner, bag),
        Expression::Always => true,
    }
}

/// One step of [`holds_given`], in terms that the solver can match.
pub broadcast proof fn holds_given_by_its_parts(expr: Expression, bag: AttributeBag, guess: spec_fn(Condition) -> bool)
    ensures
        #[trigger] holds_given(expr, bag, guess) == match expr {
            Expression::Condition(condition) => match answer(condition, bag) {
                Some(says) => says,
                None => guess(condition),
            },
            Expression::And(parts) => forall|i: int|
                0 <= i < parts@.len() ==> holds_given(#[trigger] parts@[i], bag, guess),
            Expression::Or(parts) => exists|i: int|
                0 <= i < parts@.len() && holds_given(#[trigger] parts@[i], bag, guess),
            Expression::Not(inner) => !holds_given(*inner, bag, guess),
            Expression::Always => true,
        },
{
}

/// One step of [`is_answerable`], in terms that the solver can match.
pub broadcast proof fn is_answerable_by_its_parts(expr: Expression, bag: AttributeBag)
    ensures
        #[trigger] is_answerable(expr, bag) == match expr {
            Expression::Condition(condition) => answer(condition, bag) is Some,
            Expression::And(parts) => forall|i: int|
                0 <= i < parts@.len() ==> is_answerable(#[trigger] parts@[i], bag),
            Expression::Or(parts) => forall|i: int|
                0 <= i < parts@.len() ==> is_answerable(#[trigger] parts@[i], bag),
            Expression::Not(inner) => is_answerable(*inner, bag),
            Expression::Always => true,
        },
{
}

} // verus!
