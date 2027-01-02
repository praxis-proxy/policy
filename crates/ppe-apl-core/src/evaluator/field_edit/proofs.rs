// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! What a stage of a field rule may leave in the field.

use serde_json::Value;
use vstd::prelude::*;

use super::super::proofs::{holds_given, is_answerable};
use crate::attributes::AttributeBag;
use crate::pipeline::{ScanKind, Stage};
use crate::rules::{Condition, Expression};

verus! {

/// The text that a value holds, if it is a string.
pub uninterp spec fn text_of(value: Value) -> Option<Seq<char>>;

/// The digest that stands for a value.
pub uninterp spec fn digest_of(value: Value) -> Seq<char>;

/// `original` with every character but the last `keep` replaced by `*`.
pub open spec fn masked(original: Seq<char>, keep: nat) -> Seq<char> {
    Seq::new(
        original.len(),
        |i: int| if i + keep < original.len() { '*' } else { original[i] },
    )
}

/// Whether this is what the condition says about these attributes, whatever is
/// guessed for a part without an answer.
pub open spec fn says(condition: Expression, bag: AttributeBag, result: Result<bool, String>) -> bool {
    match result {
        Ok(holds) => forall|guess: spec_fn(Condition) -> bool| holds == #[trigger] holds_given(condition, bag, guess),
        Err(_) => !is_answerable(condition, bag),
    }
}

/// Whether the stage has to put something else in the place of the value.
pub open spec fn hides(stage: Stage, bag: AttributeBag) -> bool {
    match stage {
        Stage::Mask { .. } | Stage::Hash => true,
        Stage::Redact { condition: None } => true,
        Stage::Redact { condition: Some(condition) } => forall|guess: spec_fn(Condition) -> bool|
            #[trigger] holds_given(condition, bag, guess),
        Stage::Scan { kind } => kind is PiiRedact,
        _ => false,
    }
}

/// Whether the attributes settle the condition of the stage, if it has one.
pub open spec fn is_decided(stage: Stage, bag: AttributeBag) -> bool {
    match stage {
        Stage::Redact { condition: Some(condition) } => says(condition, bag, Ok(true)) || says(
            condition,
            bag,
            Ok(false),
        ),
        _ => true,
    }
}

/// Whether a stage that lets the rule go on may turn `before` into `after`.
pub open spec fn leaves(stage: Stage, bag: AttributeBag, before: Value, after: Value) -> bool {
    match stage {
        Stage::Mask { keep_last } => text_of(before) is Some
            && text_of(after) == Some(masked(text_of(before)->0, keep_last as nat)),
        Stage::Hash => text_of(after) == Some(digest_of(before)),
        Stage::Redact { .. } | Stage::Scan { .. } => if hides(stage, bag) {
            text_of(after) == Some("[REDACTED]"@)
        } else {
            after == before
        },
        _ => after == before,
    }
}

/// Whether each of these stages may turn one of the values into the next.
pub open spec fn are_the_steps(values: Seq<Value>, stages: Seq<Stage>, bag: AttributeBag) -> bool {
    &&& values.len() == stages.len() + 1
    &&& forall|i: int| 0 <= i < stages.len() ==> leaves(stages[i], bag, #[trigger] values[i], values[i + 1])
}

/// Whether these stages, one after the other, may turn `before` into `after`.
pub open spec fn leave_in_turn(stages: Seq<Stage>, bag: AttributeBag, before: Value, after: Value) -> bool {
    exists|values: Seq<Value>| #[trigger]
        are_the_steps(values, stages, bag) && values.first() == before && values.last() == after
}

/// A `redact` whose condition does not hold leaves the value.
pub proof fn a_condition_that_fails_hides_nothing(condition: Expression, bag: AttributeBag)
    requires
        says(condition, bag, Ok(false)),
    ensures
        !hides(Stage::Redact { condition: Some(condition) }, bag),
{
    let guess = |part: Condition| true;
    assert(!holds_given(condition, bag, guess));
}

} // verus!
