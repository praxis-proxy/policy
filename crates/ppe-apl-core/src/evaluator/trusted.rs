// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! What the proofs about conditions take on trust.

use vstd::prelude::*;

use super::proofs::answer;
use super::{Unorderable, eval_condition};
use crate::attributes::AttributeBag;
use crate::rules::{Condition, Expression};

verus! {

#[verifier::external_type_specification]
#[verifier::external_body]
pub struct ExAttributeBag(AttributeBag);

#[verifier::external_type_specification]
#[verifier::external_body]
pub struct ExCondition(Condition);

#[verifier::external_type_specification]
pub struct ExExpression(Expression);

/// A condition says the same about the same attributes every time.
pub(super) assume_specification[ eval_condition ](condition: &Condition, bag: &AttributeBag) -> (result: Result<
    bool,
    Unorderable,
>)
    ensures
        result is Ok ==> answer(*condition, *bag) == Some(result->Ok_0),
        result is Err ==> answer(*condition, *bag) is None,
;

} // verus!
