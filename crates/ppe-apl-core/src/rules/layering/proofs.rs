// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! What it means to stack one policy layer on another.

use vstd::prelude::*;

use crate::pipeline::FieldRule;

verus! {

/// Whether the newer layer has a rule for the same field.
pub open spec fn is_redefined(rule: FieldRule, newer: Seq<FieldRule>) -> bool {
    exists|i: int| 0 <= i < newer.len() && (#[trigger] newer[i]).field@ == rule.field@
}

/// The older rules that the newer layer leaves alone, then the newer ones.
pub open spec fn layered(older: Seq<FieldRule>, newer: Seq<FieldRule>) -> Seq<FieldRule> {
    older.filter(|rule: FieldRule| !is_redefined(rule, newer)) + newer
}

} // verus!
