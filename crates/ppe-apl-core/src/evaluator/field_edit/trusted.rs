// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Types that the proofs about field rules name.

use serde_json::Value;
use vstd::prelude::*;

use super::super::FieldOutcome;
use crate::pipeline::{ScanKind, Stage, TaintScope, TypeCheck};

verus! {

#[verifier::external_type_specification]
#[verifier::external_body]
pub struct ExValue(Value);

#[verifier::external_type_specification]
pub struct ExFieldOutcome(FieldOutcome);

#[verifier::external_type_specification]
pub struct ExScanKind(ScanKind);

#[verifier::external_type_specification]
pub struct ExStage(Stage);

#[verifier::external_type_specification]
pub struct ExTaintScope(TaintScope);

#[verifier::external_type_specification]
pub struct ExTypeCheck(TypeCheck);

} // verus!
