// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! What the proofs about policy layers take on trust.

use vstd::prelude::*;

use crate::pipeline::{FieldRule, Pipeline};
use crate::plugin_decl::PluginOverride;
use crate::rules::{CompiledRoute, DenyResponse, Effect};

verus! {

#[verifier::external_type_specification]
#[verifier::external_body]
pub struct ExDenyResponse(DenyResponse);

#[verifier::external_type_specification]
#[verifier::external_body]
pub struct ExEffect(Effect);

#[verifier::external_type_specification]
#[verifier::external_body]
pub struct ExPipeline(Pipeline);

#[verifier::external_type_specification]
#[verifier::external_body]
pub struct ExPluginOverride(PluginOverride);

#[verifier::external_type_specification]
pub struct ExCompiledRoute(CompiledRoute);

#[verifier::external_type_specification]
pub struct ExFieldRule(FieldRule);

} // verus!
