// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! What the proofs about the choice of a route take on trust.

use vstd::prelude::*;

use crate::config::{MatchedRoute, RouteEntry, RouteQuery};

verus! {

#[verifier::external_type_specification]
#[verifier::external_body]
pub struct ExRouteEntry(RouteEntry);

#[verifier::external_type_specification]
#[verifier::external_body]
pub struct ExRouteQuery<'a>(RouteQuery<'a>);

#[verifier::external_type_specification]
pub struct ExMatchedRoute<'a>(MatchedRoute<'a>);

} // verus!
