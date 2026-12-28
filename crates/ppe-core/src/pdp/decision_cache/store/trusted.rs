// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! What the proofs about cached decisions take on trust.

use std::collections::HashMap;
use std::time::Instant;

use praxis_policy_apl_core::step::PdpDecision;
use vstd::laws_eq::obeys_concrete_eq;
use vstd::prelude::*;
use vstd::std_specs::hash::{hash_map_wf, obeys_key_model};

use super::super::key::CacheKey;
use super::Slot;

verus! {

/// Equal keys hash alike, and a clone equals its original.
pub(super) axiom fn a_cache_key_is_a_lawful_key()
    ensures
        obeys_key_model::<CacheKey>(),
        obeys_concrete_eq::<CacheKey>(),
;

/// A map files each entry where the hash of its key says. Only a key that changes
/// when it is cloned or used could break this, and a cache key does not.
pub(super) axiom fn a_map_of_cache_keys_is_well_formed(map: &HashMap<CacheKey, Slot>)
    ensures
        hash_map_wf(map),
;

/// A cloned decision equals its original.
pub assume_specification[ <PdpDecision as Clone>::clone ](value: &PdpDecision) -> (out: PdpDecision)
    ensures
        out == *value,
;

#[verifier::external_body]
#[verifier::external_type_specification]
pub struct ExPdpDecision(PdpDecision);

#[verifier::external_body]
#[verifier::external_type_specification]
pub struct ExInstant(Instant);

} // verus!
