// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! What the proofs about used proofs of possession take on trust.

use std::collections::HashMap;

use praxis_policy_core::extensions::KeyBinding;
use vstd::laws_eq::obeys_concrete_eq;
use vstd::prelude::*;
use vstd::std_specs::hash::{hash_map_wf, obeys_key_model};

use super::ProofId;

verus! {

/// Equal IDs hash alike, and a clone equals its original.
pub(super) axiom fn a_proof_id_is_a_lawful_key()
    ensures
        obeys_key_model::<ProofId>(),
        obeys_concrete_eq::<ProofId>(),
;

/// A map files each entry where the hash of its key says. Only a key that changes
/// when it is cloned or used could break this, and a proof's ID does not.
pub(super) axiom fn a_map_of_proof_ids_is_well_formed(map: &HashMap<ProofId, i64>)
    ensures
        hash_map_wf(map),
;

#[verifier::external_body]
#[verifier::external_type_specification]
pub struct ExKeyBinding(KeyBinding);

} // verus!
