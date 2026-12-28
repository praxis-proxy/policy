// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! What the proofs about stored answers take on trust.

use std::collections::HashMap;

use vstd::laws_eq::obeys_concrete_eq;
use vstd::prelude::*;
use vstd::std_specs::hash::{hash_map_wf, obeys_key_model};

use super::{Digest, Entry};

verus! {

/// Equal digests hash alike, and a clone equals its original.
pub(super) axiom fn a_digest_is_a_lawful_key()
    ensures
        obeys_key_model::<Digest>(),
        obeys_concrete_eq::<Digest>(),
;

/// A map files each entry where the hash of its key says. Only a key that changes
/// when it is cloned or used could break this, and a digest does not.
pub(super) axiom fn a_map_of_digests_is_well_formed<A>(map: &HashMap<Digest, Entry<A>>)
    ensures
        hash_map_wf(map),
;

} // verus!
