// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! What the proofs about revocation coverage take on trust.

use std::collections::BTreeSet;

use vstd::laws_cmp::{obeys_cmp, obeys_cmp_concrete_eq};
use vstd::prelude::*;
use vstd::std_specs::btree::btree_set_wf;

use super::super::payload::IdentitySlot;

verus! {

/// The derived order of the slots is a total order, and only a slot itself
/// compares equal to it.
pub(super) axiom fn slots_are_ordered()
    ensures
        obeys_cmp::<IdentitySlot>(),
        obeys_cmp_concrete_eq::<IdentitySlot>(),
;

/// A set keeps its elements in their order. Only an element that changes while
/// it is in the set could break this, and a slot does not.
pub(super) axiom fn a_set_of_slots_is_well_formed(slots: &BTreeSet<IdentitySlot>)
    ensures
        btree_set_wf(slots),
;

} // verus!
