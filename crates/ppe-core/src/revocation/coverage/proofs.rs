// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! What it means for an answer to cover a request's identities.

use std::collections::BTreeSet;

use vstd::prelude::*;
use vstd::std_specs::btree::{btree_set_inv, btree_set_wf};

use super::super::payload::IdentitySlot;
use super::Ruling;
use super::trusted::{a_set_of_slots_is_well_formed, slots_are_ordered};
use crate::extensions::security::SecurityExtension;

verus! {

/// Whether the request carries an identity in `slot`.
pub(crate) open spec fn carries(security: Option<&SecurityExtension>, slot: IdentitySlot) -> bool {
    security is Some && match slot {
        IdentitySlot::Subject => (security->0).subject is Some,
        IdentitySlot::Client => (security->0).client is Some,
        IdentitySlot::CallerWorkload => (security->0).caller_workload is Some,
    }
}

/// Every identity that was asked about was vouched for.
pub(crate) open spec fn covers(vouched: Set<IdentitySlot>, asked: Set<IdentitySlot>) -> bool {
    forall|slot: IdentitySlot| #[trigger] asked.contains(slot) ==> vouched.contains(slot)
}

/// Whether `ruling` refuses the request because of `slot`.
pub(in crate::revocation) open spec fn refuses_for(ruling: Ruling, slot: IdentitySlot) -> bool {
    match ruling {
        Ruling::Unvouched(slots) => slots@.contains(slot),
        _ => false,
    }
}

/// `vstd` describes a set only if this holds.
pub(crate) broadcast proof fn slots_form_a_set(slots: &BTreeSet<IdentitySlot>)
    ensures
        #![trigger btree_set_wf(slots)]
        #![trigger btree_set_inv(slots)]
        #![trigger slots@]
        btree_set_inv(slots),
{
    slots_are_ordered();
    a_set_of_slots_is_well_formed(slots);
    reveal(vstd::laws_cmp::obeys_cmp_concrete_eq);
}

} // verus!
