// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Which identities a revocation check asks about, and whether the answer
//! covers them all. Verus proves both.

#[cfg(verus)]
mod proofs;
#[cfg(verus)]
mod trusted;

use std::collections::BTreeSet;

#[cfg(verus)]
use vstd::prelude::*;

use super::payload::IdentitySlot;
use crate::extensions::security::SecurityExtension;
#[cfg(verus)]
use proofs::*;

#[cfg(verus)]
verus! {

broadcast use {vstd::std_specs::btree::group_btree_axioms, proofs::slots_form_a_set};

} // verus!

/// What the checkers' answer means for the request.
#[derive(Debug, PartialEq, Eq)]
#[cfg_attr(verus, verus_verify(external_derive))]
pub(super) enum Ruling {
    /// It goes on.
    Pass,
    /// The engine or a checker refused it.
    Refused,
    /// No checker vouched for these identities, so it is refused.
    Unvouched(BTreeSet<IdentitySlot>),
}

/// The slots `security` has populated.
#[cfg_attr(verus, verus_spec(result =>
    ensures
        forall|slot: IdentitySlot| #[trigger] result@.contains(slot) <==> carries(security, slot),
))]
pub(super) fn populated(security: Option<&SecurityExtension>) -> BTreeSet<IdentitySlot> {
    #[cfg(verus)]
    proof! { trusted::slots_are_ordered(); }
    let mut slots = BTreeSet::new();
    if let Some(security) = security {
        if security.subject.is_some() {
            slots.insert(IdentitySlot::Subject);
        }
        if security.client.is_some() {
            slots.insert(IdentitySlot::Client);
        }
        if security.caller_workload.is_some() {
            slots.insert(IdentitySlot::CallerWorkload);
        }
    }
    slots
}

/// Rule on the answer to a check of the `asked` slots.
///
/// With no checker run and nothing refused, the route runs none: the engine
/// refuses a route whose checker is missing, disabled or skipped.
#[cfg_attr(verus, verus_spec(result =>
    ensures
        result is Pass ==> !denied,
        result is Pass && checker_ran ==> covers(vouched@, asked@),
        result is Refused ==> denied,
        result is Unvouched ==> checker_ran && !covers(vouched@, asked@),
        result is Unvouched ==> forall|slot: IdentitySlot| #[trigger] refuses_for(result, slot)
            <==> asked@.contains(slot) && !vouched@.contains(slot),
))]
pub(super) fn rule(
    asked: &BTreeSet<IdentitySlot>,
    vouched: &BTreeSet<IdentitySlot>,
    checker_ran: bool,
    denied: bool,
) -> Ruling {
    if denied {
        return Ruling::Refused;
    }
    if !checker_ran {
        return Ruling::Pass;
    }
    #[cfg(verus)]
    proof! { trusted::slots_are_ordered(); }
    let mut unvouched = BTreeSet::new();
    if asked.contains(&IdentitySlot::Subject) && !vouched.contains(&IdentitySlot::Subject) {
        unvouched.insert(IdentitySlot::Subject);
    }
    if asked.contains(&IdentitySlot::Client) && !vouched.contains(&IdentitySlot::Client) {
        unvouched.insert(IdentitySlot::Client);
    }
    if asked.contains(&IdentitySlot::CallerWorkload)
        && !vouched.contains(&IdentitySlot::CallerWorkload)
    {
        unvouched.insert(IdentitySlot::CallerWorkload);
    }
    if unvouched.is_empty() {
        Ruling::Pass
    } else {
        Ruling::Unvouched(unvouched)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::extensions::security::{ClientExtension, SubjectExtension, WorkloadIdentity};

    const ALL: [IdentitySlot; 3] = [
        IdentitySlot::Subject,
        IdentitySlot::Client,
        IdentitySlot::CallerWorkload,
    ];

    /// Every set of slots.
    fn every_set() -> impl Iterator<Item = BTreeSet<IdentitySlot>> {
        (0..8_u8).map(|bits| {
            (0..)
                .zip(ALL)
                .filter(|(place, _)| bits & (1 << place) != 0)
                .map(|(_, slot)| slot)
                .collect()
        })
    }

    #[test]
    fn the_slots_are_those_the_request_fills() {
        for filled in every_set() {
            let has = |slot| filled.contains(&slot);
            let security = SecurityExtension {
                subject: has(IdentitySlot::Subject).then(SubjectExtension::default),
                client: has(IdentitySlot::Client).then(ClientExtension::default),
                caller_workload: has(IdentitySlot::CallerWorkload).then(WorkloadIdentity::default),
                ..SecurityExtension::default()
            };

            assert_eq!(populated(Some(&security)), filled);
        }
        assert_eq!(populated(None), BTreeSet::new());
    }

    #[test]
    fn an_answer_passes_only_if_it_covers_every_slot() {
        for asked in every_set() {
            for vouched in every_set() {
                let missing: BTreeSet<_> = asked.difference(&vouched).copied().collect();
                let expected = if missing.is_empty() {
                    Ruling::Pass
                } else {
                    Ruling::Unvouched(missing)
                };

                assert_eq!(rule(&asked, &vouched, true, false), expected);
                assert_eq!(rule(&asked, &vouched, true, true), Ruling::Refused);
                assert_eq!(rule(&asked, &vouched, false, true), Ruling::Refused);
                assert_eq!(rule(&asked, &vouched, false, false), Ruling::Pass);
            }
        }
    }

    #[test]
    fn a_set_keeps_each_slot_apart() {
        for (place, slot) in ALL.into_iter().enumerate() {
            for (other_place, other) in ALL.into_iter().enumerate() {
                assert_eq!(slot.cmp(&other), place.cmp(&other_place));

                let mut slots = BTreeSet::new();
                for (inserted, added) in [slot, other].into_iter().enumerate() {
                    assert_eq!(slots.insert(added), inserted == 0 || slot != other);
                    for asked in ALL {
                        let expected = asked == slot || (inserted == 1 && asked == other);
                        assert_eq!(slots.contains(&asked), expected);
                    }
                }
            }
        }
    }
}
