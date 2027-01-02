// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Vocabulary for the proofs about [`super::read`].

use praxis_policy_core::extensions::DelegationExtension;
use praxis_policy_core::identity::mapping::ClaimMap;
use serde_json::Value;
use vstd::prelude::*;

verus! {

/// The `act` claim of a token, unless it is absent or a JSON null.
pub uninterp spec fn act_claim(claims: ClaimMap) -> Option<Value>;

/// The actor that an `act` names. `None` if it is not an object, or has no
/// non-empty string `sub`.
pub uninterp spec fn actor_in(act: Value) -> Option<Seq<char>>;

/// The `act` inside an `act`, unless it is absent or a JSON null.
pub uninterp spec fn earlier_act(act: Value) -> Option<Value>;

/// How deep the JSON of an `act` is nested.
pub uninterp spec fn levels(act: Value) -> nat;

/// Every actor that an `act` names, the current one first. `None` if one of
/// them has no name.
pub open spec fn actors_in(act: Value) -> Option<Seq<Seq<char>>>
    decreases levels(act),
{
    match (actor_in(act), earlier_act(act)) {
        (None, _) => None,
        (Some(actor), None) => Some(Seq::empty().push(actor)),
        (Some(actor), Some(earlier)) => if levels(earlier) < levels(act) {
            match actors_in(earlier) {
                Some(others) => Some(Seq::empty().push(actor) + others),
                None => None,
            }
        } else {
            None
        },
    }
}

/// The text of each string.
pub open spec fn texts(strings: Seq<&str>) -> Seq<Seq<char>> {
    strings.map_values(|text: &str| text@)
}

/// The depth of a chain with this many hops.
pub open spec fn depth_of(hops: nat) -> int {
    if hops <= u32::MAX { hops as int } else { u32::MAX as int }
}

/// The subject, then every actor, the earliest first.
pub open spec fn parties(origin: Seq<char>, actors: Seq<Seq<char>>) -> Seq<Seq<char>> {
    Seq::empty().push(origin) + actors.reverse()
}

/// The chain has a hop for each party but the last, in order, and the last is
/// the current actor.
pub open spec fn names(chain: DelegationExtension, parties: Seq<Seq<char>>) -> bool {
    &&& chain.chain@.len() == parties.len() - 1
    &&& forall|i: int| 0 <= i < chain.chain@.len() ==> (#[trigger] chain.chain@[i]).subject_id@ == parties[i]
    &&& chain.origin_subject_id is Some && chain.origin_subject_id->0@ == parties.first()
    &&& chain.actor_subject_id is Some && chain.actor_subject_id->0@ == parties.last()
}

} // verus!
