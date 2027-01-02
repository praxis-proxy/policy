// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! What it means to keep an answer.

use std::collections::HashMap;

use vstd::laws_eq::obeys_concrete_eq;
use vstd::prelude::*;
use vstd::std_specs::hash::{hash_map_inv, hash_map_wf};

use super::trusted::{a_digest_is_a_lawful_key, a_map_of_digests_is_well_formed};
use super::{Digest, Entry, Shelf};

verus! {

pub(crate) open spec fn is_live<A>(entry: Entry<A>, now: u64) -> bool {
    entry.expires_at_ms > now
}

/// The deadline of an answer kept for `lifetime_ms` from `now`.
pub(crate) open spec fn ends_at(now: u64, lifetime_ms: u64) -> int {
    if now + lifetime_ms <= u64::MAX {
        now + lifetime_ms
    } else {
        u64::MAX as int
    }
}

/// Under any other key, a live entry stays as it was, and nothing is added.
pub(crate) open spec fn others_stay<A>(
    before: Map<Digest, Entry<A>>,
    after: Map<Digest, Entry<A>>,
    stored: Digest,
    now: u64,
) -> bool {
    &&& forall|key: Digest| key != stored && #[trigger] after.contains_key(key)
        ==> before.contains_key(key) && after[key] == before[key]
    &&& forall|key: Digest| #[trigger] before.contains_key(key) && is_live(before[key], now)
        ==> after.contains_key(key)
}

/// `vstd` describes a map only if this holds.
pub(crate) broadcast proof fn a_map_holds_a_digest_once<A>(map: &HashMap<Digest, Entry<A>>)
    ensures
        #![trigger hash_map_wf(map)]
        #![trigger hash_map_inv(map)]
        hash_map_inv(map),
{
    a_digest_is_a_lawful_key();
    a_map_of_digests_is_well_formed(map);
    reveal(obeys_concrete_eq);
}

impl<A> Shelf<A> {
    /// No entry expires before `soonest_expiry_ms`.
    pub(crate) open spec fn is_sound(self) -> bool {
        forall|key: Digest| #[trigger] self.entries@.contains_key(key)
            ==> self.soonest_expiry_ms <= self.entries@[key].expires_at_ms
    }
}

} // verus!
