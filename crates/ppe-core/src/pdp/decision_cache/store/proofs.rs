// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! What it means to keep a decision.

use std::collections::HashMap;
use std::time::Instant;

use vstd::laws_eq::obeys_concrete_eq;
use vstd::prelude::*;
use vstd::std_specs::hash::{hash_map_inv, hash_map_wf};

use super::super::key::CacheKey;
use super::trusted::{a_cache_key_is_a_lawful_key, a_map_of_cache_keys_is_well_formed};
use super::{Slot, Store};

verus! {

/// Whether `now` comes before `deadline`.
pub(crate) uninterp spec fn is_before(now: Instant, deadline: Instant) -> bool;

/// The decisions in `store` if they were made under `generation`, and else none.
pub(crate) open spec fn decided_under(store: Store, generation: u64) -> Map<CacheKey, Slot> {
    if store.generation == generation {
        store.entries@
    } else {
        Map::empty()
    }
}

/// Nothing is added and nothing changes.
pub(crate) open spec fn only_drops(
    before: Map<CacheKey, Slot>,
    after: Map<CacheKey, Slot>,
) -> bool {
    forall|key: CacheKey| #[trigger] after.contains_key(key)
        ==> before.contains_key(key) && after[key] == before[key]
}

/// `vstd` describes a map only if this holds.
pub(super) broadcast proof fn a_map_holds_a_key_once(map: &HashMap<CacheKey, Slot>)
    ensures
        #![trigger hash_map_wf(map)]
        #![trigger hash_map_inv(map)]
        hash_map_inv(map),
{
    a_cache_key_is_a_lawful_key();
    a_map_of_cache_keys_is_well_formed(map);
    reveal(obeys_concrete_eq);
}

} // verus!
