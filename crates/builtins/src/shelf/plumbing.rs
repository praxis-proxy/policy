// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! The step of [`super::Shelf::put`] that goes through every entry.
//!
//! Verus believes the contract here and does not read the code behind it, so
//! that code may use any Rust. The contract has a test that must fail when the
//! code breaks it.

use std::collections::HashMap;

#[cfg(verus)]
use vstd::prelude::*;

#[cfg(verus)]
use super::proofs::is_live;
use super::{Digest, Entry};

/// Drop what has expired. Returns the earliest expiry left, or the largest
/// number if nothing is.
#[cfg_attr(verus, verus_verify(external_body))]
#[cfg_attr(verus, verus_spec(soonest =>
    ensures
        forall|key: Digest| #[trigger] final(entries)@.contains_key(key)
            <==> old(entries)@.contains_key(key) && is_live(old(entries)@[key], now),
        forall|key: Digest| #[trigger] final(entries)@.contains_key(key) ==> {
            &&& final(entries)@[key] == old(entries)@[key]
            &&& soonest <= final(entries)@[key].expires_at_ms
        },
        final(entries)@.len() <= old(entries)@.len(),
))]
pub(super) fn drop_expired<A>(entries: &mut HashMap<Digest, Entry<A>>, now: u64) -> u64 {
    entries.retain(|_, held| held.expires_at_ms > now);
    entries
        .values()
        .map(|held| held.expires_at_ms)
        .min()
        .unwrap_or(u64::MAX)
}
