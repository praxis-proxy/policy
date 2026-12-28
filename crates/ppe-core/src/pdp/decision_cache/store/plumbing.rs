// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Steps of [`super::Store`] that compare times and sweep the entries.
//!
//! Verus believes the contracts here and does not read the code behind them, so
//! that code may use any Rust. Each contract has a test in `super::tests` that
//! must fail when the code breaks it.

use std::collections::{HashMap, VecDeque};
use std::time::Instant;

#[cfg(verus)]
use vstd::prelude::*;

use super::super::key::CacheKey;
use super::Slot;
#[cfg(verus)]
use super::proofs::{is_before, only_drops};

/// Whether a decision may still be used. At its deadline it may not.
#[cfg_attr(verus, verus_verify(external_body))]
#[cfg_attr(verus, verus_spec(live =>
    ensures
        live == is_before(now, expires_at),
))]
pub(super) fn is_live(expires_at: Instant, now: Instant) -> bool {
    expires_at > now
}

/// Drop expired keys from the front, up to the first one that is live.
#[cfg_attr(verus, verus_verify(external_body))]
#[cfg_attr(verus, verus_spec(
    ensures
        only_drops(old(entries)@, final(entries)@),
))]
pub(super) fn drop_expired_from_front(
    entries: &mut HashMap<CacheKey, Slot>,
    order: &mut VecDeque<CacheKey>,
    now: Instant,
) {
    while let Some(front) = order.front() {
        if entries
            .get(front)
            .is_some_and(|slot| is_live(slot.expires_at, now))
        {
            break;
        }
        entries.remove(front);
        order.pop_front();
    }
}

/// Drop expired keys anywhere in the deque. Called only when an
/// insert would exceed the cap, so a live FIFO victim is not chosen
/// while an expired middle slot still counts toward `max_entries`.
#[cfg_attr(verus, verus_verify(external_body))]
#[cfg_attr(verus, verus_spec(
    ensures
        only_drops(old(entries)@, final(entries)@),
))]
pub(super) fn drop_all_expired(
    entries: &mut HashMap<CacheKey, Slot>,
    order: &mut VecDeque<CacheKey>,
    now: Instant,
) {
    order.retain(|key| match entries.get(key) {
        Some(slot) if is_live(slot.expires_at, now) => true,
        _ => {
            entries.remove(key);
            false
        },
    });
}

/// Take `key` out of the order.
///
/// `O(n)` in `order.len()`: the deque has no index. Operators should
/// keep `max_entries` modest; see the module comment.
#[cfg_attr(verus, verus_verify(external_body))]
pub(super) fn forget(order: &mut VecDeque<CacheKey>, key: &CacheKey) {
    if let Some(index) = order.iter().position(|held| held == key) {
        order.remove(index);
    }
}
