// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! A bounded map of answers that a resolver may reuse for a while.
//!
//! Shared by the caches in front of the directories that recognize an API key,
//! a Kubernetes token or a Basic credential. Verus proves that an answer comes
//! back only for the key it was stored under and only within its lifetime, and
//! that a full shelf never drops an answer that is still live.

mod plumbing;
#[cfg(verus)]
mod proofs;
#[cfg(verus)]
mod trusted;

use std::collections::HashMap;
use std::sync::RwLock;

#[cfg(verus)]
use proofs::*;
#[cfg(verus)]
use vstd::prelude::*;

#[cfg(verus)]
verus! {

broadcast use {vstd::std_specs::hash::group_hash_axioms, proofs::a_map_holds_a_digest_once};

} // verus!

/// What an entry is stored under: a digest of the credential, never the
/// credential itself.
pub(crate) type Digest = [u8; 32];

/// One stored answer.
#[derive(Clone, Debug)]
#[cfg_attr(verus, verus_verify(external_derive))]
pub(crate) struct Entry<A> {
    /// The answer.
    pub(crate) answer: A,
    /// Milliseconds since the cache was built, after which this is stale.
    pub(crate) expires_at_ms: u64,
}

/// One map of stored answers.
#[derive(Debug)]
#[cfg_attr(verus, verus_verify(external_derive))]
pub(crate) struct Shelf<A> {
    pub(crate) entries: HashMap<Digest, Entry<A>>,
    /// No later than the earliest `expires_at_ms` held, so a full shelf with
    /// nothing expired yet refuses an entry without sweeping every one.
    pub(crate) soonest_expiry_ms: u64,
}

#[cfg_attr(verus, verus_verify)]
impl<A> Shelf<A> {
    /// A shelf with nothing on it.
    #[cfg_attr(verus, verus_spec(result =>
        ensures
            result.entries@ == Map::<Digest, Entry<A>>::empty(),
            result.is_sound(),
    ))]
    pub(crate) fn new() -> Self {
        Self {
            entries: HashMap::new(),
            soonest_expiry_ms: u64::MAX,
        }
    }

    /// The live answer for `key`, if there is one.
    ///
    /// Expired entries are left for [`Self::put`] to clear, so a read never
    /// needs to write.
    #[cfg_attr(verus, verus_spec(result =>
        ensures
            result is Some <==> self.entries@.contains_key(*key) && is_live(self.entries@[*key], now),
            result is Some ==> *result->0 == self.entries@[*key].answer,
    ))]
    pub(crate) fn get(&self, key: &Digest, now: u64) -> Option<&A> {
        #[cfg(verus)]
        proof! { trusted::a_digest_is_a_lawful_key(); }
        match self.entries.get(key) {
            Some(entry) if entry.expires_at_ms > now => Some(&entry.answer),
            _ => None,
        }
    }

    /// Store an answer for `lifetime_ms` from `now`, unless the shelf is full
    /// of live entries.
    ///
    /// A full shelf leaves the newcomer out rather than evict an entry in use,
    /// so a flood cannot displace real traffic.
    #[cfg_attr(verus, verus_spec(
        requires
            old(self).is_sound(),
        ensures
            final(self).is_sound(),
            final(self).entries@.contains_key(key) ==> final(self).entries@[key].answer == answer,
            final(self).entries@.contains_key(key) ==> final(self).entries@[key].expires_at_ms == ends_at(now, lifetime_ms),
            old(self).entries@.len() < capacity ==> final(self).entries@.contains_key(key),
            others_stay(old(self).entries@, final(self).entries@, key, now),
            final(self).entries@.len() <= capacity || final(self).entries@.len() <= old(self).entries@.len(),
    ))]
    pub(crate) fn put(
        &mut self,
        capacity: usize,
        key: Digest,
        answer: A,
        lifetime_ms: u64,
        now: u64,
    ) {
        #[cfg(verus)]
        proof! { trusted::a_digest_is_a_lawful_key(); }
        if self.entries.len() >= capacity && !self.entries.contains_key(&key) {
            if now < self.soonest_expiry_ms {
                return;
            }
            self.soonest_expiry_ms = plumbing::drop_expired(&mut self.entries, now);
            if self.entries.len() >= capacity {
                return;
            }
        }
        let expires_at_ms = now.saturating_add(lifetime_ms);
        if expires_at_ms < self.soonest_expiry_ms {
            self.soonest_expiry_ms = expires_at_ms;
        }
        self.entries.insert(
            key,
            Entry {
                answer,
                expires_at_ms,
            },
        );
    }
}

/// The live answer for `key`, if there is one. `now_ms` is read only once the
/// guard is held, so a wait for the lock cannot serve an entry past its
/// deadline.
pub(crate) fn live_answer<A: Clone>(
    shelf: &RwLock<Shelf<A>>,
    key: &Digest,
    now_ms: impl Fn() -> u64,
) -> Option<A> {
    let guard = shelf.read().ok()?;
    guard.get(key, now_ms()).cloned()
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: Digest = [1; 32];
    const B: Digest = [2; 32];
    const C: Digest = [3; 32];

    fn holding(entries: &[(Digest, u64)]) -> Shelf<Digest> {
        let mut shelf = Shelf::new();
        for (key, lifetime_ms) in entries {
            shelf.put(10, *key, *key, *lifetime_ms, 0);
        }
        shelf
    }

    #[test]
    fn an_answer_is_reused_for_its_key_until_its_deadline() {
        let shelf = holding(&[(A, 100), (B, 200)]);

        assert_eq!(shelf.get(&A, 99), Some(&A), "live, and its own answer");
        assert_eq!(shelf.get(&B, 99), Some(&B), "each key has its own answer");
        assert_eq!(shelf.get(&A, 100), None, "the deadline itself is too late");
        assert_eq!(shelf.get(&C, 0), None, "an unknown key has no answer");
    }

    #[test]
    fn a_read_takes_its_clock_after_the_guard() {
        let shelf = RwLock::new(holding(&[(A, 100)]));

        let clock = || {
            assert!(shelf.try_write().is_err(), "the guard is already held");
            99
        };
        assert_eq!(live_answer(&shelf, &A, clock), Some(A));
        assert_eq!(live_answer(&shelf, &A, || 100), None);
    }

    #[test]
    fn a_later_answer_replaces_the_one_before_it() {
        let mut shelf = holding(&[(A, 100)]);
        shelf.put(1, A, B, 300, 50);

        assert_eq!(
            shelf.get(&A, 349),
            Some(&B),
            "replaced even on a full shelf"
        );
        assert_eq!(shelf.get(&A, 350), None);
    }

    #[test]
    fn a_full_shelf_sweeps_only_once_an_entry_can_have_expired() {
        let mut shelf = holding(&[(A, 100), (B, 200)]);

        shelf.put(2, C, C, 250, 50);
        assert_eq!(shelf.get(&C, 50), None, "nothing expired, so no room");
        assert_eq!(shelf.get(&A, 50), Some(&A), "and nothing was dropped");

        shelf.put(2, C, C, 150, 150);
        assert!(!shelf.entries.contains_key(&A), "the expired entry went");
        assert_eq!(shelf.get(&B, 150), Some(&B), "the live one stayed");
        assert_eq!(shelf.get(&C, 150), Some(&C), "and the newcomer fits");
        assert_eq!(shelf.soonest_expiry_ms, 200, "the next possible expiry");
    }

    #[test]
    fn dropping_what_expired_keeps_the_rest_as_it_was() {
        let mut entries = holding(&[(A, 100), (B, 101), (C, 300)]).entries;

        assert_eq!(plumbing::drop_expired(&mut entries, 100), 101);
        assert!(!entries.contains_key(&A), "expired at the deadline");
        let kept = |key| {
            entries
                .get(key)
                .map(|held| (held.answer, held.expires_at_ms))
        };
        assert_eq!(kept(&B), Some((B, 101)), "still live, and unchanged");
        assert_eq!(kept(&C), Some((C, 300)));

        assert_eq!(plumbing::drop_expired(&mut entries, 300), u64::MAX);
        assert!(entries.is_empty(), "nothing is left");
    }
}
