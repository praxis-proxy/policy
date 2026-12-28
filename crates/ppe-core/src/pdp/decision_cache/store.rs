// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Bounded TTL map for PDP decisions.
//!
//! FIFO eviction is deterministic given the same insert sequence: the
//! oldest live entry leaves first. Expired entries are never returned.
//! A lookup removes the expired key immediately. An insert that would
//! exceed `max_entries` first drops every expired slot, then FIFO-evicts
//! a live one if the map is still full — so an expired entry in the
//! middle of the deque cannot occupy a slot that a live entry needs.
//!
//! Every decision in the map was made under one configuration generation.
//! A call that names another one drops them all first.
//!
//! `remove` scans the `VecDeque` (`O(n)` in `max_entries`). That is a
//! known v1 cost: keep the cap in the hundreds to low thousands, not
//! tens of thousands. A follow-up can switch to `IndexMap` for `O(1)`
//! removal.
//!
//! Verus proves that a hit is the decision stored last under that key, in that
//! generation and still in its time.

mod plumbing;
#[cfg(verus)]
mod proofs;
// Verus cannot read what the `tracing` macros expand to. This module hides the
// crate from the proof, which then takes logging to change nothing.
#[cfg(verus)]
mod tracing;
#[cfg(verus)]
mod trusted;

use std::collections::{HashMap, VecDeque};
use std::num::NonZeroUsize;
use std::time::Instant;

use praxis_policy_apl_core::step::PdpDecision;
#[cfg(verus)]
use proofs::*;
#[cfg(verus)]
use vstd::prelude::*;

use super::key::CacheKey;

#[cfg(verus)]
verus! {

broadcast use {vstd::std_specs::hash::group_hash_axioms, proofs::a_map_holds_a_key_once};

} // verus!

#[cfg_attr(verus, verus_verify)]
pub(crate) struct Store {
    pub(crate) entries: HashMap<CacheKey, Slot>,
    /// Oldest insertion at the front.
    pub(crate) order: VecDeque<CacheKey>,
    pub(crate) max_entries: usize,
    /// The configuration generation that every entry was decided under.
    pub(crate) generation: u64,
}

#[cfg_attr(verus, verus_verify)]
pub(crate) struct Slot {
    pub(crate) decision: PdpDecision,
    pub(crate) expires_at: Instant,
}

#[derive(Debug)]
#[cfg_attr(verus, verus_verify(external_derive))]
pub(crate) enum Lookup {
    Hit(PdpDecision),
    Expired,
    Miss,
}

#[derive(Debug)]
#[cfg_attr(verus, verus_verify(external_derive))]
pub(crate) enum Insert {
    Stored,
    Evicted,
    /// The configuration changed since the question was asked.
    Outdated,
}

#[cfg_attr(verus, verus_verify)]
impl Store {
    #[cfg_attr(verus, verus_spec(store =>
        ensures
            store.entries@ == Map::<CacheKey, Slot>::empty(),
    ))]
    pub(crate) fn new(max_entries: NonZeroUsize, generation: u64) -> Self {
        Self {
            entries: HashMap::new(),
            order: VecDeque::new(),
            max_entries: max_entries.get(),
            generation,
        }
    }

    /// Drop every decision unless it was made under `generation`.
    #[cfg_attr(verus, verus_spec(
        ensures
            final(self).generation == generation,
            final(self).entries@ == decided_under(*old(self), generation),
    ))]
    fn follow(&mut self, generation: u64) {
        if generation == self.generation {
            return;
        }
        self.entries.clear();
        self.order.clear();
        tracing::debug!(
            alarm = "pdp_decision_cache",
            event = "generation_invalidated",
            previous = self.generation,
            current = generation,
            "PDP decision cache dropped because PPE configuration generation changed"
        );
        self.generation = generation;
    }

    /// The live decision for `key`, if it was made under `generation`.
    #[cfg_attr(verus, verus_spec(found =>
        ensures
            final(self).generation == generation,
            only_drops(decided_under(*old(self), generation), final(self).entries@),
            match found {
                Lookup::Hit(decision) => {
                    &&& decided_under(*old(self), generation).contains_key(*key)
                    &&& decision == old(self).entries@[*key].decision
                    &&& is_before(now, old(self).entries@[*key].expires_at)
                },
                Lookup::Expired => !is_before(now, old(self).entries@[*key].expires_at),
                Lookup::Miss => !decided_under(*old(self), generation).contains_key(*key),
            },
    ))]
    pub(crate) fn lookup(&mut self, key: &CacheKey, now: Instant, generation: u64) -> Lookup {
        #[cfg(verus)]
        proof! { trusted::a_cache_key_is_a_lawful_key(); }
        self.follow(generation);
        let Some(slot) = self.entries.get(key) else {
            return Lookup::Miss;
        };
        if plumbing::is_live(slot.expires_at, now) {
            return Lookup::Hit(slot.decision.clone());
        }
        self.remove(key);
        Lookup::Expired
    }

    /// Store a decision that was asked for under the generation `asked`, unless
    /// `generation` is another one by now.
    #[cfg_attr(verus, verus_spec(outcome =>
        ensures
            final(self).generation == generation,
            asked != generation ==> final(self).entries@ == decided_under(*old(self), generation),
            asked == generation ==> {
                &&& final(self).entries@.contains_key(key)
                &&& final(self).entries@[key].decision == decision
                &&& final(self).entries@[key].expires_at == expires_at
                &&& only_drops(
                    decided_under(*old(self), generation).remove(key),
                    final(self).entries@.remove(key),
                )
            },
    ))]
    pub(crate) fn insert(
        &mut self,
        key: CacheKey,
        decision: PdpDecision,
        expires_at: Instant,
        now: Instant,
        asked: u64,
        generation: u64,
    ) -> Insert {
        #[cfg(verus)]
        proof! { trusted::a_cache_key_is_a_lawful_key(); }
        self.follow(generation);
        if asked != generation {
            return Insert::Outdated;
        }
        let slot = Slot {
            decision,
            expires_at,
        };
        plumbing::drop_expired_from_front(&mut self.entries, &mut self.order, now);
        let is_new = !self.entries.contains_key(&key);
        if is_new && self.entries.len() >= self.max_entries {
            plumbing::drop_all_expired(&mut self.entries, &mut self.order, now);
        }
        let mut evicted = false;
        #[cfg_attr(verus, verus_spec(
            invariant
                self.generation == generation,
                only_drops(decided_under(*old(self), generation), self.entries@),
            decreases self.order@.len(),
        ))]
        while is_new && self.entries.len() >= self.max_entries {
            #[cfg(verus)]
            proof! { trusted::a_cache_key_is_a_lawful_key(); }
            if let Some(old) = self.order.pop_front() {
                self.entries.remove(&old);
                evicted = true;
            } else {
                break;
            }
        }
        if is_new {
            self.order.push_back(key);
        }
        self.entries.insert(key, slot);
        if evicted {
            Insert::Evicted
        } else {
            Insert::Stored
        }
    }

    #[cfg_attr(verus, verus_spec(
        ensures
            final(self).generation == old(self).generation,
            final(self).entries@ == old(self).entries@.remove(*key),
    ))]
    fn remove(&mut self, key: &CacheKey) {
        #[cfg(verus)]
        proof! { trusted::a_cache_key_is_a_lawful_key(); }
        self.entries.remove(key);
        plumbing::forget(&mut self.order, key);
    }
}

#[cfg(test)]
#[expect(clippy::expect_used, clippy::panic, reason = "tests")]
mod tests {
    use super::*;
    use std::time::Duration;

    fn cap(n: usize) -> NonZeroUsize {
        NonZeroUsize::new(n).expect("test caps are positive")
    }

    use praxis_policy_apl_core::evaluator::Decision;

    fn key(tag: u8) -> CacheKey {
        let mut bytes = [0_u8; 32];
        bytes[0] = tag;
        CacheKey(bytes)
    }

    fn allow() -> PdpDecision {
        PdpDecision {
            cacheable: true,
            decision: Decision::Allow,
            diagnostics: Vec::new(),
        }
    }

    fn deny() -> PdpDecision {
        PdpDecision {
            cacheable: true,
            decision: Decision::Deny {
                reason: Some("no".to_owned()),
                rule_source: "test".to_owned(),
            },
            diagnostics: Vec::new(),
        }
    }

    #[test]
    fn expired_lookup_is_not_a_hit() {
        let mut store = Store::new(cap(4), 1);
        let now = Instant::now();
        store.insert(key(1), allow(), now, now, 1, 1);
        match store.lookup(&key(1), now + Duration::from_millis(1), 1) {
            Lookup::Expired => {},
            other => panic!("expected Expired, got {other:?}"),
        }
        assert!(matches!(store.lookup(&key(1), now, 1), Lookup::Miss));
    }

    #[test]
    fn fifo_evicts_the_oldest_live_entry() {
        let mut store = Store::new(cap(2), 1);
        let now = Instant::now();
        let later = now + Duration::from_secs(60);
        assert!(matches!(
            store.insert(key(1), allow(), later, now, 1, 1),
            Insert::Stored
        ));
        assert!(matches!(
            store.insert(key(2), deny(), later, now, 1, 1),
            Insert::Stored
        ));
        assert!(matches!(
            store.insert(key(3), allow(), later, now, 1, 1),
            Insert::Evicted
        ));
        assert!(matches!(store.lookup(&key(1), now, 1), Lookup::Miss));
        assert!(matches!(store.lookup(&key(2), now, 1), Lookup::Hit(_)));
        assert!(matches!(store.lookup(&key(3), now, 1), Lookup::Hit(_)));
    }

    #[test]
    fn expired_middle_entry_does_not_evict_a_live_front() {
        let mut store = Store::new(cap(3), 1);
        let t0 = Instant::now();
        let long = t0 + Duration::from_secs(60);
        let short = t0 + Duration::from_secs(2);
        store.insert(key(1), allow(), long, t0, 1, 1);
        store.insert(key(2), deny(), short, t0, 1, 1);
        store.insert(key(3), allow(), long, t0, 1, 1);
        let t5 = t0 + Duration::from_secs(5);
        assert!(matches!(
            store.insert(key(4), allow(), long, t5, 1, 1),
            Insert::Stored
        ));
        assert!(matches!(store.lookup(&key(1), t5, 1), Lookup::Hit(_)));
        assert!(matches!(store.lookup(&key(2), t5, 1), Lookup::Miss));
        assert!(matches!(store.lookup(&key(3), t5, 1), Lookup::Hit(_)));
        assert!(matches!(store.lookup(&key(4), t5, 1), Lookup::Hit(_)));
    }

    #[test]
    fn replacing_an_existing_key_does_not_grow_the_map() {
        let mut store = Store::new(cap(1), 1);
        let now = Instant::now();
        let later = now + Duration::from_secs(60);
        store.insert(key(1), allow(), later, now, 1, 1);
        assert!(matches!(
            store.insert(key(1), deny(), later, now, 1, 1),
            Insert::Stored
        ));
        match store.lookup(&key(1), now, 1) {
            Lookup::Hit(decision) => {
                assert!(matches!(decision.decision, Decision::Deny { .. }));
            },
            other => panic!("expected Hit, got {other:?}"),
        }
    }

    #[test]
    fn a_decision_is_gone_once_the_configuration_changes() {
        let mut store = Store::new(cap(4), 1);
        let now = Instant::now();
        let later = now + Duration::from_secs(60);
        store.insert(key(1), allow(), later, now, 1, 1);

        // The question was asked before the change, and answered after it.
        let outcome = store.insert(key(2), allow(), later, now, 1, 2);
        assert!(matches!(outcome, Insert::Outdated));
        for generation in [2, 1] {
            for tag in [1, 2] {
                let found = store.lookup(&key(tag), now, generation);
                assert!(matches!(found, Lookup::Miss), "{tag}: {found:?}");
            }
        }
        assert!(
            store.order.is_empty(),
            "no dropped key is left in the order"
        );
    }

    #[test]
    fn a_decision_is_live_until_its_deadline() {
        let now = Instant::now();
        let tick = Duration::from_nanos(1);

        assert!(plumbing::is_live(now + tick, now));
        assert!(!plumbing::is_live(now, now), "the deadline is too late");
        assert!(!plumbing::is_live(now, now + tick));
    }

    #[test]
    fn a_cloned_decision_is_the_same() {
        for cacheable in [true, false] {
            for decision in [allow(), deny()] {
                let decision = PdpDecision {
                    cacheable,
                    diagnostics: vec!["policy 7".to_owned()],
                    ..decision
                };
                assert_eq!(decision.clone(), decision);
            }
        }
    }

    #[test]
    fn dropping_what_expired_keeps_the_rest_as_it_was() {
        let now = Instant::now();
        let at = |seconds| now + Duration::from_secs(seconds);
        let holding = |deadlines: &[(u8, u64)]| {
            let mut store = Store::new(cap(9), 1);
            for (tag, deadline) in deadlines {
                store.insert(key(*tag), deny(), at(*deadline), now, 1, 1);
            }
            store
        };
        let left = |store: &Store| {
            let mut left: Vec<_> = store.entries.iter().collect();
            left.sort_by_key(|(key, _)| key.0);
            left.into_iter()
                .map(|(key, slot)| {
                    assert_eq!(slot.decision, deny());
                    (key.0[0], slot.expires_at)
                })
                .collect::<Vec<_>>()
        };
        let deadlines = [(1, 5), (2, 9), (3, 5), (4, 6)];

        let mut store = holding(&deadlines);
        plumbing::drop_expired_from_front(&mut store.entries, &mut store.order, at(5));
        assert_eq!(left(&store), [(2, at(9)), (3, at(5)), (4, at(6))]);
        assert_eq!(store.order, [key(2), key(3), key(4)]);

        let mut store = holding(&deadlines);
        plumbing::drop_all_expired(&mut store.entries, &mut store.order, at(5));
        assert_eq!(left(&store), [(2, at(9)), (4, at(6))]);
        assert_eq!(store.order, [key(2), key(4)]);

        store.remove(&key(4));
        assert_eq!(left(&store), [(2, at(9))]);
        assert_eq!(store.order, [key(2)]);
    }
}
