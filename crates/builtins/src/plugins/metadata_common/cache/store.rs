// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

// Bounds hold at every moment: room is made before an entry is kept. Eviction
// and insertion share one lock, so a response fetched under a retired
// credential cannot land behind the rotation that retired it.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use serde_json::Value;

use super::config::CacheConfig;
use super::key::CacheKey;
use crate::plugins::metadata_common::Fetched;

/// One reading of both clocks. The wall clock catches time a suspended host's
/// monotonic clock did not count.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Now {
    pub(crate) monotonic: Instant,
    pub(crate) wall: DateTime<Utc>,
}

impl Now {
    pub(crate) fn read() -> Self {
        Self {
            monotonic: Instant::now(),
            wall: Utc::now(),
        }
    }
}

/// Where successful responses are kept.
pub(crate) trait MetadataCacheStore: Send + Sync {
    /// The retained response, if it is still fresh.
    fn get(&self, key: &CacheKey, now: Now) -> Option<Arc<Fetched>>;

    /// Keep a response, unless it does not fit or its credential is retired.
    fn insert(&self, key: CacheKey, response: Arc<Fetched>, generation: Option<u64>, now: Now);

    /// Drop every response fetched before credential `next`, and keep no more.
    fn retire_before(&self, next: u64);

    /// Drop every response fetched with credential `generation`.
    fn evict_credential(&self, generation: u64);
}

/// A least-recently-used store in this process.
pub(crate) struct InProcessStore {
    max_bytes: usize,
    max_entries: usize,
    state: Mutex<State>,
    ttl: Duration,
}

#[derive(Default)]
struct State {
    bytes: usize,
    clock: u64,
    entries: HashMap<CacheKey, Entry>,
    /// Keys by last use, oldest first.
    order: BTreeMap<u64, CacheKey>,
    retired_before: u64,
}

struct Entry {
    bytes: usize,
    generation: Option<u64>,
    kept: Now,
    response: Arc<Fetched>,
    used: u64,
}

impl InProcessStore {
    pub(crate) fn new(config: &CacheConfig) -> Self {
        Self {
            max_bytes: config.max_bytes,
            max_entries: config.max_entries,
            state: Mutex::default(),
            ttl: Duration::from_secs(config.ttl_seconds()),
        }
    }

    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn is_fresh(&self, entry: &Entry, now: Now) -> bool {
        let wall = (now.wall - entry.kept.wall)
            .to_std()
            .unwrap_or(Duration::ZERO);
        now.monotonic
            .saturating_duration_since(entry.kept.monotonic)
            < self.ttl
            && wall < self.ttl
    }
}

impl MetadataCacheStore for InProcessStore {
    fn get(&self, key: &CacheKey, now: Now) -> Option<Arc<Fetched>> {
        let mut state = self.state();
        if !self.is_fresh(state.entries.get(key)?, now) {
            state.remove(key);
            return None;
        }
        state.touch(key)
    }

    fn insert(&self, key: CacheKey, response: Arc<Fetched>, generation: Option<u64>, now: Now) {
        let bytes = retained_bytes(&response);
        let mut state = self.state();
        state.remove(&key);
        if bytes > self.max_bytes
            || generation.is_some_and(|generation| generation < state.retired_before)
        {
            return;
        }
        while state.entries.len() >= self.max_entries
            || state.bytes.saturating_add(bytes) > self.max_bytes
        {
            if !state.remove_oldest() {
                return;
            }
        }
        state.clock = state.clock.saturating_add(1);
        let used = state.clock;
        state.bytes = state.bytes.saturating_add(bytes);
        state.order.insert(used, key);
        state.entries.insert(
            key,
            Entry {
                bytes,
                generation,
                kept: now,
                response,
                used,
            },
        );
    }

    fn retire_before(&self, next: u64) {
        let mut state = self.state();
        state.retired_before = state.retired_before.max(next);
        state.remove_where(|generation| generation < next);
    }

    fn evict_credential(&self, generation: u64) {
        self.state()
            .remove_where(|candidate| candidate == generation);
    }
}

impl State {
    fn touch(&mut self, key: &CacheKey) -> Option<Arc<Fetched>> {
        self.clock = self.clock.saturating_add(1);
        let entry = self.entries.get_mut(key)?;
        self.order.remove(&entry.used);
        entry.used = self.clock;
        self.order.insert(entry.used, *key);
        Some(Arc::clone(&entry.response))
    }

    fn remove(&mut self, key: &CacheKey) {
        if let Some(entry) = self.entries.remove(key) {
            self.order.remove(&entry.used);
            self.bytes = self.bytes.saturating_sub(entry.bytes);
        }
    }

    fn remove_oldest(&mut self) -> bool {
        let Some(key) = self.order.first_key_value().map(|(_, key)| *key) else {
            return false;
        };
        self.remove(&key);
        true
    }

    fn remove_where(&mut self, doomed: impl Fn(u64) -> bool) {
        let keys: Vec<_> = self
            .entries
            .iter()
            .filter(|(_, entry)| entry.generation.is_some_and(&doomed))
            .map(|(key, _)| *key)
            .collect();
        for key in keys {
            self.remove(&key);
        }
    }
}

/// The memory one entry holds, counted from its value and provenance.
fn retained_bytes(response: &Fetched) -> usize {
    size_of::<Entry>()
        .saturating_add(size_of::<CacheKey>().saturating_mul(2))
        .saturating_add(size_of::<Fetched>())
        .saturating_add(response.response.facts.value().map_or(0, value_bytes))
}

fn value_bytes(value: &Value) -> usize {
    let owned = match value {
        Value::Null | Value::Bool(_) => 0,
        // Numbers may keep their source text.
        Value::Number(number) => number.to_string().len(),
        Value::String(text) => text.len(),
        Value::Array(values) => values.iter().fold(0, |sum: usize, value| {
            sum.saturating_add(value_bytes(value))
        }),
        Value::Object(values) => values.iter().fold(0, |sum: usize, (key, value)| {
            sum.saturating_add(size_of::<String>())
                .saturating_add(key.len())
                .saturating_add(value_bytes(value))
        }),
    };
    owned.saturating_add(size_of::<Value>())
}

#[cfg(test)]
#[expect(clippy::expect_used, reason = "tests")]
mod tests {
    use serde_json::json;

    use super::super::tests::{cache_config, fetched, key};
    use super::*;

    #[test]
    fn a_retained_response_is_served_unchanged() {
        let (store, now) = (store(&json!({})), Now::read());
        let response = fetched(json!({"active": true}));
        store.insert(key(1), Arc::clone(&response), None, now);

        let served = store.get(&key(1), now).expect("retained");
        assert!(Arc::ptr_eq(&served, &response), "the same record is served");
        assert!(store.get(&key(2), now).is_none(), "another key misses");
    }

    #[test]
    fn entries_expire_on_either_clock_and_reads_do_not_renew_them() {
        let store = store(&json!({"ttl_seconds": 60}));
        let kept = Now::read();
        let later = |monotonic, wall| Now {
            monotonic: kept
                .monotonic
                .checked_add(Duration::from_secs(monotonic))
                .expect("instant"),
            wall: kept
                .wall
                .checked_add_signed(chrono::Duration::seconds(wall))
                .expect("time"),
        };
        for (now, fresh) in [
            (later(59, 59), true),
            (later(60, 0), false),
            (later(0, 60), false),
            (later(59, -3600), true),
        ] {
            store.insert(key(1), fetched(json!(1)), None, kept);
            assert!(store.get(&key(1), kept).is_some(), "fresh when kept");
            assert_eq!(store.get(&key(1), now).is_some(), fresh, "{now:?}");
        }
    }

    #[test]
    fn an_expired_entry_releases_its_bytes() {
        let store = store(&json!({"ttl_seconds": 1}));
        let kept = Now::read();
        store.insert(key(1), fetched(json!("x".repeat(100))), None, kept);
        let late = Now {
            monotonic: kept
                .monotonic
                .checked_add(Duration::from_secs(2))
                .expect("instant"),
            ..kept
        };
        assert!(store.get(&key(1), late).is_none());
        assert_consistent(&store, 0);
    }

    #[test]
    fn the_least_recently_used_entry_makes_room() {
        let (store, now) = (store(&json!({"max_entries": 2})), Now::read());
        store.insert(key(1), fetched(json!(1)), None, now);
        store.insert(key(2), fetched(json!(2)), None, now);
        assert!(store.get(&key(1), now).is_some(), "1 is now the newest use");
        store.insert(key(3), fetched(json!(3)), None, now);

        assert!(store.get(&key(1), now).is_some());
        assert!(
            store.get(&key(2), now).is_none(),
            "2 was used least recently"
        );
        assert!(store.get(&key(3), now).is_some());
        assert_consistent(&store, 2);
    }

    #[test]
    fn retained_bytes_never_exceed_the_bound() {
        let one = retained_bytes(&fetched(json!("x".repeat(1_000))));
        let store = store(&json!({"max_bytes": one * 3}));
        let now = Now::read();
        for id in 0..50 {
            let size = 200 + usize::from(id) * 37 % 1_900;
            store.insert(key(id), fetched(json!("x".repeat(size))), None, now);
            let state = store.state();
            assert!(state.bytes <= one * 3, "{} bytes retained", state.bytes);
        }
        let entries = store.state().entries.len();
        assert_consistent(&store, entries);
    }

    #[test]
    fn a_response_larger_than_the_bound_is_not_kept_and_evicts_nothing() {
        let small = fetched(json!(1));
        let store = store(&json!({"max_bytes": retained_bytes(&small) + 10}));
        let now = Now::read();
        store.insert(key(1), small, None, now);
        store.insert(key(2), fetched(json!("x".repeat(1_000))), None, now);

        assert!(store.get(&key(1), now).is_some());
        assert!(store.get(&key(2), now).is_none());
        store.insert(key(1), fetched(json!("x".repeat(1_000))), None, now);
        assert!(
            store.get(&key(1), now).is_none(),
            "a replaced answer must not outlive its replacement"
        );
        assert_consistent(&store, 0);
    }

    #[test]
    fn byte_accounting_follows_the_value() {
        let base = retained_bytes(&fetched(json!(null)));
        for (value, at_least) in [
            (json!("x".repeat(500)), 500),
            (json!({("k".repeat(500)): null}), 500),
            (json!([["x".repeat(250)], "x".repeat(250)]), 500),
        ] {
            let bytes = retained_bytes(&fetched(value.clone()));
            assert!(bytes >= base + at_least, "{value} counted as {bytes}");
        }
    }

    #[test]
    fn a_retired_credential_is_evicted_and_cannot_land_later() {
        let (store, now) = (store(&json!({})), Now::read());
        store.insert(key(1), fetched(json!(1)), Some(0), now);
        store.insert(key(2), fetched(json!(2)), None, now);
        store.retire_before(1);
        assert!(
            store.get(&key(1), now).is_none(),
            "fetched with the old one"
        );
        assert!(store.get(&key(2), now).is_some(), "carries no credential");

        store.insert(key(3), fetched(json!(3)), Some(0), now);
        assert!(
            store.get(&key(3), now).is_none(),
            "landed after the rotation"
        );
        store.insert(key(4), fetched(json!(4)), Some(1), now);
        assert!(
            store.get(&key(4), now).is_some(),
            "fetched with the new one"
        );
        store.retire_before(0);
        store.insert(key(5), fetched(json!(5)), Some(0), now);
        assert!(
            store.get(&key(5), now).is_none(),
            "retirement never reverts"
        );
        assert_consistent(&store, 2);
    }

    #[test]
    fn a_refused_credential_evicts_only_its_own_responses() {
        let (store, now) = (store(&json!({})), Now::read());
        for generation in 0..3 {
            let id = u8::try_from(generation).expect("small");
            store.insert(key(id), fetched(json!(id)), Some(generation), now);
        }
        store.evict_credential(1);
        assert!(store.get(&key(0), now).is_some());
        assert!(store.get(&key(1), now).is_none());
        assert!(store.get(&key(2), now).is_some());
        store.insert(key(1), fetched(json!(1)), Some(1), now);
        assert!(
            store.get(&key(1), now).is_some(),
            "a refusal does not retire the credential"
        );
    }

    #[test]
    fn concurrent_inserts_and_retirement_leave_nothing_retired() {
        let store = Arc::new(store(&json!({})));
        let now = Now::read();
        std::thread::scope(|scope| {
            for worker in 0..4_u8 {
                let store = Arc::clone(&store);
                scope.spawn(move || {
                    for round in 0..500_u64 {
                        let id = worker.wrapping_mul(50).wrapping_add((round % 50) as u8);
                        store.insert(key(id), fetched(json!(round)), Some(round / 100), now);
                    }
                });
            }
            for next in 1..=5 {
                store.retire_before(next);
            }
        });
        let state = store.state();
        assert!(
            state
                .entries
                .values()
                .all(|entry| entry.generation >= Some(state.retired_before)),
            "an entry survived its credential"
        );
    }

    // -----------------------------------------------------------------------------
    // Test Utilities
    // -----------------------------------------------------------------------------

    fn store(overrides: &Value) -> InProcessStore {
        InProcessStore::new(&cache_config(overrides))
    }

    fn assert_consistent(store: &InProcessStore, entries: usize) {
        let state = store.state();
        assert_eq!(state.entries.len(), entries);
        assert_eq!(state.order.len(), entries, "every entry has one position");
        let bytes: usize = state.entries.values().map(|entry| entry.bytes).sum();
        assert_eq!(state.bytes, bytes, "the running total matches the entries");
    }
}
