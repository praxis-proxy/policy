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
    #[cfg(all(test, feature = "crypto-rustcrypto"))]
    fn get(&self, key: &CacheKey) -> Option<Arc<Fetched>>;

    fn lookup(&self, key: &CacheKey) -> CacheLookup;

    /// What a call starting now is fetched under.
    fn depart(&self, generation: Option<u64>) -> Departure;

    /// Keep a response, unless it does not fit, or its credential was retired or
    /// refused since it departed.
    fn insert(&self, key: CacheKey, response: Arc<Fetched>, departure: Departure);

    fn revalidate(
        &self,
        key: CacheKey,
        candidate: &RefreshCandidate,
        max_age: Option<Duration>,
    ) -> bool;

    fn stale(&self, candidate: &RefreshCandidate) -> Option<Arc<Fetched>>;

    /// Drop every response fetched before credential `next`, and keep no more.
    fn retire_before(&self, next: u64);

    /// Drop every response fetched with credential `generation`, and keep none
    /// that departed before this.
    fn refuse(&self, generation: u64);
}

#[derive(Clone)]
pub(crate) struct RefreshCandidate {
    response: Arc<Fetched>,
    etag: Option<String>,
    generation: Option<u64>,
    kept: Now,
    ttl: Duration,
    stale_for: Duration,
    refusals: u64,
}

impl RefreshCandidate {
    pub(crate) fn etag(&self) -> Option<&str> {
        self.etag.as_deref()
    }

    pub(crate) fn response(&self) -> Arc<Fetched> {
        Arc::clone(&self.response)
    }
}

pub(crate) enum CacheLookup {
    Fresh(Arc<Fetched>),
    NeedsRefresh(RefreshCandidate),
    Miss,
}

/// The credential a call carries, and which refusals it departed after.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Departure {
    generation: Option<u64>,
    refusals: u64,
}

/// A least-recently-used store in this process.
pub(crate) struct InProcessStore {
    clock: Box<dyn Fn() -> Now + Send + Sync>,
    max_bytes: usize,
    max_entries: usize,
    state: Mutex<State>,
    ttl: Duration,
    max_stale: Duration,
    respect_cache_control: bool,
}

#[derive(Default)]
struct State {
    bytes: usize,
    clock: u64,
    entries: HashMap<CacheKey, Entry>,
    /// Keys by last use, oldest first.
    order: BTreeMap<u64, CacheKey>,
    refusals: u64,
    retired_before: u64,
}

struct Entry {
    bytes: usize,
    generation: Option<u64>,
    kept: Now,
    response: Arc<Fetched>,
    etag: Option<String>,
    ttl: Duration,
    stale_for: Duration,
    used: u64,
}

impl InProcessStore {
    pub(crate) fn new(config: &CacheConfig) -> Self {
        Self {
            clock: Box::new(Now::read),
            max_bytes: config.max_bytes,
            max_entries: config.max_entries,
            state: Mutex::default(),
            ttl: Duration::from_secs(config.ttl_seconds()),
            max_stale: Duration::from_secs(config.max_stale_seconds),
            respect_cache_control: config.respect_cache_control,
        }
    }

    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn age(entry: &Entry, now: Now) -> Duration {
        let wall = (now.wall - entry.kept.wall)
            .to_std()
            .unwrap_or(Duration::ZERO);
        now.monotonic
            .saturating_duration_since(entry.kept.monotonic)
            .max(wall)
    }
}

impl MetadataCacheStore for InProcessStore {
    #[cfg(all(test, feature = "crypto-rustcrypto"))]
    fn get(&self, key: &CacheKey) -> Option<Arc<Fetched>> {
        match self.lookup(key) {
            CacheLookup::Fresh(response) => Some(response),
            CacheLookup::NeedsRefresh(_) | CacheLookup::Miss => None,
        }
    }

    fn lookup(&self, key: &CacheKey) -> CacheLookup {
        let mut state = self.state();
        let now = (self.clock)();
        let Some(entry) = state.entries.get(key) else {
            return CacheLookup::Miss;
        };
        let age = Self::age(entry, now);
        if age < entry.ttl {
            return state
                .touch(key)
                .map_or(CacheLookup::Miss, CacheLookup::Fresh);
        }
        if age >= entry.ttl.saturating_add(entry.stale_for) && entry.etag.is_none() {
            state.remove(key);
            return CacheLookup::Miss;
        }
        let candidate = RefreshCandidate {
            response: Arc::clone(&entry.response),
            etag: entry.etag.clone(),
            generation: entry.generation,
            kept: entry.kept,
            ttl: entry.ttl,
            stale_for: entry.stale_for,
            refusals: state.refusals,
        };
        let _ = state.touch(key);
        CacheLookup::NeedsRefresh(candidate)
    }

    fn depart(&self, generation: Option<u64>) -> Departure {
        Departure {
            generation,
            refusals: self.state().refusals,
        }
    }

    fn insert(&self, key: CacheKey, response: Arc<Fetched>, departure: Departure) {
        let bytes = retained_bytes(&response);
        let mut state = self.state();
        state.remove(&key);
        if bytes > self.max_bytes || state.has_outrun(departure) {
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
        let ttl = if self.respect_cache_control {
            response.max_age.map_or(self.ttl, |age| self.ttl.min(age))
        } else {
            self.ttl
        };
        let etag = response.etag.clone();
        state.entries.insert(
            key,
            Entry {
                bytes,
                generation: departure.generation,
                kept: (self.clock)(),
                response,
                etag,
                ttl,
                stale_for: self.max_stale,
                used,
            },
        );
    }

    fn revalidate(
        &self,
        key: CacheKey,
        candidate: &RefreshCandidate,
        max_age: Option<Duration>,
    ) -> bool {
        let mut state = self.state();
        let current = state.entries.get(&key).map_or_else(
            || {
                state.refusals == candidate.refusals
                    && !state.has_outrun(Departure {
                        generation: candidate.generation,
                        refusals: candidate.refusals,
                    })
            },
            |entry| {
                Arc::ptr_eq(&entry.response, &candidate.response)
                    && state.refusals == candidate.refusals
            },
        );
        if !current {
            return false;
        }
        let mut response = Fetched::clone(&candidate.response);
        response.max_age = max_age.or(response.max_age);
        response.etag.clone_from(&candidate.etag);
        let bytes = retained_bytes(&response);
        state.remove(&key);
        if bytes > self.max_bytes {
            return false;
        }
        while state.entries.len() >= self.max_entries
            || state.bytes.saturating_add(bytes) > self.max_bytes
        {
            if !state.remove_oldest() {
                return false;
            }
        }
        state.clock = state.clock.saturating_add(1);
        let used = state.clock;
        state.bytes = state.bytes.saturating_add(bytes);
        state.order.insert(used, key);
        let ttl = if self.respect_cache_control {
            response.max_age.map_or(self.ttl, |age| self.ttl.min(age))
        } else {
            self.ttl
        };
        let etag = response.etag.clone();
        state.entries.insert(
            key,
            Entry {
                bytes,
                generation: candidate.generation,
                kept: (self.clock)(),
                response: Arc::new(response),
                etag,
                ttl,
                stale_for: self.max_stale,
                used,
            },
        );
        true
    }

    fn stale(&self, candidate: &RefreshCandidate) -> Option<Arc<Fetched>> {
        let state = self.state();
        if state.has_outrun(Departure {
            generation: candidate.generation,
            refusals: candidate.refusals,
        }) {
            return None;
        }
        let age = Self::age_candidate(candidate, (self.clock)());
        (age < candidate.ttl.saturating_add(candidate.stale_for) && !candidate.stale_for.is_zero())
            .then(|| candidate.response())
    }

    fn retire_before(&self, next: u64) {
        let mut state = self.state();
        state.retired_before = state.retired_before.max(next);
        state.remove_where(|generation| generation < next);
    }

    fn refuse(&self, generation: u64) {
        let mut state = self.state();
        state.refusals = state.refusals.saturating_add(1);
        state.remove_where(|candidate| candidate == generation);
    }
}

impl InProcessStore {
    fn age_candidate(candidate: &RefreshCandidate, now: Now) -> Duration {
        now.monotonic
            .saturating_duration_since(candidate.kept.monotonic)
            .max(
                (now.wall - candidate.kept.wall)
                    .to_std()
                    .unwrap_or(Duration::ZERO),
            )
    }
}

impl State {
    /// Whether the credential was retired or refused while a call was away.
    fn has_outrun(&self, departure: Departure) -> bool {
        departure.generation.is_some_and(|generation| {
            generation < self.retired_before || departure.refusals < self.refusals
        })
    }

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

/// The memory one entry holds, spare capacity included. Map and allocator
/// overhead is not.
fn retained_bytes(response: &Fetched) -> usize {
    size_of::<Entry>()
        .saturating_add(size_of::<CacheKey>().saturating_mul(2))
        .saturating_add(size_of::<Fetched>())
        .saturating_add(
            response
                .etag
                .as_ref()
                .map_or(0, |etag| etag.capacity().saturating_mul(2)),
        )
        .saturating_add(response.response.facts.value().map_or(0, heap_bytes))
}

/// What `value` owns beyond its own size.
fn heap_bytes(value: &Value) -> usize {
    match value {
        Value::Null | Value::Bool(_) => 0,
        // Numbers may keep their source text.
        Value::Number(number) => number.to_string().len(),
        Value::String(text) => text.capacity(),
        Value::Array(values) => values.iter().fold(
            values.capacity().saturating_mul(size_of::<Value>()),
            |sum, value| sum.saturating_add(heap_bytes(value)),
        ),
        Value::Object(values) => values.iter().fold(0, |sum: usize, (key, value)| {
            sum.saturating_add(size_of::<String>().saturating_add(size_of::<Value>()))
                .saturating_add(key.capacity())
                .saturating_add(heap_bytes(value))
        }),
    }
}

#[cfg(all(test, feature = "crypto-rustcrypto"))]
#[expect(clippy::expect_used, reason = "tests")]
mod tests {
    use serde_json::json;

    use super::super::tests::{cache_config, fetched, key};
    use super::*;

    #[test]
    fn a_retained_response_is_served_unchanged() {
        let store = store(&json!({}));
        let response = fetched(json!({"active": true}));
        store.insert(key(1), Arc::clone(&response), sent(&store, None));

        let served = store.get(&key(1)).expect("retained");
        assert!(Arc::ptr_eq(&served, &response), "the same record is served");
        assert!(store.get(&key(2)).is_none(), "another key misses");
    }

    #[test]
    fn entries_expire_on_either_clock_and_reads_do_not_renew_them() {
        for (monotonic, wall, fresh) in [
            (59, 59, true),
            (60, 0, false),
            (0, 60, false),
            (59, -3600, true),
        ] {
            let (store, clock) = clocked(&json!({"ttl_seconds": 60}));
            let departure = sent(&store, None);
            store.insert(key(1), fetched(json!("x".repeat(100))), departure);
            assert!(store.get(&key(1)).is_some(), "fresh when kept");
            let mut now = clock.lock().expect("clock");
            now.monotonic = now
                .monotonic
                .checked_add(Duration::from_secs(monotonic))
                .expect("instant");
            now.wall = now
                .wall
                .checked_add_signed(chrono::Duration::seconds(wall))
                .expect("time");
            drop(now);
            assert_eq!(store.get(&key(1)).is_some(), fresh, "{monotonic} {wall}");
            assert_consistent(&store, usize::from(fresh));
        }
    }

    #[test]
    fn revalidation_and_stale_serving_are_bounded_without_mutating_the_value() {
        let (store, clock) = clocked(&json!({
            "ttl_seconds": 60,
            "max_stale_seconds": 10
        }));
        let mut response = fetched(json!({"version": 1}));
        Arc::make_mut(&mut response).etag = Some("\"v1\"".to_owned());
        Arc::make_mut(&mut response).max_age = Some(Duration::ZERO);
        store.insert(key(1), response, sent(&store, Some(7)));

        let first = store.lookup(&key(1));
        assert!(matches!(first, CacheLookup::NeedsRefresh(_)));
        let CacheLookup::NeedsRefresh(candidate) = first else {
            return;
        };
        assert_eq!(candidate.etag(), Some("\"v1\""));
        assert_eq!(
            store
                .stale(&candidate)
                .and_then(|fetched| fetched.response.facts.value().cloned()),
            Some(json!({"version": 1}))
        );
        store.revalidate(key(1), &candidate, Some(Duration::from_secs(2)));
        assert!(matches!(store.lookup(&key(1)), CacheLookup::Fresh(_)));

        let mut now = clock.lock().expect("clock");
        now.monotonic += Duration::from_secs(3);
        now.wall += chrono::Duration::seconds(3);
        drop(now);
        let expired = store.lookup(&key(1));
        assert!(matches!(expired, CacheLookup::NeedsRefresh(_)));
        let CacheLookup::NeedsRefresh(candidate) = expired else {
            return;
        };
        let mut now = clock.lock().expect("clock");
        now.monotonic += Duration::from_secs(10);
        now.wall += chrono::Duration::seconds(10);
        drop(now);
        assert!(
            store.stale(&candidate).is_none(),
            "stale data is never served beyond the explicit bound"
        );
    }

    #[test]
    fn the_least_recently_used_entry_makes_room() {
        let store = store(&json!({"max_entries": 2}));
        store.insert(key(1), fetched(json!(1)), sent(&store, None));
        store.insert(key(2), fetched(json!(2)), sent(&store, None));
        assert!(store.get(&key(1)).is_some(), "1 is now the newest use");
        store.insert(key(3), fetched(json!(3)), sent(&store, None));

        assert!(store.get(&key(1)).is_some());
        assert!(store.get(&key(2)).is_none(), "2 was used least recently");
        assert!(store.get(&key(3)).is_some());
        assert_consistent(&store, 2);
    }

    #[test]
    fn retained_bytes_never_exceed_the_bound() {
        let one = retained_bytes(&fetched(json!("x".repeat(1_000))));
        let store = store(&json!({"max_bytes": one * 3}));
        for id in 0..50 {
            let size = 200 + usize::from(id) * 37 % 1_900;
            store.insert(
                key(id),
                fetched(json!("x".repeat(size))),
                sent(&store, None),
            );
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
        store.insert(key(1), small, sent(&store, None));
        store.insert(
            key(2),
            fetched(json!("x".repeat(1_000))),
            sent(&store, None),
        );

        assert!(store.get(&key(1)).is_some());
        assert!(store.get(&key(2)).is_none());
        store.insert(
            key(1),
            fetched(json!("x".repeat(1_000))),
            sent(&store, None),
        );
        assert!(
            store.get(&key(1)).is_none(),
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
            (
                serde_json::from_str("[[[[[1]]]]]").expect("JSON"),
                5 * 4 * size_of::<Value>(),
            ),
        ] {
            let text = value.to_string();
            let bytes = retained_bytes(&fetched(value));
            assert!(bytes >= base + at_least, "{text} counted as {bytes}");
        }
    }

    #[test]
    fn a_retired_credential_is_evicted_and_cannot_land_later() {
        let store = store(&json!({}));
        store.insert(key(1), fetched(json!(1)), sent(&store, Some(0)));
        store.insert(key(2), fetched(json!(2)), sent(&store, None));
        store.retire_before(1);
        assert!(store.get(&key(1)).is_none(), "fetched with the old one");
        assert!(store.get(&key(2)).is_some(), "carries no credential");

        store.insert(key(3), fetched(json!(3)), sent(&store, Some(0)));
        assert!(store.get(&key(3)).is_none(), "landed after the rotation");
        store.insert(key(4), fetched(json!(4)), sent(&store, Some(1)));
        assert!(store.get(&key(4)).is_some(), "fetched with the new one");
        store.retire_before(0);
        store.insert(key(5), fetched(json!(5)), sent(&store, Some(0)));
        assert!(store.get(&key(5)).is_none(), "retirement never reverts");
        assert_consistent(&store, 2);
    }

    #[test]
    fn a_refused_credential_evicts_only_its_own_responses() {
        let store = store(&json!({}));
        for generation in 0..3 {
            let id = u8::try_from(generation).expect("small");
            store.insert(key(id), fetched(json!(id)), sent(&store, Some(generation)));
        }
        store.refuse(1);
        assert!(store.get(&key(0)).is_some());
        assert!(store.get(&key(1)).is_none());
        assert!(store.get(&key(2)).is_some());
        store.insert(key(1), fetched(json!(1)), sent(&store, Some(1)));
        assert!(
            store.get(&key(1)).is_some(),
            "a refusal does not retire the credential"
        );

        let away = sent(&store, Some(1));
        store.refuse(1);
        store.insert(key(1), fetched(json!(1)), away);
        assert!(
            store.get(&key(1)).is_none(),
            "a call that departed before the refusal is not kept"
        );
    }

    #[test]
    fn concurrent_inserts_and_retirement_leave_nothing_retired() {
        let store = Arc::new(store(&json!({})));
        std::thread::scope(|scope| {
            for worker in 0..4_u8 {
                let store = Arc::clone(&store);
                scope.spawn(move || {
                    for round in 0..500_u64 {
                        let id = worker.wrapping_mul(50).wrapping_add((round % 50) as u8);
                        store.insert(
                            key(id),
                            fetched(json!(round)),
                            sent(&store, Some(round / 100)),
                        );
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

    fn clocked(overrides: &Value) -> (InProcessStore, Arc<Mutex<Now>>) {
        let clock = Arc::new(Mutex::new(Now::read()));
        let reading = Arc::clone(&clock);
        let store = InProcessStore {
            clock: Box::new(move || *reading.lock().expect("clock")),
            ..store(overrides)
        };
        (store, clock)
    }

    fn sent(store: &InProcessStore, generation: Option<u64>) -> Departure {
        store.depart(generation)
    }

    fn assert_consistent(store: &InProcessStore, entries: usize) {
        let state = store.state();
        assert_eq!(state.entries.len(), entries, "entries retained");
        assert_eq!(state.order.len(), entries, "every entry has one position");
        let bytes: usize = state.entries.values().map(|entry| entry.bytes).sum();
        assert_eq!(state.bytes, bytes, "the running total matches the entries");
    }
}
