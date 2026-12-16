// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! A bounded response cache that one caller's answers cannot leave.

pub(crate) mod config;
mod flight;
mod key;
mod store;
#[cfg(feature = "valkey")]
mod valkey;

use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use praxis_policy_apl_core::AttributeBag;
use praxis_policy_core::extensions::MetadataCacheDisposition;
use praxis_policy_core::plugin::PluginConfig;
use praxis_policy_core::secrets::SecretRotationObserver;
use tokio::sync::{RwLock, RwLockReadGuard};
use tokio::time::Instant;

use self::config::{CacheConfig, OversizeBehavior};
pub(crate) use self::flight::FlightClaim;
use self::flight::Flights;
use self::key::KeySpec;
pub(crate) use self::store::{CacheLookup, Departure, PreparedCacheEntry, RefreshCandidate};
use self::store::{InProcessStore, MetadataCacheStore};
use super::request::CompiledRequest;
use super::{CalloutFailure, Fetched};

pub(crate) use self::key::CacheKey;

/// One source's cache.
pub(crate) struct MetadataCache {
    flights: Flights,
    keys: KeySpec,
    store: Arc<dyn MetadataCacheStore>,
    max_entry_bytes: usize,
    max_bytes: usize,
    on_oversize: OversizeBehavior,
    shared: bool,
    invalidation: RwLock<()>,
    fence: Mutex<Fence>,
}

/// Why the cache is refusing reads and fills.
#[derive(Debug, Default)]
struct Fence {
    /// Invalidations started and not yet finished.
    pending: usize,
    /// The last invalidation to finish did not commit.
    failed: bool,
}

/// One invalidation in flight. Dropping it unfinished, as a cancelled
/// evaluation does, leaves the cache fenced for a later retry.
struct PendingInvalidation<'a> {
    cache: &'a MetadataCache,
    /// Whether committing it lifts an earlier failure's fence. A per-key
    /// withdrawal does not cover what a failed namespace invalidation missed.
    clears: bool,
    finished: bool,
}

impl<'a> PendingInvalidation<'a> {
    fn start(cache: &'a MetadataCache) -> Self {
        Self::fenced(cache, true)
    }

    fn withdrawal(cache: &'a MetadataCache) -> Self {
        Self::fenced(cache, false)
    }

    fn fenced(cache: &'a MetadataCache, clears: bool) -> Self {
        cache.fence().pending += 1;
        Self {
            cache,
            clears,
            finished: false,
        }
    }

    /// Claim the retry of a failed invalidation, unless one is already running.
    fn retry(cache: &'a MetadataCache) -> Option<Self> {
        let mut fence = cache.fence();
        if !fence.failed || fence.pending > 0 {
            return None;
        }
        fence.pending += 1;
        Some(Self {
            cache,
            clears: true,
            finished: false,
        })
    }

    fn finish(mut self, committed: bool) {
        self.finished = true;
        let mut fence = self.cache.fence();
        fence.pending = fence.pending.saturating_sub(1);
        if !committed {
            fence.failed = true;
        } else if self.clears {
            fence.failed = false;
        }
    }
}

impl Drop for PendingInvalidation<'_> {
    fn drop(&mut self) {
        if !self.finished {
            let mut fence = self.cache.fence();
            fence.pending = fence.pending.saturating_sub(1);
            fence.failed = true;
        }
    }
}

impl MetadataCache {
    pub(crate) fn compile(
        config: &CacheConfig,
        request: &CompiledRequest,
        auth_secret: Option<&str>,
        plugin: &PluginConfig,
    ) -> Result<Self, String> {
        let keys = KeySpec::compile(config, request, auth_secret, plugin)?;
        for (reference, reason) in keys.exempt() {
            tracing::warn!(
                target: "praxis_policy::metadata_callout",
                plugin = %plugin.name,
                reference = %reference,
                reason = %reason,
                "cache key does not cover a template reference"
            );
        }
        let store: Arc<dyn MetadataCacheStore> = if config.store.is_some() {
            #[cfg(feature = "valkey")]
            {
                Arc::new(valkey::ValkeyMetadataStore::new(
                    config,
                    &keys.shared_namespace()?,
                )?)
            }
            #[cfg(not(feature = "valkey"))]
            {
                return Err("`cache.store.kind: valkey` requires the `valkey` feature".to_owned());
            }
        } else {
            Arc::new(InProcessStore::new(config))
        };
        Ok(Self {
            flights: Flights::default(),
            keys,
            store,
            max_entry_bytes: config.max_entry_bytes.min(config.max_bytes),
            max_bytes: config.max_bytes,
            on_oversize: config.on_oversize,
            shared: config.store.is_some(),
            invalidation: RwLock::new(()),
            fence: Mutex::new(Fence::default()),
        })
    }

    /// The key for one request, or `None` when it must not be cached.
    pub(crate) fn key(
        &self,
        bag: &AttributeBag,
        generation: Option<u64>,
        shared_hmac_secret: Option<&str>,
        credential_value: Option<&str>,
    ) -> Option<CacheKey> {
        self.keys
            .derive(bag, generation, shared_hmac_secret, credential_value)
    }

    pub(crate) fn shared_hmac_secret(&self) -> Option<&str> {
        self.keys.shared_hmac_secret()
    }

    /// How many template references this source's keys do not cover.
    pub(crate) fn exemptions(&self) -> u32 {
        u32::try_from(self.keys.exempt().len()).unwrap_or(u32::MAX)
    }

    pub(crate) async fn lookup(&self, key: &CacheKey) -> Result<CacheLookup, String> {
        let _guard = self.cache_access().await?;
        self.store.lookup(key).await
    }

    pub(crate) fn claim(&self, key: CacheKey, deadline: Option<Instant>) -> FlightClaim {
        self.flights.claim(key, deadline)
    }

    pub(crate) async fn departure(&self, generation: Option<u64>) -> Option<Departure> {
        let _guard = match self.cache_access().await {
            Ok(guard) => guard,
            Err(error) => {
                tracing::warn!(
                    target: "praxis_policy::metadata_callout",
                    error = %error,
                    "metadata cache is fenced; bypassing this cache write"
                );
                return None;
            },
        };
        match self.store.depart(generation).await {
            Ok(departure) => Some(departure),
            Err(error) => {
                tracing::warn!(
                    target: "praxis_policy::metadata_callout",
                    error = %error,
                    "metadata cache departure failed; bypassing this cache write"
                );
                None
            },
        }
    }

    pub(crate) async fn insert(
        &self,
        key: CacheKey,
        response: Arc<Fetched>,
        departure: Departure,
        prepared: PreparedCacheEntry,
    ) -> Result<(), String> {
        let _guard = self.cache_access().await?;
        self.store.insert(key, response, departure, prepared).await
    }

    pub(crate) fn prepare(
        &self,
        response: &Fetched,
        generation: Option<u64>,
    ) -> Result<PreparedCacheEntry, String> {
        self.store.prepare(response, generation)
    }

    pub(crate) fn is_oversize(&self, prepared: &PreparedCacheEntry) -> bool {
        prepared.entry_bytes > self.max_entry_bytes || prepared.retained_bytes > self.max_bytes
    }

    pub(crate) const fn oversize_behavior(&self) -> OversizeBehavior {
        self.on_oversize
    }

    pub(crate) async fn revalidate(
        &self,
        key: CacheKey,
        candidate: &RefreshCandidate,
        max_age: Option<Duration>,
    ) -> Result<Option<Arc<Fetched>>, String> {
        let _guard = self.cache_access().await?;
        if !self.store.revalidate(key, candidate, max_age).await? {
            return Ok(None);
        }
        let mut fetched = Fetched::clone(&candidate.response());
        fetched.accepted_status = http::StatusCode::NOT_MODIFIED;
        fetched.cache = MetadataCacheDisposition::Revalidated;
        Ok(Some(Arc::new(fetched)))
    }

    pub(crate) async fn stale(
        &self,
        candidate: &RefreshCandidate,
    ) -> Result<Option<Arc<Fetched>>, String> {
        let _guard = self.cache_access().await?;
        Ok(self.store.stale(candidate).await?.map(|response| {
            let mut fetched = Fetched::clone(&response);
            fetched.cache = MetadataCacheDisposition::Stale;
            Arc::new(fetched)
        }))
    }

    /// Drop the response under `key` after the source refused it outright.
    pub(crate) async fn forget(&self, key: &CacheKey) -> Result<(), String> {
        // Not `cache_access`: a fence from another invalidation must not skip
        // this withdrawal, or the refused answer outlives that fence.
        let guard = self.invalidation.read().await;
        // Fenced from the start, so a cancelled withdrawal cannot leave the
        // refused answer readable.
        let pending = PendingInvalidation::withdrawal(self);
        match self.store.forget(key).await {
            Ok(()) => {
                pending.finish(true);
                Ok(())
            },
            Err(error) => {
                // The key may still be readable on another replica. Stay
                // fenced, then advance the shared namespace epoch as a durable
                // fallback before allowing reads again.
                pending.finish(false);
                drop(guard);
                match self.invalidate_all().await {
                    Ok(()) => {
                        tracing::warn!(
                            target: "praxis_policy::metadata_callout",
                            error = %error,
                            "per-key metadata cache withdrawal failed; invalidated the namespace"
                        );
                        Ok(())
                    },
                    Err(invalidation_error) => Err(format!(
                        "metadata cache withdrawal and namespace invalidation failed: {error}; {invalidation_error}"
                    )),
                }
            },
        }
    }

    pub(crate) async fn invalidate_generation(&self, generation: u64) -> Result<(), String> {
        self.invalidate(
            PendingInvalidation::start(self),
            self.store.refuse(generation),
        )
        .await
    }

    /// Drop what a refused credential fetched.
    pub(crate) async fn observe(
        &self,
        generation: Option<u64>,
        result: &Result<Arc<Fetched>, CalloutFailure>,
    ) {
        if let Some(generation) = generation.filter(|_| credential_refused(result)) {
            if let Err(error) = self.invalidate_generation(generation).await {
                tracing::warn!(
                    target: "praxis_policy::metadata_callout",
                    error = %error,
                    "metadata cache refusal could not be committed; cache remains fenced"
                );
                if let Err(fallback_error) = self.invalidate_all().await {
                    tracing::warn!(
                        target: "praxis_policy::metadata_callout",
                        error = %fallback_error,
                        "metadata cache namespace invalidation also failed"
                    );
                }
            }
        } else if self.shared && credential_refused(result) {
            if let Err(error) = self.invalidate_all().await {
                tracing::warn!(
                    target: "praxis_policy::metadata_callout",
                    error = %error,
                    "metadata cache refusal could not be committed; cache remains fenced"
                );
            }
        } else if let Some(pending) = PendingInvalidation::retry(self)
            && let Err(error) = self.invalidate(pending, self.store.invalidate_all()).await
        {
            tracing::warn!(
                target: "praxis_policy::metadata_callout",
                error = %error,
                "metadata cache remains fenced after an invalidation failure"
            );
        }
    }

    async fn cache_access(&self) -> Result<RwLockReadGuard<'_, ()>, String> {
        let guard = self.invalidation.read().await;
        if self.is_fenced() {
            return Err("metadata cache is fenced by an uncommitted invalidation".to_owned());
        }
        Ok(guard)
    }

    async fn invalidate_all(&self) -> Result<(), String> {
        self.invalidate(
            PendingInvalidation::start(self),
            self.store.invalidate_all(),
        )
        .await
    }

    /// Fence, wait out the reads and fills already admitted, then run `work`
    /// without the lock, so a slow store stalls only this call: lookups that
    /// arrive meanwhile see the fence and bypass the cache.
    async fn invalidate(
        &self,
        pending: PendingInvalidation<'_>,
        work: impl Future<Output = Result<(), String>>,
    ) -> Result<(), String> {
        drop(self.invalidation.write().await);
        let result = work.await;
        pending.finish(result.is_ok());
        result
    }

    fn fence(&self) -> MutexGuard<'_, Fence> {
        self.fence
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn is_fenced(&self) -> bool {
        let fence = self.fence();
        fence.pending > 0 || fence.failed
    }
}

/// Whether the source refused the credential, answered or not.
fn credential_refused(result: &Result<Arc<Fetched>, CalloutFailure>) -> bool {
    match result {
        Ok(fetched) => fetched.accepted_status == http::StatusCode::UNAUTHORIZED,
        Err(failure) => failure.credential_refused(),
    }
}

#[cfg(all(test, feature = "crypto-rustcrypto"))]
impl MetadataCache {
    pub(crate) fn retains(&self, key: &CacheKey) -> bool {
        self.store.get(key).is_some()
    }
}

impl SecretRotationObserver for MetadataCache {
    fn rotating(&self, next: u64) {
        self.store.retire_before(next);
    }
}

#[cfg(all(test, feature = "crypto-rustcrypto"))]
#[expect(clippy::expect_used, reason = "tests")]
pub(crate) mod tests {
    use chrono::Utc;
    use praxis_policy_core::extensions::AcquiredFacts;
    use praxis_policy_core::metadata_callout::MetadataCalloutErrorCode;
    use serde_json::{Value, json};

    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use super::*;
    use crate::plugins::metadata_common::ResponseCounts;
    use crate::plugins::metadata_common::response::ParsedResponse;

    struct FaultStore {
        inner: Arc<dyn MetadataCacheStore>,
        fail_forget: AtomicBool,
        fail_refuse: AtomicBool,
        fail_invalidate_all: AtomicBool,
        stall_insert: AtomicBool,
        fail_depart: AtomicBool,
        stall_refuse: AtomicBool,
        stall_forget: AtomicBool,
        invalidate_all_calls: AtomicUsize,
    }

    #[async_trait::async_trait]
    impl MetadataCacheStore for FaultStore {
        fn prepare(
            &self,
            response: &Fetched,
            generation: Option<u64>,
        ) -> Result<PreparedCacheEntry, String> {
            self.inner.prepare(response, generation)
        }

        fn get(&self, key: &CacheKey) -> Option<Arc<Fetched>> {
            self.inner.get(key)
        }

        async fn lookup(&self, key: &CacheKey) -> Result<CacheLookup, String> {
            self.inner.lookup(key).await
        }

        async fn depart(&self, generation: Option<u64>) -> Result<Departure, String> {
            if self.fail_depart.load(Ordering::Relaxed) {
                return Err("injected departure failure".to_owned());
            }
            self.inner.depart(generation).await
        }

        async fn insert(
            &self,
            key: CacheKey,
            response: Arc<Fetched>,
            departure: Departure,
            prepared: PreparedCacheEntry,
        ) -> Result<(), String> {
            if self.stall_insert.load(Ordering::Relaxed) {
                std::future::pending::<()>().await;
            }
            self.inner.insert(key, response, departure, prepared).await
        }

        async fn revalidate(
            &self,
            key: CacheKey,
            candidate: &RefreshCandidate,
            max_age: Option<Duration>,
        ) -> Result<bool, String> {
            self.inner.revalidate(key, candidate, max_age).await
        }

        async fn stale(
            &self,
            candidate: &RefreshCandidate,
        ) -> Result<Option<Arc<Fetched>>, String> {
            self.inner.stale(candidate).await
        }

        fn retire_before(&self, next: u64) {
            self.inner.retire_before(next);
        }

        async fn refuse(&self, generation: u64) -> Result<(), String> {
            if self.stall_refuse.load(Ordering::Relaxed) {
                std::future::pending::<()>().await;
            }
            if self.fail_refuse.load(Ordering::Relaxed) {
                return Err("injected refusal failure".to_owned());
            }
            self.inner.refuse(generation).await
        }

        async fn invalidate_all(&self) -> Result<(), String> {
            self.invalidate_all_calls.fetch_add(1, Ordering::Relaxed);
            if self.fail_invalidate_all.load(Ordering::Relaxed) {
                return Err("injected namespace invalidation failure".to_owned());
            }
            self.inner.invalidate_all().await
        }

        async fn forget(&self, key: &CacheKey) -> Result<(), String> {
            if self.stall_forget.load(Ordering::Relaxed) {
                std::future::pending::<()>().await;
            }
            if self.fail_forget.swap(false, Ordering::Relaxed) {
                return Err("injected per-key withdrawal failure".to_owned());
            }
            self.inner.forget(key).await
        }
    }

    fn inject_failures(cache: &mut MetadataCache) -> Arc<FaultStore> {
        let store = Arc::new(FaultStore {
            inner: Arc::clone(&cache.store),
            fail_forget: AtomicBool::new(false),
            fail_refuse: AtomicBool::new(false),
            fail_invalidate_all: AtomicBool::new(false),
            stall_insert: AtomicBool::new(false),
            fail_depart: AtomicBool::new(false),
            stall_refuse: AtomicBool::new(false),
            stall_forget: AtomicBool::new(false),
            invalidate_all_calls: AtomicUsize::new(0),
        });
        let erased_store = Arc::clone(&store);
        let trait_store: Arc<dyn MetadataCacheStore> = erased_store;
        cache.store = trait_store;
        store
    }

    /// Make every departure from `cache` fail, as an unreachable store would.
    pub(crate) fn fail_departures(cache: &mut MetadataCache) {
        inject_failures(cache)
            .fail_depart
            .store(true, Ordering::Relaxed);
    }

    /// Make every insert into `cache` hang, as a stalled shared store would.
    pub(crate) fn stall_inserts(cache: &mut MetadataCache) {
        inject_failures(cache)
            .stall_insert
            .store(true, Ordering::Relaxed);
    }

    #[test]
    fn a_kept_record_carries_no_evaluation_disposition() {
        let cache = cache();
        let mut response = Fetched::clone(&fetched(json!(1)));
        response.cache = MetadataCacheDisposition::Miss;
        let response = Arc::new(response);
        let prepared = cache
            .prepare(&response, Some(0))
            .expect("prepare cache entry");
        futures::executor::block_on(cache.insert(
            key(1),
            response,
            departure(&cache, Some(0)),
            prepared,
        ))
        .expect("cache insert");

        let first = fresh(&cache, 1);
        let second = fresh(&cache, 1);
        assert!(Arc::ptr_eq(&first, &second), "a hit serves the kept record");
        assert_eq!(first.cache, MetadataCacheDisposition::Disabled);
        assert_eq!(
            first.response.facts.cache(),
            MetadataCacheDisposition::Disabled,
            "the stored record carries no evaluation's disposition"
        );
    }

    #[test]
    fn only_a_refusal_drops_what_the_credential_fetched() {
        let refusal = Arc::new(Fetched {
            accepted_status: http::StatusCode::UNAUTHORIZED,
            ..Fetched::clone(&fetched(json!("who are you")))
        });
        for (result, kept) in [
            (
                Err(CalloutFailure::new(MetadataCalloutErrorCode::AuthFailed)),
                true,
            ),
            (
                Err(CalloutFailure::new(MetadataCalloutErrorCode::AuthFailed)
                    .with_credential_refused()),
                false,
            ),
            (Ok(refusal), false),
        ] {
            let cache = cache();
            let response = fetched(json!(1));
            let prepared = cache
                .prepare(&response, Some(0))
                .expect("prepare cache entry");
            futures::executor::block_on(cache.insert(
                key(1),
                response,
                departure(&cache, Some(0)),
                prepared,
            ))
            .expect("cache insert");
            futures::executor::block_on(cache.observe(None, &result));
            assert!(cache.retains(&key(1)), "no generation identifies it");
            futures::executor::block_on(cache.observe(Some(0), &result));
            assert_eq!(cache.retains(&key(1)), kept, "{result:?}");
        }
    }

    #[test]
    fn shared_refusal_without_a_local_generation_invalidates_the_namespace() {
        let mut cache = cache();
        cache.shared = true;
        let response = fetched(json!(1));
        let prepared = cache.prepare(&response, None).expect("prepare cache entry");
        futures::executor::block_on(cache.insert(
            key(1),
            response,
            departure(&cache, None),
            prepared,
        ))
        .expect("cache insert");
        let refusal = Err(
            CalloutFailure::new(MetadataCalloutErrorCode::AuthFailed).with_credential_refused()
        );

        futures::executor::block_on(cache.observe(None, &refusal));

        assert!(!cache.retains(&key(1)), "shared refusal clears all records");
    }

    #[test]
    fn a_fenced_cache_bypasses_records_until_invalidation_succeeds() {
        let cache = cache();
        let response = fetched(json!(1));
        let prepared = cache
            .prepare(&response, Some(0))
            .expect("prepare cache entry");
        futures::executor::block_on(cache.insert(
            key(1),
            response,
            departure(&cache, Some(0)),
            prepared,
        ))
        .expect("cache insert");
        cache.fence().failed = true;

        assert!(
            futures::executor::block_on(cache.lookup(&key(1))).is_err(),
            "a failed invalidation fences the retained response"
        );
        assert!(
            futures::executor::block_on(cache.departure(Some(0))).is_none(),
            "fills cannot start while fenced"
        );

        futures::executor::block_on(cache.invalidate_all()).expect("retry invalidation");

        assert!(matches!(
            futures::executor::block_on(cache.lookup(&key(1))).expect("cache lookup"),
            CacheLookup::Miss
        ));
    }

    #[test]
    fn failed_per_key_withdrawal_falls_back_to_namespace_invalidation() {
        let mut cache = cache();
        let response = fetched(json!(1));
        let prepared = cache
            .prepare(&response, Some(0))
            .expect("prepare cache entry");
        futures::executor::block_on(cache.insert(
            key(1),
            response,
            departure(&cache, Some(0)),
            prepared,
        ))
        .expect("cache insert");
        let store = inject_failures(&mut cache);
        store.fail_forget.store(true, Ordering::Relaxed);

        futures::executor::block_on(cache.forget(&key(1))).expect("namespace fallback");

        assert!(
            !cache.retains(&key(1)),
            "the withdrawn value is unavailable"
        );
        assert!(
            !cache.is_fenced(),
            "successful fallback permits cache use again"
        );
    }

    #[test]
    fn failed_refusal_invalidation_keeps_the_cache_fenced_until_recovery() {
        let mut cache = cache();
        let response = fetched(json!(1));
        let prepared = cache
            .prepare(&response, Some(0))
            .expect("prepare cache entry");
        futures::executor::block_on(cache.insert(
            key(1),
            response,
            departure(&cache, Some(0)),
            prepared,
        ))
        .expect("cache insert");
        let store = inject_failures(&mut cache);
        store.fail_refuse.store(true, Ordering::Relaxed);
        store.fail_invalidate_all.store(true, Ordering::Relaxed);
        let refusal = Err(
            CalloutFailure::new(MetadataCalloutErrorCode::AuthFailed).with_credential_refused()
        );

        futures::executor::block_on(cache.observe(Some(0), &refusal));

        assert!(cache.is_fenced());
        assert!(futures::executor::block_on(cache.lookup(&key(1))).is_err());

        store.fail_refuse.store(false, Ordering::Relaxed);
        store.fail_invalidate_all.store(false, Ordering::Relaxed);
        futures::executor::block_on(cache.observe(None, &Ok(fetched(json!(2)))));

        assert!(!cache.is_fenced());
        assert!(!cache.retains(&key(1)), "recovery clears the old value");
    }

    #[test]
    fn failed_refusal_epoch_uses_namespace_invalidation_before_unfencing() {
        let mut cache = cache();
        let response = fetched(json!(1));
        let prepared = cache
            .prepare(&response, Some(0))
            .expect("prepare cache entry");
        futures::executor::block_on(cache.insert(
            key(1),
            response,
            departure(&cache, Some(0)),
            prepared,
        ))
        .expect("cache insert");
        let store = inject_failures(&mut cache);
        store.fail_refuse.store(true, Ordering::Relaxed);
        let refusal = Err(
            CalloutFailure::new(MetadataCalloutErrorCode::AuthFailed).with_credential_refused()
        );

        futures::executor::block_on(cache.observe(Some(0), &refusal));

        assert!(!cache.is_fenced());
        assert!(!cache.retains(&key(1)), "the fallback removed old records");
    }

    fn retained(cache: &MetadataCache) {
        let response = fetched(json!(1));
        let prepared = cache
            .prepare(&response, Some(0))
            .expect("prepare cache entry");
        futures::executor::block_on(cache.insert(
            key(1),
            response,
            departure(cache, Some(0)),
            prepared,
        ))
        .expect("cache insert");
    }

    #[tokio::test]
    async fn a_stalled_invalidation_does_not_hold_up_lookups() {
        let mut cache = cache();
        retained(&cache);
        let store = inject_failures(&mut cache);
        store.stall_refuse.store(true, Ordering::Relaxed);
        let cache = Arc::new(cache);
        let refusal = Err(
            CalloutFailure::new(MetadataCalloutErrorCode::AuthFailed).with_credential_refused()
        );
        let invalidating = tokio::spawn({
            let cache = Arc::clone(&cache);
            async move { cache.observe(Some(0), &refusal).await }
        });
        tokio::task::yield_now().await;
        let lookup = tokio::time::timeout(Duration::from_secs(1), cache.lookup(&key(1)))
            .await
            .expect("a lookup is not queued behind the store I/O");
        assert!(lookup.is_err(), "the pending invalidation fences reads");

        invalidating.abort();
        assert!(invalidating.await.is_err_and(|error| error.is_cancelled()));
        assert!(cache.is_fenced(), "a cancelled invalidation stays fenced");
        store.stall_refuse.store(false, Ordering::Relaxed);
        cache.observe(None, &Ok(fetched(json!(2)))).await;
        assert!(
            !cache.is_fenced(),
            "the next evaluation retries and commits"
        );
        assert!(!cache.retains(&key(1)), "the retry removed the old value");
    }

    #[tokio::test]
    async fn a_cancelled_withdrawal_keeps_the_answer_unreadable() {
        let mut cache = cache();
        retained(&cache);
        let store = inject_failures(&mut cache);
        store.stall_forget.store(true, Ordering::Relaxed);

        let withdrawn =
            tokio::time::timeout(Duration::from_millis(20), cache.forget(&key(1))).await;
        assert!(
            withdrawn.is_err(),
            "the withdrawal was cancelled mid-flight"
        );
        assert!(
            cache.lookup(&key(1)).await.is_err(),
            "the refused answer cannot be read after a cancelled withdrawal"
        );
    }

    #[tokio::test]
    async fn a_withdrawal_runs_while_another_invalidation_is_pending() {
        let cache = cache();
        retained(&cache);
        let other = PendingInvalidation::withdrawal(&cache);
        cache
            .forget(&key(1))
            .await
            .expect("a pending invalidation does not skip this withdrawal");
        assert!(!cache.retains(&key(1)), "the refused answer is gone");
        other.finish(true);
        assert!(!cache.is_fenced());
    }

    #[tokio::test]
    async fn only_one_fence_retry_runs_at_a_time() {
        let mut cache = cache();
        let store = inject_failures(&mut cache);
        cache.fence().failed = true;
        let held = PendingInvalidation::retry(&cache).expect("first retry claim");
        cache.observe(None, &Ok(fetched(json!(1)))).await;
        assert_eq!(
            store.invalidate_all_calls.load(Ordering::Relaxed),
            0,
            "a retry in flight is not repeated by the next evaluation"
        );
        held.finish(true);
        assert!(!cache.is_fenced());
    }

    #[test]
    fn a_volatile_source_is_kept_for_at_most_thirty_seconds() {
        for (ttl, volatile, expected) in [(600, true, 30), (10, true, 10), (600, false, 600)] {
            let config = cache_config(&json!({"ttl_seconds": ttl, "volatile": volatile}));
            assert_eq!(config.ttl_seconds(), expected);
        }
    }

    // -----------------------------------------------------------------------------
    // Test Utilities
    // -----------------------------------------------------------------------------

    pub(super) fn cache_config(overrides: &Value) -> CacheConfig {
        let mut config = json!({
            "key": ["meta.entity_name"],
            "scope": {
                "principal": "subject.id",
                "tenant": "claim.tenant",
                "credential": "secret.source-key"
            }
        });
        config
            .as_object_mut()
            .expect("config")
            .extend(overrides.as_object().expect("overrides").clone());
        serde_json::from_value(config).expect("cache config")
    }

    fn fresh(cache: &MetadataCache, id: u8) -> Arc<Fetched> {
        match futures::executor::block_on(cache.lookup(&key(id))).expect("cache lookup") {
            CacheLookup::Fresh(response) => Some(response),
            CacheLookup::NeedsRefresh(_) | CacheLookup::Miss => None,
        }
        .expect("kept and fresh")
    }

    pub(super) const fn key(id: u8) -> CacheKey {
        CacheKey::test(id)
    }

    fn departure(cache: &MetadataCache, generation: Option<u64>) -> Departure {
        futures::executor::block_on(cache.departure(generation)).expect("cache departure")
    }

    pub(crate) fn fetched(value: Value) -> Arc<Fetched> {
        Arc::new(Fetched {
            accepted_status: http::StatusCode::OK,
            response: ParsedResponse {
                counts: ResponseCounts::default(),
                facts: AcquiredFacts::success(
                    value,
                    Utc::now(),
                    MetadataCacheDisposition::Disabled,
                ),
            },
            etag: None,
            max_age: None,
            attempts: 1,
            cache: MetadataCacheDisposition::Disabled,
            breaker_transition: None,
        })
    }

    fn cache() -> MetadataCache {
        let request = serde_json::from_value(json!({
            "method": "GET",
            "url": "https://metadata.example",
            "path_segments": ["{meta.entity_name}"]
        }))
        .expect("request");
        let plugin = PluginConfig {
            capabilities: ["read_subject", "read_claims"].map(str::to_owned).into(),
            ..PluginConfig::default()
        };
        let compiled = CompiledRequest::compile(
            &request,
            &plugin.capabilities,
            false,
            &std::collections::BTreeSet::new(),
        )
        .expect("compiles");
        MetadataCache::compile(
            &cache_config(&json!({})),
            &compiled,
            Some("source-key"),
            &plugin,
        )
        .expect("cache")
    }
}

#[cfg(all(test, feature = "fips"))]
#[expect(clippy::expect_used, reason = "tests")]
mod fips_tests {
    use std::collections::BTreeSet;

    use serde_json::json;

    use super::*;

    #[test]
    fn a_backend_without_hmac_refuses_the_cache() {
        let request = serde_json::from_value(json!({
            "method": "GET",
            "url": "https://metadata.example"
        }))
        .expect("request");
        let plugin = PluginConfig::default();
        let compiled =
            CompiledRequest::compile(&request, &plugin.capabilities, false, &BTreeSet::new())
                .expect("compiles");
        let invariant = json!({"invariant": true, "reason": "public"});
        let config: CacheConfig = serde_json::from_value(json!({
            "key": [],
            "scope": {"principal": invariant, "tenant": invariant, "credential": invariant}
        }))
        .expect("config");
        let error = MetadataCache::compile(&config, &compiled, None, &plugin)
            .err()
            .expect("there is no HMAC to key with");
        assert!(error.contains("cannot be keyed"), "{error}");
    }
}
