// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! A bounded response cache that one caller's answers cannot leave.

pub(crate) mod config;
mod flight;
mod key;
mod store;

use std::sync::Arc;
use std::time::Duration;

use praxis_policy_apl_core::AttributeBag;
use praxis_policy_core::extensions::MetadataCacheDisposition;
use praxis_policy_core::metadata_callout::MetadataCalloutErrorCode;
use praxis_policy_core::plugin::PluginConfig;
use praxis_policy_core::secrets::SecretRotationObserver;

use self::config::CacheConfig;
use self::flight::{Boarding, Flights};
use self::key::KeySpec;
use self::store::{InProcessStore, MetadataCacheStore, Now};
use super::request::CompiledRequest;
use super::{CalloutFailure, Fetched};

pub(crate) use self::flight::Call;
pub(crate) use self::key::CacheKey;

/// One source's cache.
pub(crate) struct MetadataCache {
    flights: Flights,
    keys: KeySpec,
    store: Arc<dyn MetadataCacheStore>,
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
        Ok(Self {
            flights: Flights::default(),
            keys,
            store: Arc::new(InProcessStore::new(config)),
        })
    }

    /// The key for one request, or `None` when it must not be cached.
    pub(crate) fn key(&self, bag: &AttributeBag, generation: Option<u64>) -> Option<CacheKey> {
        self.keys.derive(bag, generation)
    }

    /// How many template references this source's keys do not cover.
    pub(crate) fn exemptions(&self) -> u32 {
        u32::try_from(self.keys.exempt().len()).unwrap_or(u32::MAX)
    }

    /// Serve `key`, or run `start` and keep what it returns.
    ///
    /// Waits at most `remaining`, whoever started the call.
    pub(crate) async fn fetch(
        &self,
        key: CacheKey,
        generation: Option<u64>,
        remaining: Option<Duration>,
        start: impl FnOnce() -> Result<Call, CalloutFailure>,
    ) -> (
        MetadataCacheDisposition,
        Result<Arc<Fetched>, CalloutFailure>,
    ) {
        if let Some(response) = self.store.get(&key, Now::read()) {
            return (MetadataCacheDisposition::Hit, Ok(response));
        }
        let boarding = self.flights.board(
            key,
            || self.store.get(&key, Now::read()),
            || start().map(|call| self.keeping(key, generation, call)),
        );
        let flight = match boarding {
            Ok(Boarding::Landed(response)) => {
                return (MetadataCacheDisposition::Hit, Ok(response));
            },
            Ok(Boarding::Waiting(flight)) => flight,
            Err(failure) => return (MetadataCacheDisposition::Miss, Err(failure)),
        };
        let result = match remaining {
            Some(remaining) => tokio::time::timeout(remaining, flight)
                .await
                .unwrap_or(Err(CalloutFailure::new(MetadataCalloutErrorCode::Timeout))),
            None => flight.await,
        };
        (MetadataCacheDisposition::Miss, result)
    }

    /// Keep a success before anyone sees it.
    fn keeping(&self, key: CacheKey, generation: Option<u64>, call: Call) -> Call {
        let store = Arc::clone(&self.store);
        Box::pin(async move {
            let result = call.await;
            match &result {
                Ok(response) => {
                    store.insert(key, Arc::clone(response), generation, Now::read());
                },
                Err(failure) if failure.credential_refused() => {
                    if let Some(generation) = generation {
                        store.evict_credential(generation);
                    }
                },
                Err(_) => {},
            }
            result
        })
    }
}

#[cfg(test)]
impl MetadataCache {
    pub(crate) fn retains(&self, key: &CacheKey) -> bool {
        self.store.get(key, Now::read()).is_some()
    }
}

impl SecretRotationObserver for MetadataCache {
    fn rotating(&self, next: u64) {
        self.store.retire_before(next);
    }
}

#[cfg(test)]
#[expect(clippy::expect_used, reason = "tests")]
pub(crate) mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use chrono::Utc;
    use futures::FutureExt as _;
    use praxis_policy_core::extensions::AcquiredFacts;
    use serde_json::{Value, json};
    use tokio::sync::Notify;

    use super::*;
    use crate::plugins::metadata_common::ResponseCounts;
    use crate::plugins::metadata_common::response::ParsedResponse;

    #[tokio::test]
    async fn a_miss_then_a_hit_leave_the_retained_record_unchanged() {
        let (cache, calls) = (cache(), Upstream::default());
        let (first, response) = fetch(&cache, &calls, 1).await;
        let (second, hit) = fetch(&cache, &calls, 1).await;

        assert_eq!(
            (first, second),
            (
                MetadataCacheDisposition::Miss,
                MetadataCacheDisposition::Hit
            )
        );
        let response = response.expect("success");
        assert!(Arc::ptr_eq(&response, &hit.expect("success")));
        assert_eq!(
            response.response.facts.cache(),
            MetadataCacheDisposition::Disabled,
            "the stored record carries no evaluation's disposition"
        );
        assert_eq!(calls.started(), 1);
    }

    #[tokio::test]
    async fn identical_misses_share_one_call_and_both_report_a_miss() {
        let (cache, calls) = (cache(), Upstream::held());
        let mut leader = Box::pin(fetch(&cache, &calls, 1));
        assert!((&mut leader).now_or_never().is_none());
        let mut follower = Box::pin(fetch(&cache, &calls, 1));
        assert!((&mut follower).now_or_never().is_none());
        let mut other = Box::pin(fetch(&cache, &calls, 2));
        assert!((&mut other).now_or_never().is_none());
        assert_eq!(
            calls.started(),
            2,
            "only a different key starts another call"
        );

        calls.release();
        let (leader, follower, other) = futures::join!(leader, follower, other);
        for (disposition, result) in [leader, follower, other] {
            assert_eq!(disposition, MetadataCacheDisposition::Miss);
            assert!(result.is_ok(), "{result:?}");
        }
    }

    #[tokio::test]
    async fn no_waiter_leaving_cancels_the_call_for_the_rest() {
        for leaving in ["leader", "follower"] {
            let (cache, calls) = (cache(), Upstream::held());
            let mut leader = Box::pin(fetch(&cache, &calls, 1));
            assert!((&mut leader).now_or_never().is_none());
            let mut follower = Box::pin(fetch(&cache, &calls, 1));
            assert!((&mut follower).now_or_never().is_none());
            let (gone, staying) = if leaving == "leader" {
                (leader, follower)
            } else {
                (follower, leader)
            };
            drop(gone);

            calls.release();
            let (_, result) = staying.await;
            assert!(result.is_ok(), "the {leaving} left: {result:?}");
            assert_eq!(calls.started(), 1, "the call was not repeated");
        }
    }

    #[tokio::test]
    async fn a_call_everyone_left_is_dropped_and_can_start_again() {
        let (cache, calls) = (cache(), Upstream::held());
        let mut only = Box::pin(fetch(&cache, &calls, 1));
        assert!((&mut only).now_or_never().is_none());
        drop(only);
        assert_eq!(calls.dropped(), 1, "nobody waits for it");

        calls.release();
        let (_, result) = fetch(&cache, &calls, 1).await;
        assert!(result.is_ok(), "{result:?}");
        assert_eq!(calls.started(), 2);
    }

    #[tokio::test]
    async fn a_follower_waits_only_for_its_own_remaining_time() {
        let (cache, calls) = (cache(), Upstream::held());
        let mut leader = Box::pin(fetch(&cache, &calls, 1));
        assert!((&mut leader).now_or_never().is_none());
        let late = cache.fetch(key(1), None, Some(Duration::from_millis(20)), || {
            calls.start(Ok(fetched(json!(1))))
        });
        let (_, late) = tokio::time::timeout(Duration::from_secs(2), late)
            .await
            .expect("the follower gives up on its own deadline");
        assert_eq!(
            late.err().map(|failure| failure.code()),
            Some(MetadataCalloutErrorCode::Timeout)
        );

        calls.release();
        let (_, result) = leader.await;
        assert!(result.is_ok(), "the leader is unaffected: {result:?}");
    }

    #[tokio::test]
    async fn failures_are_shared_by_waiters_and_never_kept() {
        let (cache, calls) = (cache(), Upstream::held());
        let failing = || {
            cache.fetch(key(1), None, None, || {
                calls.start(Err(CalloutFailure::new(MetadataCalloutErrorCode::Timeout)))
            })
        };
        let mut leader = Box::pin(failing());
        assert!((&mut leader).now_or_never().is_none());
        let mut follower = Box::pin(failing());
        assert!((&mut follower).now_or_never().is_none());
        calls.release();
        let (leader, follower) = futures::join!(leader, follower);
        for (_, result) in [leader, follower] {
            assert_eq!(
                result.err().map(|failure| failure.code()),
                Some(MetadataCalloutErrorCode::Timeout)
            );
        }
        assert_eq!(calls.started(), 1);

        let (disposition, result) = fetch(&cache, &calls, 1).await;
        assert_eq!(disposition, MetadataCacheDisposition::Miss);
        assert!(result.is_ok(), "a failure is not an answer: {result:?}");
        assert_eq!(calls.started(), 2);
    }

    #[tokio::test]
    async fn a_call_that_could_not_start_is_not_remembered() {
        let (cache, calls) = (cache(), Upstream::default());
        let refused = CalloutFailure::new(MetadataCalloutErrorCode::RejectedDestination);
        let (_, result) = cache.fetch(key(1), None, None, || Err(refused)).await;
        assert_eq!(result.err(), Some(refused));
        let (_, result) = fetch(&cache, &calls, 1).await;
        assert!(result.is_ok(), "{result:?}");
    }

    #[tokio::test]
    async fn a_call_that_landed_meanwhile_is_found_not_repeated() {
        let (cache, calls) = (cache(), Upstream::default());
        let boarding = cache.flights.board(
            key(1),
            || Some(fetched(json!("landed"))),
            || calls.start(Ok(fetched(json!("repeated")))),
        );
        assert!(matches!(boarding, Ok(Boarding::Landed(_))));
        assert_eq!(calls.started(), 0);
    }

    #[tokio::test]
    async fn a_rotation_drops_the_old_partition_even_for_a_call_in_flight() {
        let (cache, calls) = (cache(), Upstream::held());
        let mut in_flight = Box::pin(cache.fetch(key(1), Some(0), None, || {
            calls.start(Ok(fetched(json!("old"))))
        }));
        assert!((&mut in_flight).now_or_never().is_none());
        cache.rotating(1);
        calls.release();

        let (_, result) = in_flight.await;
        assert!(result.is_ok(), "the waiting request still gets its answer");
        assert!(
            !cache.retains(&key(1)),
            "an answer fetched with the old credential is not kept"
        );
    }

    #[tokio::test]
    async fn a_refused_credential_drops_its_partition() {
        let (cache, calls) = (cache(), Upstream::default());
        let ok = || calls.start(Ok(fetched(json!(1))));
        cache
            .fetch(key(1), Some(0), None, ok)
            .await
            .1
            .expect("kept");
        let refused = CalloutFailure::new(MetadataCalloutErrorCode::AuthFailed);
        let fails = |failure| {
            let calls = &calls;
            let cache = &cache;
            async move {
                cache
                    .fetch(key(2), Some(0), None, || calls.start(Err(failure)))
                    .await
            }
        };
        fails(refused).await.1.expect_err("forbidden");
        assert!(
            cache.retains(&key(1)),
            "an authorization failure says nothing about the credential"
        );
        fails(refused.with_credential_refused())
            .await
            .1
            .expect_err("unauthorized");
        assert!(!cache.retains(&key(1)));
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

    pub(super) const fn key(id: u8) -> CacheKey {
        CacheKey::test(id)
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

    async fn fetch(
        cache: &MetadataCache,
        calls: &Upstream,
        id: u8,
    ) -> (
        MetadataCacheDisposition,
        Result<Arc<Fetched>, CalloutFailure>,
    ) {
        cache
            .fetch(key(id), None, None, || calls.start(Ok(fetched(json!(id)))))
            .await
    }

    /// Counts upstream calls, and holds them until released.
    #[derive(Default)]
    struct Upstream {
        dropped: Arc<AtomicUsize>,
        gate: Option<Arc<Gate>>,
        started: AtomicUsize,
    }

    #[derive(Default)]
    struct Gate {
        notify: Notify,
        open: std::sync::atomic::AtomicBool,
    }

    struct Dropped(Arc<AtomicUsize>);

    impl Drop for Dropped {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    impl Upstream {
        fn held() -> Self {
            Self {
                gate: Some(Arc::default()),
                ..Self::default()
            }
        }

        #[expect(
            clippy::unnecessary_wraps,
            reason = "matches the signature the cache starts calls with"
        )]
        fn start(
            &self,
            result: Result<Arc<Fetched>, CalloutFailure>,
        ) -> Result<Call, CalloutFailure> {
            self.started.fetch_add(1, Ordering::SeqCst);
            let gate = self.gate.clone();
            let dropped = Dropped(Arc::clone(&self.dropped));
            Ok(Box::pin(async move {
                let _dropped = dropped;
                if let Some(gate) = gate {
                    let opened = gate.notify.notified();
                    if !gate.open.load(Ordering::SeqCst) {
                        opened.await;
                    }
                }
                result
            }))
        }

        fn release(&self) {
            if let Some(gate) = &self.gate {
                gate.open.store(true, Ordering::SeqCst);
                gate.notify.notify_waiters();
            }
        }

        fn started(&self) -> usize {
            self.started.load(Ordering::SeqCst)
        }

        fn dropped(&self) -> usize {
            self.dropped.load(Ordering::SeqCst)
        }
    }
}
