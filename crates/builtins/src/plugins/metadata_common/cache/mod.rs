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
#[cfg(all(test, feature = "crypto-rustcrypto"))]
use praxis_policy_core::http_retry::RetryPolicy;
#[cfg(all(test, feature = "crypto-rustcrypto"))]
use praxis_policy_core::metadata_callout::MetadataCalloutErrorCode;
use praxis_policy_core::plugin::PluginConfig;
use praxis_policy_core::secrets::SecretRotationObserver;
use tokio::time::Instant;

use self::config::CacheConfig;
pub(crate) use self::flight::FlightClaim;
use self::flight::ManualFlights;
#[cfg(all(test, feature = "crypto-rustcrypto"))]
use self::flight::{Boarding, Flights};
use self::key::KeySpec;
pub(crate) use self::store::{CacheLookup, Departure, RefreshCandidate};
use self::store::{InProcessStore, MetadataCacheStore};
use super::request::CompiledRequest;
use super::{CalloutFailure, Fetched};

#[cfg(all(test, feature = "crypto-rustcrypto"))]
pub(crate) use self::flight::Call;
pub(crate) use self::key::CacheKey;

/// One source's cache.
pub(crate) struct MetadataCache {
    /// How long before its deadline a call may give up, for want of time to
    /// back off. `None` when a timed-out call must not be made again, because it
    /// may have been delivered.
    #[cfg(all(test, feature = "crypto-rustcrypto"))]
    early: Option<Duration>,
    #[cfg(all(test, feature = "crypto-rustcrypto"))]
    flights: Flights,
    manual_flights: ManualFlights,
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
            #[cfg(all(test, feature = "crypto-rustcrypto"))]
            early: request
                .retry_policy()
                .retry_delivered
                .then(|| longest_backoff(request.retry_policy())),
            #[cfg(all(test, feature = "crypto-rustcrypto"))]
            flights: Flights::default(),
            manual_flights: ManualFlights::default(),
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

    pub(crate) fn lookup(&self, key: &CacheKey) -> CacheLookup {
        self.store.lookup(key)
    }

    pub(crate) fn claim(&self, key: CacheKey, deadline: Option<Instant>) -> FlightClaim {
        self.manual_flights.claim(key, deadline)
    }

    pub(crate) fn departure(&self, generation: Option<u64>) -> Departure {
        self.store.depart(generation)
    }

    pub(crate) fn insert(&self, key: CacheKey, response: Arc<Fetched>, departure: Departure) {
        let mut canonical = Fetched::clone(&response);
        canonical.cache = MetadataCacheDisposition::Disabled;
        canonical.breaker_transition = None;
        self.store.insert(key, Arc::new(canonical), departure);
    }

    pub(crate) fn revalidate(
        &self,
        key: CacheKey,
        candidate: &RefreshCandidate,
        max_age: Option<Duration>,
        attempts: u32,
    ) -> Option<Arc<Fetched>> {
        if !self.store.revalidate(key, candidate, max_age) {
            return None;
        }
        let mut fetched = Fetched::clone(&candidate.response());
        fetched.accepted_status = http::StatusCode::NOT_MODIFIED;
        fetched.cache = MetadataCacheDisposition::Revalidated;
        fetched.attempts = attempts;
        Some(Arc::new(fetched))
    }

    pub(crate) fn stale(&self, candidate: &RefreshCandidate) -> Option<Arc<Fetched>> {
        self.store.stale(candidate).map(|response| {
            let mut fetched = Fetched::clone(&response);
            fetched.cache = MetadataCacheDisposition::Stale;
            Arc::new(fetched)
        })
    }

    pub(crate) fn invalidate_generation(&self, generation: u64) {
        self.store.refuse(generation);
    }

    /// Serve `key`, or run `call` and keep what it returns.
    ///
    /// The caller has already authorized `call`, so a hit is served only to an
    /// evaluation that could have made it. Waits until `deadline` at the latest,
    /// whoever started the call.
    #[cfg(all(test, feature = "crypto-rustcrypto"))]
    pub(crate) async fn fetch(
        &self,
        key: CacheKey,
        generation: Option<u64>,
        deadline: Option<Instant>,
        mut call: Call,
    ) -> (
        MetadataCacheDisposition,
        Result<Arc<Fetched>, CalloutFailure>,
    ) {
        let candidate = match self.store.lookup(&key) {
            CacheLookup::Fresh(response) => {
                return (MetadataCacheDisposition::Hit, Ok(response));
            },
            CacheLookup::NeedsRefresh(candidate) => Some(candidate),
            CacheLookup::Miss => None,
        };
        loop {
            let candidate = candidate.clone();
            let boarding = self.flights.board(
                key,
                deadline,
                || self.store.get(&key),
                |call| self.keeping(key, generation, candidate, call),
                call,
            );
            let (flight, theirs) = match boarding {
                Boarding::Landed(response) => {
                    return (MetadataCacheDisposition::Hit, Ok(response));
                },
                Boarding::Started(flight) => (flight, None),
                Boarding::Joined {
                    call,
                    deadline,
                    unused,
                } => (call, Some((deadline, unused))),
            };
            let result = match deadline {
                Some(deadline) => tokio::time::timeout_at(deadline, flight)
                    .await
                    .ok()
                    // A finished call is returned even to a caller that resumes
                    // too late for it.
                    .filter(|_| Instant::now() < deadline)
                    .unwrap_or(Err(timed_out())),
                None => flight.await,
            };
            match theirs {
                // Their invocation ran out, which says nothing about the source.
                Some((Some(bound), unused))
                    if matches!(&result, Err(failure) if failure.code() == MetadataCalloutErrorCode::Timeout)
                        && self.early.is_some_and(|early| {
                            bound.saturating_duration_since(Instant::now()) <= early
                        })
                        && deadline.is_none_or(|deadline| Instant::now() < deadline) =>
                {
                    call = unused;
                },
                _ => {
                    let disposition =
                        result
                            .as_ref()
                            .map_or(MetadataCacheDisposition::Miss, |fetched| {
                                match fetched.cache {
                                    MetadataCacheDisposition::Revalidated => {
                                        MetadataCacheDisposition::Revalidated
                                    },
                                    MetadataCacheDisposition::Stale => {
                                        MetadataCacheDisposition::Stale
                                    },
                                    _ => MetadataCacheDisposition::Miss,
                                }
                            });
                    return (disposition, result);
                },
            }
        }
    }

    /// Drop what a refused credential fetched. For a call made outside
    /// [`Self::fetch`], which does this itself.
    pub(crate) fn observe(
        &self,
        generation: Option<u64>,
        result: &Result<Arc<Fetched>, CalloutFailure>,
    ) {
        if let Some(generation) = generation.filter(|_| credential_refused(result)) {
            self.store.refuse(generation);
        }
    }

    /// Keep a success before anyone sees it.
    #[cfg(all(test, feature = "crypto-rustcrypto"))]
    fn keeping(
        &self,
        key: CacheKey,
        generation: Option<u64>,
        candidate: Option<RefreshCandidate>,
        call: Call,
    ) -> Call {
        let store = Arc::clone(&self.store);
        let departure = store.depart(generation);
        Box::pin(async move {
            let mut result = call.await;
            if let Ok(fetched) = &result
                && fetched.accepted_status == http::StatusCode::NOT_MODIFIED
                && let Some(candidate) = &candidate
            {
                store.revalidate(key, candidate, fetched.max_age);
                let mut revalidated = Fetched::clone(&candidate.response());
                revalidated.accepted_status = http::StatusCode::NOT_MODIFIED;
                revalidated.cache = MetadataCacheDisposition::Revalidated;
                revalidated.attempts = fetched.attempts;
                revalidated.breaker_transition = fetched.breaker_transition;
                result = Ok(Arc::new(revalidated));
            }
            if credential_refused(&result) {
                if let Some(generation) = generation {
                    store.refuse(generation);
                }
            } else if let Ok(response) = &result
                && response.cache == MetadataCacheDisposition::Disabled
            {
                store.insert(key, Arc::clone(response), departure);
            } else if result.as_ref().is_err_and(stale_eligible)
                && let Some(stale) = candidate
                    .as_ref()
                    .and_then(|candidate| store.stale(candidate))
            {
                let mut stale = Fetched::clone(&stale);
                stale.cache = MetadataCacheDisposition::Stale;
                result = Ok(Arc::new(stale));
            }
            result
        })
    }
}

#[cfg(all(test, feature = "crypto-rustcrypto"))]
fn stale_eligible(failure: &CalloutFailure) -> bool {
    matches!(
        failure.code(),
        MetadataCalloutErrorCode::Timeout
            | MetadataCalloutErrorCode::UpstreamError
            | MetadataCalloutErrorCode::Overloaded
            | MetadataCalloutErrorCode::CircuitOpen
    )
}

/// Whether the source refused the credential, answered or not.
fn credential_refused(result: &Result<Arc<Fetched>, CalloutFailure>) -> bool {
    match result {
        Ok(fetched) => fetched.accepted_status == http::StatusCode::UNAUTHORIZED,
        Err(failure) => failure.credential_refused(),
    }
}

#[cfg(all(test, feature = "crypto-rustcrypto"))]
fn longest_backoff(policy: RetryPolicy) -> Duration {
    let doublings = policy.max_attempts.saturating_sub(2).min(16);
    policy
        .initial_backoff
        .saturating_mul(1_u32 << doublings)
        .min(policy.max_backoff)
}

#[cfg(all(test, feature = "crypto-rustcrypto"))]
const fn timed_out() -> CalloutFailure {
    CalloutFailure::new(MetadataCalloutErrorCode::Timeout)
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
        let late = cache.fetch(
            key(1),
            None,
            Some(Instant::now() + Duration::from_millis(20)),
            calls.start(Ok(fetched(json!(1)))),
        );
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
    async fn a_caller_that_resumes_too_late_is_timed_out() {
        let (cache, calls) = (cache(), Upstream::held());
        let deadline = Instant::now() + Duration::from_millis(30);
        let call = calls.start(Ok(fetched(json!(1))));
        let mut late = Box::pin(cache.fetch(key(1), None, Some(deadline), call));
        assert!((&mut late).now_or_never().is_none());
        let mut prompt = Box::pin(fetch(&cache, &calls, 1));
        assert!((&mut prompt).now_or_never().is_none());

        calls.release();
        let (_, result) = prompt.await;
        assert!(result.is_ok(), "the call finished in time: {result:?}");
        tokio::time::sleep(Duration::from_millis(40)).await;
        let (_, result) = late.await;
        assert_eq!(result.err(), Some(timed_out()));
    }

    #[tokio::test]
    async fn failures_are_shared_by_waiters_and_never_kept() {
        let (cache, calls) = (cache(), Upstream::held());
        let failing = || {
            cache.fetch(
                key(1),
                None,
                None,
                calls.start(Err(CalloutFailure::new(MetadataCalloutErrorCode::Timeout))),
            )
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
    async fn a_call_that_landed_meanwhile_is_found_not_repeated() {
        let (cache, calls) = (cache(), Upstream::default());
        let boarding = cache.flights.board(
            key(1),
            None,
            || Some(fetched(json!("landed"))),
            |call| call,
            calls.start(Ok(fetched(json!("repeated")))),
        );
        assert!(matches!(boarding, Boarding::Landed(_)));
        assert_eq!(calls.started(), 0);
    }

    #[tokio::test]
    async fn a_rotation_drops_the_old_partition_even_for_a_call_in_flight() {
        let (cache, calls) = (cache(), Upstream::held());
        let mut in_flight = Box::pin(cache.fetch(
            key(1),
            Some(0),
            None,
            calls.start(Ok(fetched(json!("old")))),
        ));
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
        let ok = calls.start(Ok(fetched(json!(1))));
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
                    .fetch(key(2), Some(0), None, calls.start(Err(failure)))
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

    #[tokio::test]
    async fn an_accepted_refusal_is_returned_and_not_kept() {
        let (cache, calls) = (cache(), Upstream::default());
        let kept = calls.start(Ok(fetched(json!(1))));
        cache
            .fetch(key(1), Some(0), None, kept)
            .await
            .1
            .expect("kept");
        let refusal = Arc::new(Fetched {
            accepted_status: http::StatusCode::UNAUTHORIZED,
            ..Fetched::clone(&fetched(json!("who are you")))
        });
        let call = calls.start(Ok(refusal));
        cache
            .fetch(key(2), Some(0), None, call)
            .await
            .1
            .expect("accepted");

        assert!(
            !cache.retains(&key(1)),
            "fetched with the refused credential"
        );
        assert!(
            !cache.retains(&key(2)),
            "a refusal is not an answer to reuse"
        );
    }

    #[tokio::test]
    async fn a_call_outside_the_cache_still_reports_a_refusal() {
        let (cache, calls) = (cache(), Upstream::default());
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
        ] {
            let call = calls.start(Ok(fetched(json!(1))));
            cache
                .fetch(key(1), Some(0), None, call)
                .await
                .1
                .expect("kept");
            cache.observe(None, &result);
            assert!(cache.retains(&key(1)), "no generation identifies it");
            cache.observe(Some(0), &result);
            assert_eq!(cache.retains(&key(1)), kept, "{result:?}");
        }
    }

    #[tokio::test]
    async fn a_follower_outlives_a_leader_whose_invocation_ran_out() {
        let (cache, calls) = (cache(), Upstream::default());
        let bound = Instant::now() + Duration::from_millis(30);
        let expiring: Call = Box::pin(async move {
            tokio::time::sleep_until(bound).await;
            Err(CalloutFailure::new(MetadataCalloutErrorCode::Timeout))
        });
        let leader = cache.fetch(key(1), None, Some(bound), expiring);
        let follower = cache.fetch(
            key(1),
            None,
            Some(Instant::now() + Duration::from_secs(5)),
            calls.start(Ok(fetched(json!(1)))),
        );
        let ((_, leader), (_, follower)) = futures::join!(leader, follower);
        assert_eq!(leader.err(), Some(timed_out()));
        assert!(follower.is_ok(), "it had time left: {follower:?}");
        assert_eq!(calls.started(), 1);
    }

    #[tokio::test]
    async fn a_follower_outlives_a_leader_that_had_no_time_to_back_off() {
        let (cache, calls) = (cache(), Upstream::held());
        let bound = Some(Instant::now() + Duration::from_millis(150));
        let mut leader = Box::pin(cache.fetch(key(1), None, bound, calls.start(Err(timed_out()))));
        assert!((&mut leader).now_or_never().is_none());
        let later = Some(Instant::now() + Duration::from_secs(60));
        let mut follower =
            Box::pin(cache.fetch(key(1), None, later, calls.start(Ok(fetched(json!(1))))));
        assert!((&mut follower).now_or_never().is_none());
        calls.release();
        let ((_, leader), (_, follower)) = futures::join!(leader, follower);
        assert_eq!(leader.err(), Some(timed_out()));
        assert!(follower.is_ok(), "it had time left: {follower:?}");
        assert_eq!(calls.started(), 2);
    }

    #[tokio::test]
    async fn a_post_that_may_have_been_delivered_is_not_made_again() {
        let (cache, calls) = (cache_for("POST"), Upstream::held());
        let bound = Some(Instant::now() + Duration::from_millis(50));
        let mut leader = Box::pin(cache.fetch(key(1), None, bound, calls.start(Err(timed_out()))));
        assert!((&mut leader).now_or_never().is_none());
        let later = Some(Instant::now() + Duration::from_secs(60));
        let unused = calls.start(Ok(fetched(json!(1))));
        let mut follower = Box::pin(cache.fetch(key(1), None, later, unused));
        assert!((&mut follower).now_or_never().is_none());
        calls.release();
        let ((_, leader), (_, follower)) = futures::join!(leader, follower);
        assert_eq!(leader.err(), Some(timed_out()));
        assert_eq!(follower.err(), Some(timed_out()), "it shares the outcome");
        assert_eq!(calls.started(), 1);
    }

    #[test]
    fn the_longest_backoff_covers_every_attempt() {
        for policy in [
            RetryPolicy::none(),
            RetryPolicy::idempotent(),
            RetryPolicy::undelivered_only(),
        ] {
            let longest = longest_backoff(policy);
            for _ in 0..500 {
                for attempt in 1..policy.max_attempts {
                    assert!(policy.backoff_after(attempt) <= longest, "{policy:?}");
                }
            }
        }
    }

    #[tokio::test]
    async fn a_timeout_of_the_source_itself_is_shared_and_not_repeated() {
        let (cache, calls) = (cache(), Upstream::held());
        let later = Some(Instant::now() + Duration::from_secs(60));
        let timeout = || calls.start(Err(timed_out()));
        let mut leader = Box::pin(cache.fetch(key(1), None, later, timeout()));
        assert!((&mut leader).now_or_never().is_none());
        let mut follower = Box::pin(cache.fetch(key(1), None, later, timeout()));
        assert!((&mut follower).now_or_never().is_none());
        calls.release();
        let (_, (_, result)) = futures::join!(leader, follower);
        assert_eq!(result.err(), Some(timed_out()));
        assert_eq!(calls.started(), 1);
    }

    #[tokio::test]
    async fn finished_and_abandoned_calls_are_forgotten() {
        let (cache, calls) = (cache(), Upstream::held());
        let mut waiting: Vec<_> = (0..20)
            .map(|id| Box::pin(fetch(&cache, &calls, id)))
            .collect();
        for fetch in &mut waiting {
            assert!(fetch.now_or_never().is_none());
        }
        assert_eq!(cache.flights.aloft(), 20);
        waiting.truncate(10);
        assert_eq!(cache.flights.aloft(), 10, "nobody waits for the rest");
        calls.release();
        futures::future::join_all(waiting).await;
        assert_eq!(cache.flights.aloft(), 0);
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
            etag: None,
            max_age: None,
            attempts: 1,
            cache: MetadataCacheDisposition::Disabled,
            breaker_transition: None,
        })
    }

    fn cache() -> MetadataCache {
        cache_for("GET")
    }

    fn cache_for(method: &str) -> MetadataCache {
        let request = serde_json::from_value(json!({
            "method": method,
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
            .fetch(key(id), None, None, calls.start(Ok(fetched(json!(id)))))
            .await
    }

    /// Counts upstream calls, and holds them until released.
    #[derive(Default)]
    struct Upstream {
        dropped: Arc<AtomicUsize>,
        gate: Option<Arc<Gate>>,
        started: Arc<AtomicUsize>,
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

        /// A call counts as started once it is polled, as a request is sent.
        fn start(&self, result: Result<Arc<Fetched>, CalloutFailure>) -> Call {
            let gate = self.gate.clone();
            let started = Arc::clone(&self.started);
            let dropped = Arc::clone(&self.dropped);
            Box::pin(async move {
                started.fetch_add(1, Ordering::SeqCst);
                let _dropped = Dropped(dropped);
                if let Some(gate) = gate {
                    let opened = gate.notify.notified();
                    if !gate.open.load(Ordering::SeqCst) {
                        opened.await;
                    }
                }
                result
            })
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
