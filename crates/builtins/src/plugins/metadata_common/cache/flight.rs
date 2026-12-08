// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use tokio::sync::Notify;
use tokio::time::Instant;

use super::key::CacheKey;
use crate::plugins::metadata_common::{CalloutFailure, Fetched};

fn lock_value<T>(value: &Mutex<T>) -> MutexGuard<'_, T> {
    value.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Upstream calls in progress, so identical misses share one.
///
/// The leader makes the call; followers wait for its result. A leader that
/// leaves before finishing marks its flight cancelled, so a follower with
/// time left may claim the key again.
pub(crate) struct Flights(Arc<Mutex<HashMap<CacheKey, Arc<Flight>>>>);

impl Default for Flights {
    fn default() -> Self {
        Self(Arc::new(Mutex::new(HashMap::new())))
    }
}

pub(crate) struct Flight {
    result: Mutex<Option<Result<Arc<Fetched>, CalloutFailure>>>,
    notify: Notify,
    leader_deadline: Option<Instant>,
    cancelled: AtomicBool,
}

pub(crate) enum FlightClaim {
    Leader(FlightLeader),
    Follower {
        flight: Arc<Flight>,
        leader_deadline: Option<Instant>,
    },
}

pub(crate) struct FlightLeader {
    key: CacheKey,
    flight: Arc<Flight>,
    flights: Arc<Mutex<HashMap<CacheKey, Arc<Flight>>>>,
    completed: bool,
}

impl Flights {
    pub(crate) fn claim(&self, key: CacheKey, deadline: Option<Instant>) -> FlightClaim {
        let mut flights = lock_value(&self.0);
        if let Some(flight) = flights.get(&key) {
            return FlightClaim::Follower {
                flight: Arc::clone(flight),
                leader_deadline: flight.leader_deadline,
            };
        }
        let flight = Arc::new(Flight {
            result: Mutex::new(None),
            notify: Notify::new(),
            leader_deadline: deadline,
            cancelled: AtomicBool::new(false),
        });
        flights.insert(key, Arc::clone(&flight));
        FlightClaim::Leader(FlightLeader {
            key,
            flight,
            flights: Arc::clone(&self.0),
            completed: false,
        })
    }
}

impl Flight {
    pub(crate) async fn wait(&self) -> Result<Arc<Fetched>, CalloutFailure> {
        loop {
            let notified = self.notify.notified();
            let result = lock_value(&self.result).clone();
            if let Some(result) = result {
                return result;
            }
            notified.await;
        }
    }

    pub(crate) fn cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Acquire)
    }
}

impl FlightLeader {
    /// Publish `result`. The flight leaves the map first, so a follower that
    /// claims again after waking starts a new flight.
    pub(crate) fn complete(mut self, result: Result<Arc<Fetched>, CalloutFailure>) {
        lock_value(&self.flights).remove(&self.key);
        *lock_value(&self.flight.result) = Some(result);
        self.flight.notify.notify_waiters();
        self.completed = true;
    }
}

impl Drop for FlightLeader {
    fn drop(&mut self) {
        if self.completed {
            return;
        }
        lock_value(&self.flights).remove(&self.key);
        self.flight.cancelled.store(true, Ordering::Release);
        *lock_value(&self.flight.result) = Some(Err(CalloutFailure::new(
            praxis_policy_core::metadata_callout::MetadataCalloutErrorCode::UpstreamError,
        )));
        self.flight.notify.notify_waiters();
    }
}

#[cfg(all(test, feature = "crypto-rustcrypto"))]
impl Flights {
    fn aloft(&self) -> usize {
        lock_value(&self.0).len()
    }
}

#[cfg(all(test, feature = "crypto-rustcrypto"))]
#[expect(clippy::expect_used, reason = "tests")]
mod tests {
    use praxis_policy_core::metadata_callout::MetadataCalloutErrorCode;
    use serde_json::json;

    use super::*;
    use crate::plugins::metadata_common::cache::tests::{fetched, key};

    #[tokio::test]
    async fn identical_claims_share_one_leader_and_its_result() {
        let flights = Flights::default();
        let leader = lead(&flights, 1);
        let flight = follow(&flights, 1);
        assert!(
            matches!(flights.claim(key(2), None), FlightClaim::Leader(_)),
            "another key leads its own flight"
        );

        leader.complete(Ok(fetched(json!(1))));
        let shared = flight.wait().await.expect("the leader's answer");
        assert_eq!(shared.response.facts.value(), Some(&json!(1)));
        assert!(!flight.cancelled());
    }

    #[tokio::test]
    async fn a_failure_is_shared_with_followers() {
        let flights = Flights::default();
        let leader = lead(&flights, 1);
        let flight = follow(&flights, 1);
        leader.complete(Err(CalloutFailure::new(MetadataCalloutErrorCode::Timeout)));
        assert_eq!(
            flight.wait().await.err().map(|failure| failure.code()),
            Some(MetadataCalloutErrorCode::Timeout)
        );
    }

    #[tokio::test]
    async fn a_leader_that_leaves_releases_its_followers() {
        let flights = Flights::default();
        let leader = lead(&flights, 1);
        let flight = follow(&flights, 1);
        drop(leader);

        assert!(
            matches!(flight.wait().await, Err(ref failure) if failure.code() == MetadataCalloutErrorCode::UpstreamError),
            "no answer was published"
        );
        assert!(flight.cancelled(), "a follower may claim again");
        assert!(
            matches!(flights.claim(key(1), None), FlightClaim::Leader(_)),
            "the next claim starts a new flight"
        );
    }

    #[test]
    fn finished_and_abandoned_flights_are_forgotten() {
        let flights = Flights::default();
        let leaders: Vec<_> = (0..20).map(|id| lead(&flights, id)).collect();
        assert_eq!(flights.aloft(), 20);
        let mut leaders = leaders.into_iter();
        for leader in leaders.by_ref().take(10) {
            leader.complete(Ok(fetched(json!(1))));
        }
        assert_eq!(flights.aloft(), 10, "completed flights leave the map");
        drop(leaders);
        assert_eq!(flights.aloft(), 0, "abandoned flights leave the map");
    }

    // -----------------------------------------------------------------------------
    // Test Utilities
    // -----------------------------------------------------------------------------

    fn lead(flights: &Flights, id: u8) -> FlightLeader {
        match flights.claim(key(id), None) {
            FlightClaim::Leader(leader) => Some(leader),
            FlightClaim::Follower { .. } => None,
        }
        .expect("the first claim leads")
    }

    fn follow(flights: &Flights, id: u8) -> Arc<Flight> {
        match flights.claim(key(id), None) {
            FlightClaim::Follower { flight, .. } => Some(flight),
            FlightClaim::Leader(_) => None,
        }
        .expect("an identical claim follows")
    }
}
