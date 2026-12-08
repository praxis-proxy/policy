// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

#[cfg(all(test, feature = "crypto-rustcrypto"))]
use futures::FutureExt as _;
#[cfg(all(test, feature = "crypto-rustcrypto"))]
use futures::future::{BoxFuture, Shared, WeakShared};
use tokio::sync::Notify;
#[cfg(all(test, feature = "crypto-rustcrypto"))]
use tokio::time::Instant;
use tokio::time::Instant as TokioInstant;

use super::key::CacheKey;
use crate::plugins::metadata_common::{CalloutFailure, Fetched};

/// One upstream call, owned by whoever is waiting for it.
#[cfg(all(test, feature = "crypto-rustcrypto"))]
pub(crate) type Call = BoxFuture<'static, Result<Arc<Fetched>, CalloutFailure>>;

/// Upstream calls in progress, so identical misses share one.
///
/// A call runs while anyone waits for it. One waiter leaving, the one that
/// started it included, does not cancel it for the rest.
#[cfg(all(test, feature = "crypto-rustcrypto"))]
#[derive(Default)]
pub(crate) struct Flights(Arc<Mutex<Departed>>);

#[cfg(all(test, feature = "crypto-rustcrypto"))]
#[derive(Default)]
struct Departed {
    calls: HashMap<CacheKey, Aloft>,
    next: u64,
}

#[cfg(all(test, feature = "crypto-rustcrypto"))]
struct Aloft {
    call: WeakShared<Call>,
    deadline: Option<Instant>,
    id: u64,
}

#[cfg(all(test, feature = "crypto-rustcrypto"))]
pub(crate) enum Boarding {
    /// Waiting for a call another evaluation started, with this one's unused.
    Joined {
        call: Shared<Call>,
        deadline: Option<Instant>,
        unused: Call,
    },
    /// A call that finished meanwhile left its answer in the store.
    Landed(Arc<Fetched>),
    /// Waiting for this evaluation's own call.
    Started(Shared<Call>),
}

#[cfg(all(test, feature = "crypto-rustcrypto"))]
impl Flights {
    /// Join the call for `key`, or run `call`, which ends by `deadline`.
    ///
    /// `landed` is asked under the same lock that admits a new call, so a call
    /// that finishes after the caller's own lookup is found rather than
    /// repeated. `prepare` wraps a call that is about to run.
    pub(crate) fn board(
        &self,
        key: CacheKey,
        deadline: Option<Instant>,
        landed: impl FnOnce() -> Option<Arc<Fetched>>,
        prepare: impl FnOnce(Call) -> Call,
        call: Call,
    ) -> Boarding {
        let mut departed = lock(&self.0);
        if let Some(aloft) = departed.calls.get(&key)
            && let Some(current) = aloft.call.upgrade()
            && current.peek().is_none()
        {
            return Boarding::Joined {
                call: current,
                deadline: aloft.deadline,
                unused: call,
            };
        }
        if let Some(response) = landed() {
            return Boarding::Landed(response);
        }
        departed.next = departed.next.wrapping_add(1);
        let id = departed.next;
        let arrival = Arrival {
            departed: Arc::clone(&self.0),
            id,
            key,
        };
        let call = prepare(call);
        let call: Call = Box::pin(async move {
            let _arrival = arrival;
            call.await
        });
        let call = call.shared();
        if let Some(waiting) = call.downgrade() {
            let aloft = Aloft {
                call: waiting,
                deadline,
                id,
            };
            departed.calls.insert(key, aloft);
        }
        Boarding::Started(call)
    }

    #[cfg(all(test, feature = "crypto-rustcrypto"))]
    pub(super) fn aloft(&self) -> usize {
        lock(&self.0).calls.len()
    }
}

/// Forgets a call when it completes or its last waiter leaves.
#[cfg(all(test, feature = "crypto-rustcrypto"))]
struct Arrival {
    departed: Arc<Mutex<Departed>>,
    id: u64,
    key: CacheKey,
}

#[cfg(all(test, feature = "crypto-rustcrypto"))]
impl Drop for Arrival {
    fn drop(&mut self) {
        let mut departed = lock(&self.departed);
        if departed
            .calls
            .get(&self.key)
            .is_some_and(|aloft| aloft.id == self.id)
        {
            departed.calls.remove(&self.key);
        }
    }
}

#[cfg(all(test, feature = "crypto-rustcrypto"))]
fn lock(departed: &Mutex<Departed>) -> MutexGuard<'_, Departed> {
    departed.lock().unwrap_or_else(PoisonError::into_inner)
}

fn lock_value<T>(value: &Mutex<T>) -> MutexGuard<'_, T> {
    value.lock().unwrap_or_else(PoisonError::into_inner)
}

pub(crate) struct ManualFlights(Arc<Mutex<HashMap<CacheKey, Arc<ManualFlight>>>>);

impl Default for ManualFlights {
    fn default() -> Self {
        Self(Arc::new(Mutex::new(HashMap::new())))
    }
}

pub(crate) struct ManualFlight {
    result: Mutex<Option<Result<Arc<Fetched>, CalloutFailure>>>,
    notify: Notify,
    leader_deadline: Option<TokioInstant>,
    cancelled: AtomicBool,
}

pub(crate) enum FlightClaim {
    Leader(FlightLeader),
    Follower {
        flight: Arc<ManualFlight>,
        leader_deadline: Option<TokioInstant>,
    },
}

pub(crate) struct FlightLeader {
    key: CacheKey,
    flight: Arc<ManualFlight>,
    flights: Arc<Mutex<HashMap<CacheKey, Arc<ManualFlight>>>>,
    completed: bool,
}

impl ManualFlights {
    pub(crate) fn claim(&self, key: CacheKey, deadline: Option<TokioInstant>) -> FlightClaim {
        let mut flights = lock_value(&self.0);
        if let Some(flight) = flights.get(&key) {
            return FlightClaim::Follower {
                flight: Arc::clone(flight),
                leader_deadline: flight.leader_deadline,
            };
        }
        let flight = Arc::new(ManualFlight {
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

impl ManualFlight {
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
