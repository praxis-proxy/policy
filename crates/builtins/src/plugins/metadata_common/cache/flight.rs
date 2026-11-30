// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

use futures::FutureExt as _;
use futures::future::{BoxFuture, Shared, WeakShared};

use super::key::CacheKey;
use crate::plugins::metadata_common::{CalloutFailure, Fetched};

/// One upstream call, owned by whoever is waiting for it.
pub(crate) type Call = BoxFuture<'static, Result<Arc<Fetched>, CalloutFailure>>;

type Flight = Shared<Call>;

/// Upstream calls in progress, so identical misses share one.
///
/// A call runs while anyone waits for it. One waiter leaving, the one that
/// started it included, does not cancel it for the rest.
#[derive(Default)]
pub(crate) struct Flights(Mutex<HashMap<CacheKey, WeakShared<Call>>>);

pub(crate) enum Boarding {
    /// A call that finished meanwhile left its answer in the store.
    Landed(Arc<Fetched>),
    Waiting(Flight),
}

impl Flights {
    /// Join the call for `key`, or start one.
    ///
    /// `landed` is asked under the same lock that admits a new call, so a call
    /// that finishes after the caller's own lookup is found rather than
    /// repeated.
    pub(crate) fn board(
        &self,
        key: CacheKey,
        landed: impl FnOnce() -> Option<Arc<Fetched>>,
        start: impl FnOnce() -> Result<Call, CalloutFailure>,
    ) -> Result<Boarding, CalloutFailure> {
        let mut flights = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let current = flights.get(&key).and_then(WeakShared::upgrade);
        if let Some(flight) = current.filter(|flight| flight.peek().is_none()) {
            return Ok(Boarding::Waiting(flight));
        }
        if let Some(response) = landed() {
            return Ok(Boarding::Landed(response));
        }
        flights.retain(|_, flight| {
            flight
                .upgrade()
                .is_some_and(|flight| flight.peek().is_none())
        });
        let flight = start()?.shared();
        if let Some(waiting) = flight.downgrade() {
            flights.insert(key, waiting);
        }
        Ok(Boarding::Waiting(flight))
    }
}
