// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use futures::FutureExt as _;
use futures::future::{BoxFuture, Shared, WeakShared};
use tokio::time::Instant;

use super::key::CacheKey;
use crate::plugins::metadata_common::{CalloutFailure, Fetched};

/// One upstream call, owned by whoever is waiting for it.
pub(crate) type Call = BoxFuture<'static, Result<Arc<Fetched>, CalloutFailure>>;

/// Upstream calls in progress, so identical misses share one.
///
/// A call runs while anyone waits for it. One waiter leaving, the one that
/// started it included, does not cancel it for the rest.
#[derive(Default)]
pub(crate) struct Flights(Arc<Mutex<Departed>>);

#[derive(Default)]
struct Departed {
    calls: HashMap<CacheKey, Aloft>,
    next: u64,
}

struct Aloft {
    call: WeakShared<Call>,
    deadline: Option<Instant>,
    id: u64,
}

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
struct Arrival {
    departed: Arc<Mutex<Departed>>,
    id: u64,
    key: CacheKey,
}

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

fn lock(departed: &Mutex<Departed>) -> MutexGuard<'_, Departed> {
    departed.lock().unwrap_or_else(PoisonError::into_inner)
}
