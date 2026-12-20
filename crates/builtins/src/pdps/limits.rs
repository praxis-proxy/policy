// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Concurrency cap shared by the in-process PDPs that evaluate on Tokio's
//! blocking pool.

use std::num::{NonZeroU64, NonZeroUsize};
use std::sync::Arc;

use tokio::sync::{OwnedSemaphorePermit, Semaphore};

// -----------------------------------------------------------------------------
// Constants
// -----------------------------------------------------------------------------

/// Default cap on one decision point's evaluations in progress at once. An
/// evaluation counts until its blocking thread returns, even after its caller
/// gave up, so a slow policy cannot take over the shared blocking pool.
pub(crate) const DEFAULT_MAX_CONCURRENT_EVALUATIONS: usize = 64;

// -----------------------------------------------------------------------------
// Evaluation Slots
// -----------------------------------------------------------------------------

/// Slots for evaluations in progress. A permit travels into the blocking
/// closure, so it frees when the evaluation returns, not when its caller does.
#[derive(Debug)]
pub(crate) struct EvaluationSlots(Arc<Semaphore>);

impl EvaluationSlots {
    /// `limit` slots, capped at what a semaphore can hold.
    pub(crate) fn new(limit: NonZeroUsize) -> Self {
        Self(Arc::new(Semaphore::new(
            limit.get().min(Semaphore::MAX_PERMITS),
        )))
    }

    /// A free slot, or `None` when every slot is in use. Never waits.
    pub(crate) fn try_acquire(&self) -> Option<OwnedSemaphorePermit> {
        let permit = Arc::clone(&self.0).try_acquire_owned().ok();
        if permit.is_none() {
            tracing::warn!("PDP evaluation capacity exhausted; denying the step");
        }
        permit
    }
}

impl Default for EvaluationSlots {
    fn default() -> Self {
        Self(Arc::new(Semaphore::new(DEFAULT_MAX_CONCURRENT_EVALUATIONS)))
    }
}

// -----------------------------------------------------------------------------
// Config
// -----------------------------------------------------------------------------

/// Read an optional positive integer field. Absent or null is `None`; zero, a
/// negative number or a non-integer is an error naming `key`.
pub(crate) fn read_positive(
    map: &serde_yaml::Mapping,
    key: &str,
) -> Result<Option<NonZeroU64>, String> {
    match map.get(serde_yaml::Value::String(key.to_owned())) {
        None | Some(serde_yaml::Value::Null) => Ok(None),
        Some(value) => value
            .as_u64()
            .and_then(NonZeroU64::new)
            .map(Some)
            .ok_or_else(|| format!("`{key}` must be a positive integer")),
    }
}

/// [`read_positive`] for a count held in a `usize`.
pub(crate) fn read_positive_usize(
    map: &serde_yaml::Mapping,
    key: &str,
) -> Result<Option<NonZeroUsize>, String> {
    read_positive(map, key)?
        .map(|n| {
            usize::try_from(n.get())
                .ok()
                .and_then(NonZeroUsize::new)
                .ok_or_else(|| format!("`{key}` is too large"))
        })
        .transpose()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "tests")]
mod tests {
    use super::*;

    #[test]
    fn a_full_set_of_slots_refuses_until_a_permit_drops() {
        let slots = EvaluationSlots::new(NonZeroUsize::new(1).unwrap());
        let held = slots.try_acquire();
        assert!(held.is_some(), "the first slot is free");
        assert!(slots.try_acquire().is_none(), "the only slot is in use");
        drop(held);
        assert!(
            slots.try_acquire().is_some(),
            "a dropped permit frees its slot"
        );
    }

    #[test]
    fn read_positive_accepts_only_positive_integers() {
        let map: serde_yaml::Mapping =
            serde_yaml::from_str("one: 1\nzero: 0\nneg: -1\ntext: x\nnull_key: ~\n").unwrap();
        assert_eq!(read_positive(&map, "one").unwrap(), NonZeroU64::new(1));
        assert_eq!(read_positive(&map, "absent").unwrap(), None);
        assert_eq!(read_positive(&map, "null_key").unwrap(), None);
        for key in ["zero", "neg", "text"] {
            let error = read_positive(&map, key).unwrap_err();
            assert!(error.contains(key), "{key}: {error}");
        }
    }
}
