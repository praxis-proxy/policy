// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Concurrency cap shared by the in-process PDPs that evaluate on Tokio's
//! blocking pool, or inline when no runtime drives the call.

use std::num::{NonZeroU64, NonZeroUsize};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use praxis_policy_core::crypto::IntervalLog;

// -----------------------------------------------------------------------------
// Constants
// -----------------------------------------------------------------------------

/// Default cap on one decision point's evaluations in progress at once. An
/// evaluation counts until its blocking thread returns, even after its caller
/// gave up, so a slow policy cannot take over the shared blocking pool.
pub(crate) const DEFAULT_MAX_CONCURRENT_EVALUATIONS: usize = 64;

/// A refused or over-budget evaluation repeats with every request under load,
/// so each alarm of one decision point logs at most once per interval.
pub(crate) const ALARM_INTERVAL_SECS: u64 = 60; // 1 minute

// -----------------------------------------------------------------------------
// Evaluation Slots
// -----------------------------------------------------------------------------

/// Slots for evaluations in progress. A slot travels into the blocking
/// closure, so it frees when the evaluation returns, not when its caller does.
/// Slots are only ever tried, never waited for, so a count is all they need
/// and they work with or without a runtime.
#[derive(Debug)]
pub(crate) struct EvaluationSlots {
    alarms: Arc<EvaluationAlarms>,
    limit: usize,
    in_use: Arc<AtomicUsize>,
}

/// One evaluation's slot, freed when dropped.
#[derive(Debug)]
pub(crate) struct EvaluationSlot(Arc<AtomicUsize>);

impl Drop for EvaluationSlot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

impl EvaluationSlots {
    /// `limit` slots.
    pub(crate) fn new(limit: NonZeroUsize) -> Self {
        Self::with_limit(limit.get())
    }

    /// The alarms of this decision point, for an evaluation to raise once its
    /// slot has moved off the async worker.
    pub(crate) fn alarms(&self) -> Arc<EvaluationAlarms> {
        Arc::clone(&self.alarms)
    }

    /// A free slot, or `None` when every slot is in use. Never waits. A
    /// refusal raises `pdp_evaluation_capacity_exceeded` for `dialect`.
    pub(crate) fn try_acquire(&self, dialect: &str) -> Option<EvaluationSlot> {
        let permit = self
            .in_use
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |in_use| {
                (in_use < self.limit).then_some(in_use + 1)
            })
            .ok()
            .map(|_| EvaluationSlot(Arc::clone(&self.in_use)));
        if permit.is_none()
            && let Some(suppressed) = self.alarms.capacity.admit()
        {
            tracing::warn!(
                alarm = "pdp_evaluation_capacity_exceeded",
                dialect,
                max_concurrent_evaluations = self.limit,
                suppressed,
                interval_seconds = ALARM_INTERVAL_SECS,
                "every PDP evaluation slot is in use, so the step is denied; repeats are \
                 counted in `suppressed` and logged once per interval",
            );
        }
        permit
    }

    fn with_limit(limit: usize) -> Self {
        Self {
            alarms: Arc::new(EvaluationAlarms::new()),
            limit,
            in_use: Arc::new(AtomicUsize::new(0)),
        }
    }
}

impl Default for EvaluationSlots {
    fn default() -> Self {
        Self::with_limit(DEFAULT_MAX_CONCURRENT_EVALUATIONS)
    }
}

/// The throttled alarms of one decision point's evaluations.
#[derive(Debug)]
pub(crate) struct EvaluationAlarms {
    budget: IntervalLog,
    capacity: IntervalLog,
}

impl EvaluationAlarms {
    const fn new() -> Self {
        Self {
            budget: IntervalLog::new(ALARM_INTERVAL_SECS),
            capacity: IntervalLog::new(ALARM_INTERVAL_SECS),
        }
    }

    /// Raise `pdp_evaluation_budget_exceeded` for `dialect`, at most once per
    /// interval.
    pub(crate) fn budget_exceeded(&self, dialect: &str) {
        if let Some(suppressed) = self.budget.admit() {
            tracing::warn!(
                alarm = "pdp_evaluation_budget_exceeded",
                dialect,
                suppressed,
                interval_seconds = ALARM_INTERVAL_SECS,
                "a PDP evaluation exceeded its budget, so the step is denied; repeats are \
                 counted in `suppressed` and logged once per interval",
            );
        }
    }

    /// Whether the budget alarm would be raised now, consuming the interval
    /// if so. Lets a test see an alarm raised on another thread.
    #[cfg(all(test, feature = "cel"))]
    pub(crate) fn admit_budget_alarm(&self) -> bool {
        self.budget.admit().is_some()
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
    use std::sync::Mutex;

    use super::*;

    #[test]
    fn a_full_set_of_slots_refuses_until_a_permit_drops() {
        let slots = EvaluationSlots::new(NonZeroUsize::new(1).unwrap());
        let held = slots.try_acquire("opa");
        assert!(held.is_some(), "the first slot is free");
        assert!(
            slots.try_acquire("opa").is_none(),
            "the only slot is in use"
        );
        drop(held);
        assert!(
            slots.try_acquire("opa").is_some(),
            "a dropped permit frees its slot"
        );
    }

    #[test]
    fn a_refusal_raises_one_tagged_alarm_per_interval() {
        let slots = EvaluationSlots::new(NonZeroUsize::new(1).unwrap());
        let _held = slots.try_acquire("opa");
        let events = capture(|| {
            for _ in 0..3 {
                assert!(
                    slots.try_acquire("opa").is_none(),
                    "the only slot is in use"
                );
            }
        });
        assert_eq!(events.len(), 1, "repeats are held back: {events:?}");
        let event = events.first().unwrap();
        assert!(
            event.contains("alarm=pdp_evaluation_capacity_exceeded"),
            "{event}"
        );
        assert!(event.contains("dialect=opa"), "{event}");
        assert!(event.contains("max_concurrent_evaluations=1"), "{event}");
    }

    #[test]
    fn a_budget_overrun_raises_one_tagged_alarm_per_interval() {
        let alarms = EvaluationSlots::default().alarms();
        let events = capture(|| {
            alarms.budget_exceeded("cel");
            alarms.budget_exceeded("cel");
        });
        assert_eq!(events.len(), 1, "repeats are held back: {events:?}");
        let event = events.first().unwrap();
        assert!(
            event.contains("alarm=pdp_evaluation_budget_exceeded"),
            "{event}"
        );
        assert!(event.contains("dialect=cel"), "{event}");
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

    // -----------------------------------------------------------------------------
    // Test Utilities
    // -----------------------------------------------------------------------------

    /// The fields of every event `run` logs on this thread, one line each.
    fn capture(run: impl FnOnce()) -> Vec<String> {
        let events = Arc::new(Mutex::new(Vec::new()));
        let subscriber = Capture(Arc::clone(&events));
        tracing::subscriber::with_default(subscriber, run);
        events.lock().unwrap().clone()
    }

    struct Capture(Arc<Mutex<Vec<String>>>);

    struct Fields(String);

    impl tracing::field::Visit for Fields {
        fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
            self.0.push_str(&format!("{}={value:?} ", field.name()));
        }

        fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
            self.0.push_str(&format!("{}={value} ", field.name()));
        }
    }

    impl tracing::Subscriber for Capture {
        fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
            true
        }

        fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }

        fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}

        fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}

        fn event(&self, event: &tracing::Event<'_>) {
            let mut fields = Fields(String::new());
            event.record(&mut fields);
            self.0.lock().unwrap().push(fields.0);
        }

        fn enter(&self, _: &tracing::span::Id) {}

        fn exit(&self, _: &tracing::span::Id) {}
    }
}
