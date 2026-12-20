// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Execution mechanics for the PPE runtime: who drives a future, how a branch
//! fan-out runs, and how panics, deadlines and detached work are handled.
//!
//! The engine's plugins, PDPs and routes are plain futures. This crate is the
//! one place that decides how they run. With the `tokio` feature and a Tokio
//! runtime driving the calling thread, work is spawned, cancelled at its
//! deadline and run concurrently. Otherwise, and always inside [`block_on`],
//! it runs inline on the calling thread, in order, and a deadline is checked
//! when the work returns.
//!
//! [`run_branches`] is shared by the core executor's concurrent phase and the
//! APL evaluator's `parallel:` block so the two cannot drift. It speaks
//! `Future` plus an `is_deny` predicate and knows nothing about policy.

#![deny(rust_2018_idioms)]

mod background;
mod contain;
mod drive;

#[cfg(feature = "tokio")]
use std::collections::{BTreeMap, HashMap};
use std::time::Duration;

use futures::future::BoxFuture;
#[cfg(feature = "tokio")]
use tokio::task::{Id, JoinSet};

pub use background::{Background, Task};
pub use contain::{Elapsed, Escaped, Instant, Stopwatch, blocking, contain, sleep, timeout};
pub use drive::{block_on, runs_detached};

/// Configuration knobs for [`run_branches`].
#[derive(Debug, Clone, Copy)]
pub struct BranchConfig {
    /// Maximum time each individual branch is allowed to run before
    /// being recorded as `BranchOutcome::TimedOut`. `None` disables
    /// the per-branch timeout (relies on cancellation from
    /// `short_circuit_on_deny` and the outer caller).
    pub timeout_per_branch: Option<Duration>,

    /// When `true`, abort the remaining branches as soon as the first
    /// branch returns a result satisfying the `is_deny` predicate.
    /// Aborted branches are returned as `BranchOutcome::Aborted`.
    pub short_circuit_on_deny: bool,
}

impl Default for BranchConfig {
    fn default() -> Self {
        Self {
            timeout_per_branch: None,
            short_circuit_on_deny: true,
        }
    }
}

/// What happened to one branch in [`run_branches`].
///
/// Branches always return results in the **input order** (index 0
/// first, even if it physically finished last). Callers that care
/// about wall-clock completion order need to add their own
/// timestamping inside the branch future.
#[derive(Debug)]
pub enum BranchOutcome<T> {
    /// Branch ran to completion within its timeout and produced `T`.
    Completed(T),
    /// Branch exceeded its `timeout_per_branch`. Callers typically
    /// treat this as a deny / failure depending on policy.
    TimedOut,
    /// Branch was cancelled before completion because an earlier
    /// branch tripped `short_circuit_on_deny`. Distinguishable from
    /// `TimedOut` so audit/logging can tell whether the framework
    /// or the caller's own time budget killed the task.
    Aborted,
    /// Branch's spawned task panicked. Carries the panic payload's
    /// `Display` representation for logging — the typed payload is
    /// dropped (`JoinError` doesn't preserve it across boxing).
    Panicked(String),
}

impl<T> BranchOutcome<T> {
    /// Get a reference to the completed value if the branch succeeded.
    /// `None` for timeouts, aborts, and panics.
    pub fn completed(&self) -> Option<&T> {
        match self {
            BranchOutcome::Completed(val) => Some(val),
            BranchOutcome::TimedOut | BranchOutcome::Aborted | BranchOutcome::Panicked(_) => None,
        }
    }

    /// Consume the outcome, returning the completed value if any.
    pub fn into_completed(self) -> Option<T> {
        match self {
            BranchOutcome::Completed(val) => Some(val),
            BranchOutcome::TimedOut | BranchOutcome::Aborted | BranchOutcome::Panicked(_) => None,
        }
    }
}

/// Run `branches`, returning one [`BranchOutcome`] per branch in **input
/// order**.
///
/// # Behaviour
///
/// With a Tokio runtime driving the calling thread:
///
/// * Each branch is spawned onto that runtime via `JoinSet::spawn`. The
///   runtime must be `rt-multi-thread` for the branches to actually run in
///   parallel; single-threaded runtimes interleave them on one OS thread.
/// * If `config.short_circuit_on_deny` is set, the moment any branch
///   completes with a result satisfying `is_deny`, all remaining branches
///   are aborted via `JoinSet::abort_all`. They surface as
///   `BranchOutcome::Aborted`, and may already have run part of the way.
/// * If `config.timeout_per_branch` is set, each branch is wrapped in
///   `tokio::time::timeout`. Timeouts surface as `BranchOutcome::TimedOut`.
///
/// Otherwise (no `tokio` feature, no runtime, or inside [`block_on`]):
///
/// * Branches run one at a time in input order on the calling thread.
/// * After a deny with `short_circuit_on_deny`, no later branch starts; each
///   later position is `Aborted` and its future is dropped unpolled.
/// * A branch runs to completion even past `timeout_per_branch`; its output
///   is then discarded and the position is `TimedOut`.
///
/// In both modes a panic inside a branch is caught and surfaced as
/// `BranchOutcome::Panicked` rather than re-panicking, so one misbehaving
/// branch cannot take down the whole orchestrator.
///
/// # Cost notes
///
/// * `tokio::task::spawn` has ~1 µs overhead per spawn — fine for the
///   workload sizes this is designed for (typically 2-20 branches).
/// * Each branch's future is `Send + 'static` — captured state must satisfy
///   those bounds. Most callers clone state per branch before constructing
///   the future.
pub async fn run_branches<T, F, P>(
    branches: Vec<F>,
    config: BranchConfig,
    is_deny: P,
) -> Vec<BranchOutcome<T>>
where
    T: Send + 'static,
    F: Future<Output = T> + Send + 'static,
    P: Fn(&T) -> bool + Send + Sync,
{
    #[cfg(feature = "tokio")]
    if drive::runtime().is_some() {
        return run_spawned(branches, config, is_deny).await;
    }
    run_serial(branches, config, is_deny).await
}

async fn run_serial<T, F, P>(
    branches: Vec<F>,
    config: BranchConfig,
    is_deny: P,
) -> Vec<BranchOutcome<T>>
where
    T: Send + 'static,
    F: Future<Output = T> + Send + 'static,
    P: Fn(&T) -> bool,
{
    let mut outcomes = Vec::with_capacity(branches.len());
    let mut halted = false;
    for branch in branches {
        let outcome = if halted {
            BranchOutcome::Aborted
        } else {
            let budget = config.timeout_per_branch;
            let bounded = async move {
                match budget {
                    None => Ok(branch.await),
                    Some(budget) => timeout(budget, || Duration::ZERO, branch).await,
                }
            };
            match contain(bounded).await {
                Ok(Ok(value)) => BranchOutcome::Completed(value),
                Ok(Err(Elapsed)) => BranchOutcome::TimedOut,
                Err(Escaped::Panicked(message) | Escaped::Cancelled(message)) => {
                    BranchOutcome::Panicked(message)
                },
            }
        };
        halted |= config.short_circuit_on_deny
            && matches!(&outcome, BranchOutcome::Completed(value) if is_deny(value));
        outcomes.push(outcome);
    }
    outcomes
}

#[cfg(feature = "tokio")]
async fn run_spawned<T, F, P>(
    branches: Vec<F>,
    config: BranchConfig,
    is_deny: P,
) -> Vec<BranchOutcome<T>>
where
    T: Send + 'static,
    F: Future<Output = T> + Send + 'static,
    P: Fn(&T) -> bool + Send + Sync,
{
    let n = branches.len();
    if n == 0 {
        return Vec::new();
    }

    // Spawn each branch onto the JoinSet. The spawn handle's `Id` is
    // captured into `id_to_idx` so a panicked task — which surfaces as
    // a `JoinError` carrying only its `Id`, not the return value — can
    // still be mapped back to its input index.
    let mut set: JoinSet<(usize, BranchOutcome<T>)> = JoinSet::new();
    let mut id_to_idx: HashMap<Id, usize> = HashMap::with_capacity(n);
    for (idx, fut) in branches.into_iter().enumerate() {
        let to = config.timeout_per_branch;
        let handle = set.spawn(async move {
            let result = match to {
                None => Ok(fut.await),
                Some(dur) => tokio::time::timeout(dur, fut).await,
            };
            let outcome = match result {
                Ok(val) => BranchOutcome::Completed(val),
                Err(_) => BranchOutcome::TimedOut,
            };
            (idx, outcome)
        });
        id_to_idx.insert(handle.id(), idx);
    }

    // Collect outcomes keyed by input position so the return order matches
    // input order regardless of physical completion order. Positions absent
    // after the drain are filled with `Aborted`, which is only reachable when
    // short-circuit fired.
    //
    // Keyed rather than a positionally-indexed `Vec<Option<_>>` on purpose.
    // Every index here is generated by the `enumerate()` above, so an indexed
    // write is provably in bounds today, but a bounds-checked write has no
    // failure branch that is safe to take: dropping an outcome leaves its
    // position `None`, which becomes `Aborted` below, and an `Aborted` that
    // was really a `Deny` is a policy bypass. Map insertion is total, so no
    // outcome can be lost regardless of what the key turns out to be.
    let mut done: BTreeMap<usize, BranchOutcome<T>> = BTreeMap::new();
    let mut aborted = false;

    while let Some(joined) = set.join_next_with_id().await {
        match joined {
            Ok((_id, (idx, outcome))) => {
                let halts = matches!(&outcome, BranchOutcome::Completed(val) if is_deny(val));
                done.insert(idx, outcome);
                if halts && config.short_circuit_on_deny && !aborted {
                    set.abort_all();
                    aborted = true;
                    // Don't break — we still need to drain whatever
                    // tasks already completed before we asked for the
                    // abort, so their outcomes land in their slots
                    // (vs. being silently lost). The drain loop
                    // continues until JoinSet is empty.
                }
            },
            Err(err) => {
                // A task either panicked or was cancelled by
                // `abort_all`. JoinError exposes the task `Id`, which
                // we look up in `id_to_idx` to recover the original
                // input index. Panicked branches land in their own
                // slot; cancelled ones get left as `None` and filled
                // with `Aborted` post-loop.
                if err.is_panic() {
                    let payload = format!("{err:?}");
                    if let Some(&idx) = id_to_idx.get(&err.id()) {
                        done.insert(idx, BranchOutcome::Panicked(payload));
                    }
                }
            },
        }
    }

    // Anything still absent was aborted by `short_circuit_on_deny`. Driving the
    // range rather than the map guarantees exactly `n` outcomes in input order,
    // which is the invariant callers pair their own per-branch state against.
    (0..n)
        .map(|i| done.remove(&i).unwrap_or(BranchOutcome::Aborted))
        .collect()
}

// Implementation note on the generic signature:
//
// `P` is the closure type for `is_deny`. We declare it as a generic
// type parameter rather than `impl Fn(...)` so the function works
// uniformly across async runtimes and callers that need to use
// boxed predicates (`Box<dyn Fn(...)>`) for runtime polymorphism.
//
// The `BoxFuture` import isn't strictly needed for the public API
// but is re-exported below for callers that want to build
// homogeneous branch vectors out of differently-typed futures (the
// common case in praxis-policy-apl-core's `Effect::Parallel` dispatch, where each
// effect's future has a unique inferred type).

/// Convenience alias re-exported from `futures` for callers building
/// type-erased branch vectors. `praxis-policy-apl-core`'s `Effect::Parallel`
/// dispatch uses this because the per-effect futures have different
/// inferred types and need erasure to fit in a single `Vec`.
pub type ErasedBranch<T> = BoxFuture<'static, T>;

#[cfg(all(test, feature = "tokio"))]
#[allow(
    trivial_casts,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::print_stderr,
    clippy::print_stdout,
    clippy::unwrap_used,
    reason = "tests"
)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn no_deny<T>(_: &T) -> bool {
        false
    }

    #[tokio::test]
    async fn an_idle_close_lets_wait_finish() {
        let background = Background::default();

        assert!(background.close_if_idle(), "nothing is tracked");
        tokio::time::timeout(Duration::from_secs(5), background.wait())
            .await
            .expect("wait finishes without a second close");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn all_complete_in_input_order() {
        // Branches finish in REVERSE wall-clock order — sleep more
        // for earlier indices. The output Vec must still be in input
        // order: branch[0] → first slot, branch[2] → last slot.
        let branches: Vec<_> = (0_usize..3)
            .map(|idx| {
                Box::pin(async move {
                    let delay = Duration::from_millis(30 - 10 * idx as u64);
                    tokio::time::sleep(delay).await;
                    idx
                }) as BoxFuture<'static, usize>
            })
            .collect();

        let out = run_branches(
            branches,
            BranchConfig {
                timeout_per_branch: None,
                short_circuit_on_deny: false,
            },
            no_deny::<usize>,
        )
        .await;

        assert_eq!(out.len(), 3);
        for (i, outcome) in out.into_iter().enumerate() {
            match outcome {
                BranchOutcome::Completed(v) => assert_eq!(v, i, "input order preserved"),
                other => panic!("expected Completed({i}), got {other:?}"),
            }
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn timeout_marks_branch_as_timed_out() {
        let branches: Vec<_> = vec![
            Box::pin(async {
                tokio::time::sleep(Duration::from_secs(60)).await;
                "should not see this"
            }) as BoxFuture<'static, &str>,
            Box::pin(async { "quick" }) as BoxFuture<'static, &str>,
        ];

        let out = run_branches(
            branches,
            BranchConfig {
                timeout_per_branch: Some(Duration::from_millis(50)),
                short_circuit_on_deny: false,
            },
            no_deny::<&str>,
        )
        .await;

        assert!(matches!(out[0], BranchOutcome::TimedOut));
        assert!(matches!(out[1], BranchOutcome::Completed("quick")));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn short_circuit_on_deny_aborts_remaining() {
        // Branch 0 returns Deny quickly; branches 1 and 2 are slow.
        // With short_circuit, the slow ones should be Aborted.
        let counter = Arc::new(AtomicUsize::new(0));
        let c0 = counter.clone();
        let c1 = counter.clone();
        let c2 = counter.clone();

        let branches: Vec<BoxFuture<'static, bool>> = vec![
            Box::pin(async move {
                tokio::time::sleep(Duration::from_millis(5)).await;
                c0.fetch_add(1, Ordering::SeqCst);
                true // deny
            }),
            Box::pin(async move {
                tokio::time::sleep(Duration::from_secs(60)).await;
                c1.fetch_add(1, Ordering::SeqCst);
                false
            }),
            Box::pin(async move {
                tokio::time::sleep(Duration::from_secs(60)).await;
                c2.fetch_add(1, Ordering::SeqCst);
                false
            }),
        ];

        let out = run_branches(
            branches,
            BranchConfig {
                timeout_per_branch: None,
                short_circuit_on_deny: true,
            },
            |v: &bool| *v,
        )
        .await;

        assert!(matches!(out[0], BranchOutcome::Completed(true)));
        assert!(matches!(out[1], BranchOutcome::Aborted));
        assert!(matches!(out[2], BranchOutcome::Aborted));
        // Only the first branch should have incremented; the slow
        // ones were aborted before they got past their sleeps.
        assert_eq!(counter.load(Ordering::SeqCst), 1);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn deny_completing_during_abort_drain_is_not_reported_as_aborted() {
        // The fail-open shape. Branch 1 completes immediately with a deny,
        // which fires the short circuit and cancels the two sleeping branches.
        // Branch 1's own outcome must come back as the deny it was: reported as
        // `Aborted` it would read as "never ran", and a caller applying
        // per-branch policy would let it through. The deny is also the only
        // reason the other two were cancelled, so losing it loses the decision
        // and the explanation for the rest of the result at once.
        let branches: Vec<BoxFuture<'static, bool>> = vec![
            Box::pin(async {
                tokio::time::sleep(Duration::from_millis(20)).await;
                false
            }),
            Box::pin(async {
                true // deny, completes before either sibling
            }),
            Box::pin(async {
                tokio::time::sleep(Duration::from_secs(60)).await;
                false
            }),
        ];

        let out = run_branches(
            branches,
            BranchConfig {
                timeout_per_branch: None,
                short_circuit_on_deny: true,
            },
            |v: &bool| *v,
        )
        .await;

        assert_eq!(out.len(), 3, "one outcome per input branch");
        assert!(
            matches!(out[1], BranchOutcome::Completed(true)),
            "the deny that fired the short circuit must not be downgraded to Aborted"
        );
        assert!(matches!(out[0], BranchOutcome::Aborted));
        assert!(matches!(out[2], BranchOutcome::Aborted));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn outcome_count_matches_input_count_across_mixed_modes() {
        // Callers pair `outcomes` positionally against their own per-branch
        // state, so "exactly n, in input order" is load-bearing rather than
        // incidental. Exercise every outcome variant at once: completed,
        // panicked, timed out, and aborted by the short circuit.
        let branches: Vec<BoxFuture<'static, bool>> = vec![
            Box::pin(async { false }),
            Box::pin(async { panic!("branch 1 panics") }),
            Box::pin(async {
                tokio::time::sleep(Duration::from_secs(60)).await;
                false
            }),
            Box::pin(async {
                tokio::time::sleep(Duration::from_millis(30)).await;
                true // deny, fires the short circuit late
            }),
            Box::pin(async {
                tokio::time::sleep(Duration::from_secs(60)).await;
                false
            }),
        ];

        let out = run_branches(
            branches,
            BranchConfig {
                timeout_per_branch: Some(Duration::from_millis(100)),
                short_circuit_on_deny: true,
            },
            |v: &bool| *v,
        )
        .await;

        assert_eq!(out.len(), 5, "exactly one outcome per input branch");
        assert!(matches!(out[0], BranchOutcome::Completed(false)));
        assert!(matches!(out[1], BranchOutcome::Panicked(_)));
        assert!(matches!(out[3], BranchOutcome::Completed(true)));
        // Branches 2 and 4 raced their own timeout against the abort; either
        // resolution is correct, but neither may go missing.
        for i in [2, 4] {
            assert!(
                matches!(out[i], BranchOutcome::TimedOut | BranchOutcome::Aborted),
                "branch {i} resolved to an unexpected outcome"
            );
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn short_circuit_disabled_keeps_all_running() {
        // Same shape as above but with short_circuit OFF — all three
        // should run to completion despite branch 0 denying.
        let branches: Vec<BoxFuture<'static, bool>> = vec![
            Box::pin(async {
                tokio::time::sleep(Duration::from_millis(5)).await;
                true
            }),
            Box::pin(async {
                tokio::time::sleep(Duration::from_millis(20)).await;
                false
            }),
            Box::pin(async {
                tokio::time::sleep(Duration::from_millis(20)).await;
                false
            }),
        ];

        let out = run_branches(
            branches,
            BranchConfig {
                timeout_per_branch: None,
                short_circuit_on_deny: false,
            },
            |v: &bool| *v,
        )
        .await;

        assert!(matches!(out[0], BranchOutcome::Completed(true)));
        assert!(matches!(out[1], BranchOutcome::Completed(false)));
        assert!(matches!(out[2], BranchOutcome::Completed(false)));
    }

    #[tokio::test]
    async fn empty_input_returns_empty_output() {
        let out: Vec<BranchOutcome<()>> = run_branches(
            Vec::<BoxFuture<'static, ()>>::new(),
            BranchConfig::default(),
            no_deny::<()>,
        )
        .await;
        assert!(out.is_empty());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn panic_inside_branch_does_not_take_down_orchestrator() {
        let branches: Vec<BoxFuture<'static, i32>> =
            vec![Box::pin(async { panic!("boom") }), Box::pin(async { 42 })];
        let out = run_branches(
            branches,
            BranchConfig {
                timeout_per_branch: None,
                short_circuit_on_deny: false,
            },
            no_deny::<i32>,
        )
        .await;
        // Branch 1 must complete despite branch 0's panic.
        assert!(
            out.iter()
                .any(|o| matches!(o, BranchOutcome::Completed(42)))
        );
        assert!(out.iter().any(|o| matches!(o, BranchOutcome::Panicked(_))));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn panic_lands_in_correct_input_slot() {
        // Branch 1 panics; branches 0 and 2 succeed. The panicked
        // outcome must land at index 1, not "the first empty slot."
        // This guards executor consumers that key per-entry
        // `on_error` policy off the branch index.
        let branches: Vec<BoxFuture<'static, i32>> = vec![
            Box::pin(async { 10 }),
            Box::pin(async { panic!("middle branch boom") }),
            Box::pin(async { 30 }),
        ];
        let out = run_branches(
            branches,
            BranchConfig {
                timeout_per_branch: None,
                short_circuit_on_deny: false,
            },
            no_deny::<i32>,
        )
        .await;
        assert_eq!(out.len(), 3);
        assert!(matches!(out[0], BranchOutcome::Completed(10)));
        assert!(
            matches!(out[1], BranchOutcome::Panicked(_)),
            "panic must land at index 1, got {:?}",
            out[1]
        );
        assert!(matches!(out[2], BranchOutcome::Completed(30)));
    }
}

#[cfg(test)]
#[allow(
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unwrap_used,
    reason = "tests"
)]
mod caller_thread_tests {
    use std::sync::{Arc, Mutex};

    use super::*;

    // -------------------------------------------------------------------------
    // Tests
    // -------------------------------------------------------------------------

    #[test]
    fn branches_run_one_at_a_time_in_input_order() {
        let log = Log::default();
        let branches = (0..3).map(|i| log.branch(i, false)).collect();

        let out = block_on(run_branches(branches, BranchConfig::default(), deny));

        assert_eq!(
            log.events(),
            ["start 0", "end 0", "start 1", "end 1", "start 2", "end 2"]
        );
        assert!(out.iter().all(|o| matches!(o, BranchOutcome::Completed(_))));
    }

    #[test]
    fn no_branch_starts_after_a_deny_and_later_positions_are_aborted() {
        let log = Log::default();
        let branches = vec![
            log.branch(0, false),
            log.branch(1, true),
            log.branch(2, false),
        ];

        let out = block_on(run_branches(branches, BranchConfig::default(), deny));

        assert_eq!(
            log.events(),
            ["start 0", "end 0", "start 1", "end 1"],
            "branch 2 never starts"
        );
        assert!(matches!(out[0], BranchOutcome::Completed((0, false))));
        assert!(matches!(out[1], BranchOutcome::Completed((1, true))));
        assert!(matches!(out[2], BranchOutcome::Aborted), "got {:?}", out[2]);
    }

    #[test]
    fn without_short_circuit_every_branch_runs_after_a_deny() {
        let log = Log::default();
        let branches = vec![log.branch(0, true), log.branch(1, false)];
        let config = BranchConfig {
            timeout_per_branch: None,
            short_circuit_on_deny: false,
        };

        let out = block_on(run_branches(branches, config, deny));

        assert_eq!(log.events(), ["start 0", "end 0", "start 1", "end 1"]);
        assert!(matches!(out[1], BranchOutcome::Completed((1, false))));
    }

    #[test]
    fn a_branch_past_its_budget_finishes_its_effect_but_reports_timed_out() {
        let log = Log::default();
        let effects = log.clone();
        let slow: ErasedBranch<(usize, bool)> = Box::pin(async move {
            sleep(Duration::from_millis(20)).await;
            effects.push("slow effect");
            (0, false)
        });
        let config = BranchConfig {
            timeout_per_branch: Some(Duration::from_millis(1)),
            short_circuit_on_deny: true,
        };

        let out = block_on(run_branches(vec![slow], config, deny));

        assert!(
            matches!(out[0], BranchOutcome::TimedOut),
            "got {:?}",
            out[0]
        );
        assert_eq!(
            log.events(),
            ["slow effect"],
            "inline work is not cancelled"
        );
    }

    #[test]
    fn a_panicking_branch_is_contained_at_its_position() {
        let log = Log::default();
        let boom: ErasedBranch<(usize, bool)> = Box::pin(async { panic!("boom") });
        let branches = vec![boom, log.branch(1, false)];

        let out = block_on(run_branches(branches, BranchConfig::default(), deny));

        assert!(
            matches!(&out[0], BranchOutcome::Panicked(m) if m.contains("boom")),
            "got {:?}",
            out[0]
        );
        assert!(matches!(out[1], BranchOutcome::Completed((1, false))));
    }

    #[test]
    fn a_late_result_is_elapsed() {
        let out = block_on(timeout(
            Duration::from_millis(1),
            || Duration::ZERO,
            async {
                sleep(Duration::from_millis(20)).await;
                "late"
            },
        ));

        assert!(
            matches!(out, Err(Elapsed)),
            "a late result is never used: {out:?}"
        );
    }

    #[cfg(feature = "tokio")]
    #[test]
    fn a_paused_runtime_does_not_freeze_an_inline_budget() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .start_paused(true)
            .build()
            .unwrap();

        let out = runtime.block_on(async {
            block_on(timeout(
                Duration::from_millis(1),
                || Duration::ZERO,
                async {
                    sleep(Duration::from_millis(20)).await;
                    "late"
                },
            ))
        });

        assert!(
            matches!(out, Err(Elapsed)),
            "inline work past its budget is late on a paused runtime too: {out:?}"
        );
    }

    #[test]
    fn the_extension_moves_the_inline_deadline() {
        let out = block_on(timeout(
            Duration::from_millis(1),
            || Duration::from_secs(60),
            async {
                sleep(Duration::from_millis(20)).await;
                "in time"
            },
        ));

        assert!(matches!(out, Ok("in time")), "got {out:?}");
    }

    #[test]
    fn an_unrepresentable_inline_budget_never_expires() {
        let out = block_on(timeout(Duration::MAX, || Duration::from_secs(1), async {
            "in time"
        }));

        assert!(matches!(out, Ok("in time")), "got {out:?}");
    }

    #[cfg(feature = "tokio")]
    #[tokio::test]
    async fn an_unrepresentable_budget_never_expires_under_tokio() {
        let out = timeout(Duration::MAX, || Duration::from_secs(1), async {
            tokio::task::yield_now().await;
            "in time"
        })
        .await;

        assert!(matches!(out, Ok("in time")), "got {out:?}");
    }

    #[cfg(feature = "tokio")]
    #[tokio::test]
    async fn an_async_close_refuses_later_work_until_reopened() {
        let background = Background::default();
        let (ran_tx, ran_rx) = std::sync::mpsc::channel();
        let admitted = background.spawn(async move {
            let _ = ran_tx.send(());
        });

        background.close();
        background.wait().await;

        assert!(admitted.is_ok(), "work before the close is admitted");
        assert!(ran_rx.try_recv().is_ok(), "admitted work drains");
        assert!(
            background.spawn(async {}).is_err(),
            "work after the close comes back unstarted"
        );
        background.reopen();
        assert!(
            background.spawn(async {}).is_ok(),
            "a reopened tracker admits work again"
        );
    }

    #[test]
    fn nothing_is_detached_on_a_caller_driven_thread() {
        let background = Background::default();

        let refused = block_on(async { (runs_detached(), background.spawn(async {}).is_err()) });

        assert_eq!(refused, (false, true), "work comes back unstarted");
    }

    #[test]
    fn a_nested_block_on_does_not_consume_the_outer_wake() {
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut polled = false;
            let out = block_on(futures::future::poll_fn(move |cx| {
                if polled {
                    return std::task::Poll::Ready("outer done");
                }
                polled = true;
                let outer = cx.waker().clone();
                let mut inner_polled = false;
                block_on(futures::future::poll_fn(move |inner_cx| {
                    if inner_polled {
                        return std::task::Poll::Ready(());
                    }
                    inner_polled = true;
                    outer.wake_by_ref();
                    inner_cx.waker().wake_by_ref();
                    std::task::Poll::Pending
                }));
                std::task::Poll::Pending
            }));
            let _ = done_tx.send(out);
        });

        let out = done_rx.recv_timeout(Duration::from_secs(5));

        assert_eq!(
            out,
            Ok("outer done"),
            "the outer future must complete from its own wake"
        );
    }

    #[cfg(feature = "tokio")]
    #[tokio::test(flavor = "current_thread")]
    async fn a_blocking_call_inside_a_runtime_stays_on_the_caller_thread() {
        let log = Log::default();
        let branches = vec![log.branch(0, false), log.branch(1, false)];

        let out = block_on(run_branches(branches, BranchConfig::default(), deny));

        assert_eq!(out.len(), 2, "a current-thread runtime must not deadlock");
        assert_eq!(log.events(), ["start 0", "end 0", "start 1", "end 1"]);
        assert!(
            runs_detached(),
            "the flag is restored after block_on returns"
        );
    }

    // -------------------------------------------------------------------------
    // Test Utilities
    // -------------------------------------------------------------------------

    fn deny(value: &(usize, bool)) -> bool {
        value.1
    }

    #[derive(Clone, Default)]
    struct Log(Arc<Mutex<Vec<String>>>);

    impl Log {
        fn branch(&self, index: usize, denies: bool) -> ErasedBranch<(usize, bool)> {
            let log = self.clone();
            Box::pin(async move {
                log.push(&format!("start {index}"));
                log.push(&format!("end {index}"));
                (index, denies)
            })
        }

        fn events(&self) -> Vec<String> {
            self.0.lock().unwrap().clone()
        }

        fn push(&self, event: &str) {
            self.0.lock().unwrap().push(event.to_owned());
        }
    }
}
