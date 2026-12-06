// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Panic containment, deadlines and waits for one unit of work.
//!
//! Each primitive hands the work to Tokio when a runtime drives the calling
//! thread, and otherwise runs it inline. The difference callers must plan for
//! is cancellation: Tokio drops a future at its deadline, while inline work
//! always runs to completion and a late result is reported as [`Elapsed`].

use std::any::Any;
use std::panic::AssertUnwindSafe;
use std::time::Duration;

use futures::FutureExt as _;

/// The clock every deadline in the engine is measured on.
///
/// Tokio's clock under `tokio`, so a paused test runtime moves deadlines too.
#[cfg(feature = "tokio")]
pub type Instant = tokio::time::Instant;

/// The clock every deadline in the engine is measured on.
#[cfg(not(feature = "tokio"))]
pub type Instant = std::time::Instant;

/// Work that ended without producing its output.
#[derive(Debug)]
pub enum Escaped {
    /// The work panicked. Carries the panic message for logging.
    Panicked(String),
    /// The runtime cancelled the task before it finished.
    Cancelled(String),
}

impl std::fmt::Display for Escaped {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Panicked(message) | Self::Cancelled(message) => f.write_str(message),
        }
    }
}

impl std::error::Error for Escaped {}

#[cfg(feature = "tokio")]
impl From<tokio::task::JoinError> for Escaped {
    fn from(join: tokio::task::JoinError) -> Self {
        if join.is_panic() {
            Self::Panicked(join.to_string())
        } else {
            Self::Cancelled(join.to_string())
        }
    }
}

/// The work did not finish within its budget.
///
/// Under Tokio the future was dropped at the deadline. Inline, it ran to
/// completion and its output was discarded.
#[derive(Debug)]
pub struct Elapsed;

/// Run `future` so that a panic inside it is returned instead of unwinding.
///
/// Under Tokio the future is spawned and aborted if this call is dropped.
/// Inline, it is polled in place.
///
/// # Errors
///
/// [`Escaped`] when the future panicked or its task was cancelled.
pub async fn contain<F>(future: F) -> Result<F::Output, Escaped>
where
    F: Future + Send + 'static,
    F::Output: Send + 'static,
{
    #[cfg(feature = "tokio")]
    if let Some(runtime) = crate::drive::runtime() {
        let task = tokio_util::task::AbortOnDropHandle::new(runtime.spawn(future));
        return task.await.map_err(Escaped::from);
    }
    AssertUnwindSafe(future)
        .catch_unwind()
        .await
        .map_err(|payload| Escaped::Panicked(panic_message(payload.as_ref())))
}

/// Run `future` for `budget`, not counting time `extension` reports meanwhile.
///
/// `extension` is read again whenever the deadline passes, so time it gains
/// while the future runs pushes the deadline out. Inline, the budget is
/// checked once the future returns.
///
/// # Errors
///
/// [`Elapsed`] when the budget ran out.
pub async fn timeout<F: Future>(
    budget: Duration,
    extension: impl Fn() -> Duration,
    future: F,
) -> Result<F::Output, Elapsed> {
    let start = Instant::now();
    #[cfg(feature = "tokio")]
    if crate::drive::runtime().is_some() {
        let mut future = std::pin::pin!(future);
        loop {
            // A budget too large for the clock to represent never expires.
            let Some(deadline) = start.checked_add(budget.saturating_add(extension())) else {
                return Ok(future.await);
            };
            if let Ok(output) = tokio::time::timeout_at(deadline, &mut future).await {
                return Ok(output);
            }
            if start
                .checked_add(budget.saturating_add(extension()))
                .is_some_and(|extended| extended <= deadline)
            {
                return Err(Elapsed);
            }
        }
    }
    let output = future.await;
    if start.elapsed() > budget.saturating_add(extension()) {
        Err(Elapsed)
    } else {
        Ok(output)
    }
}

/// Wait for `duration`. Inline, this blocks the calling thread.
pub async fn sleep(duration: Duration) {
    #[cfg(feature = "tokio")]
    if crate::drive::runtime().is_some() {
        return tokio::time::sleep(duration).await;
    }
    #[expect(
        clippy::disallowed_methods,
        reason = "reached only when no runtime drives this thread, so blocking it is the wait"
    )]
    std::thread::sleep(duration);
}

/// Run blocking `work` off the runtime's worker threads, or inline.
///
/// # Errors
///
/// [`Escaped`] when `work` panicked or its task was cancelled.
pub async fn blocking<R, W>(work: W) -> Result<R, Escaped>
where
    R: Send + 'static,
    W: FnOnce() -> R + Send + 'static,
{
    #[cfg(feature = "tokio")]
    if let Some(runtime) = crate::drive::runtime() {
        return runtime.spawn_blocking(work).await.map_err(Escaped::from);
    }
    std::panic::catch_unwind(AssertUnwindSafe(work))
        .map_err(|payload| Escaped::Panicked(panic_message(payload.as_ref())))
}

// -----------------------------------------------------------------------------
// Utilities
// -----------------------------------------------------------------------------

fn panic_message(payload: &(dyn Any + Send)) -> String {
    let message = payload
        .downcast_ref::<&str>()
        .map(|s| (*s).to_owned())
        .or_else(|| payload.downcast_ref::<String>().cloned())
        .unwrap_or_else(|| "<non-string payload>".to_owned());
    format!("panicked with message {message:?}")
}
