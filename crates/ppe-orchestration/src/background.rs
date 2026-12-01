// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Work that outlives the call that started it.

use crate::Escaped;

/// Owner of detached work, so shutdown can drain it.
///
/// Work is detached only when a Tokio runtime drives the calling thread
/// ([`runs_detached`]). Otherwise [`Self::spawn`] hands the work back
/// unstarted and the caller decides whether to run it inline or refuse it.
/// Nothing is queued, so there is nothing to overflow and nothing left to
/// drain in that mode.
///
/// [`runs_detached`]: crate::runs_detached
#[derive(Clone, Debug, Default)]
pub struct Background {
    #[cfg(feature = "tokio")]
    tracker: tokio_util::task::TaskTracker,
}

impl Background {
    /// Detach `work` and track it until it finishes.
    ///
    /// # Errors
    ///
    /// Returns `work` unstarted when no runtime can run it detached.
    pub fn spawn<F>(&self, work: F) -> Result<Task, F>
    where
        F: Future<Output = ()> + Send + 'static,
    {
        #[cfg(feature = "tokio")]
        if let Some(runtime) = crate::drive::runtime() {
            return Ok(Task(runtime.spawn(self.tracker.track_future(work))));
        }
        Err(work)
    }

    /// Whether waiting for the tracked work from this thread can finish.
    ///
    /// `false` while work is tracked and this thread drives a current-thread
    /// Tokio runtime: blocking here would park the only worker that work needs.
    pub fn can_wait_here(&self) -> bool {
        #[cfg(feature = "tokio")]
        {
            self.tracker.is_empty()
                || tokio::runtime::Handle::try_current()
                    .ok()
                    .is_none_or(|runtime| {
                        runtime.runtime_flavor() != tokio::runtime::RuntimeFlavor::CurrentThread
                    })
        }
        #[cfg(not(feature = "tokio"))]
        {
            true
        }
    }

    /// Stop tracking new work and wait for tracked work to finish.
    pub async fn close_and_wait(&self) {
        #[cfg(feature = "tokio")]
        {
            self.tracker.close();
            self.tracker.wait().await;
        }
    }
}

/// Handle to one piece of detached work.
#[derive(Debug)]
pub struct Task(TaskInner);

impl Task {
    /// Wait for the work to finish.
    ///
    /// # Errors
    ///
    /// [`Escaped`] when the work panicked or was cancelled.
    pub async fn join(self) -> Result<(), Escaped> {
        #[cfg(feature = "tokio")]
        {
            self.0.await.map_err(Escaped::from)
        }
        #[cfg(not(feature = "tokio"))]
        {
            match self.0 {}
        }
    }
}

#[cfg(feature = "tokio")]
type TaskInner = tokio::task::JoinHandle<()>;

/// No task can exist without a runtime to run it.
#[cfg(not(feature = "tokio"))]
#[derive(Debug)]
enum TaskInner {}
