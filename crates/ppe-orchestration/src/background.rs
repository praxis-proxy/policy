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
    /// Set once [`Self::close_if_idle`] succeeds. Admission and that decision
    /// take this lock, so exactly one of them wins.
    #[cfg(feature = "tokio")]
    closed: std::sync::Arc<std::sync::Mutex<bool>>,
}

impl Background {
    /// Detach `work` and track it until it finishes.
    ///
    /// # Errors
    ///
    /// Returns `work` unstarted when no runtime can run it detached, or once
    /// [`Self::close_if_idle`] or [`Self::close`] has closed admission.
    pub fn spawn<F>(&self, work: F) -> Result<Task, F>
    where
        F: Future<Output = ()> + Send + 'static,
    {
        #[cfg(feature = "tokio")]
        if let Some(runtime) = crate::drive::runtime() {
            // Admitted once the token exists: it counts as tracked work. The
            // spawn, and a drop of `work` if the runtime refuses it, happen
            // after the lock is released, since both can run host code.
            let admitted = {
                let closed = self
                    .closed
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                (!*closed).then(|| self.tracker.token())
            };
            if let Some(token) = admitted {
                return Ok(Task(runtime.spawn(async move {
                    let _tracked = token;
                    work.await;
                })));
            }
        }
        Err(work)
    }

    /// Stop admitting work, if no tracked work remains.
    ///
    /// Returns `false`, admitting as before, while any work is tracked. A
    /// blocking caller cannot tell whether a thread will be free to run that
    /// work: the runtime may have no worker left, or no one driving it at all.
    /// So the work must be gone, not just runnable, before it waits. Once this
    /// returns `true`, [`Self::spawn`] hands work back unstarted.
    pub fn close_if_idle(&self) -> bool {
        #[cfg(feature = "tokio")]
        {
            let mut closed = self
                .closed
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if !self.tracker.is_empty() {
                return false;
            }
            *closed = true;
            // `TaskTracker::wait` also needs the tracker's own close.
            self.tracker.close();
            true
        }
        #[cfg(not(feature = "tokio"))]
        {
            true
        }
    }

    /// Admit work again, for the next lifecycle after a shutdown closed
    /// admission.
    pub fn reopen(&self) {
        #[cfg(feature = "tokio")]
        {
            *self
                .closed
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = false;
            self.tracker.reopen();
        }
    }

    /// Stop admitting work, whatever is still tracked.
    ///
    /// From here on [`Self::spawn`] hands work back unstarted, until
    /// [`Self::reopen`]. Work admitted earlier keeps running; [`Self::wait`]
    /// waits for it.
    pub fn close(&self) {
        #[cfg(feature = "tokio")]
        {
            *self
                .closed
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = true;
            self.tracker.close();
        }
    }

    /// Wait for tracked work to finish, once admission is closed.
    pub async fn wait(&self) {
        #[cfg(feature = "tokio")]
        self.tracker.wait().await;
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
