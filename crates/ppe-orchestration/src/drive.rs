// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Who drives a future: the caller's thread, or a Tokio runtime.

use std::cell::Cell;
use std::pin::pin;
use std::sync::Arc;
use std::task::{Context, Poll, Wake, Waker};
use std::thread::{self, Thread};

thread_local! {
    /// Set while [`block_on`] polls on this thread. Every primitive in this
    /// crate reads it so a blocking call keeps caller-thread semantics even
    /// when another crate in the build enabled `tokio`, and even when the
    /// thread happens to carry a runtime context. Spawning onto that runtime
    /// from a parked thread deadlocks a current-thread runtime.
    static CALLER_DRIVEN: Cell<bool> = const { Cell::new(false) };
}

/// Run `future` to completion on the calling thread.
///
/// Nothing is spawned and no runtime is created: the thread parks between
/// polls and is unparked by the future's waker. Work the engine would hand to
/// a Tokio runtime instead runs inline, in order, on this thread, so a slow
/// plugin delays the caller. A future that needs a Tokio reactor or timer
/// cannot make progress here.
///
/// ```
/// let answer = praxis_policy_orchestration::block_on(async { 6 * 7 });
/// assert_eq!(answer, 42);
/// ```
pub fn block_on<F: Future>(future: F) -> F::Output {
    let _driven = CallerDriven::enter();
    let waker = Waker::from(Arc::new(Unpark(thread::current())));
    let mut cx = Context::from_waker(&waker);
    let mut future = pin!(future);
    loop {
        if let Poll::Ready(output) = future.as_mut().poll(&mut cx) {
            return output;
        }
        thread::park();
    }
}

/// Whether work handed to this crate's primitives is driven by a Tokio
/// runtime here, so [`Background`] can detach it from the caller.
///
/// `false` without the `tokio` feature, outside a runtime, and inside
/// [`block_on`].
///
/// [`Background`]: crate::Background
pub fn runs_detached() -> bool {
    #[cfg(feature = "tokio")]
    {
        runtime().is_some()
    }
    #[cfg(not(feature = "tokio"))]
    {
        false
    }
}

/// The runtime to hand work to, when one drives this thread.
#[cfg(feature = "tokio")]
pub(crate) fn runtime() -> Option<tokio::runtime::Handle> {
    if CALLER_DRIVEN.get() {
        None
    } else {
        tokio::runtime::Handle::try_current().ok()
    }
}

struct Unpark(Thread);

impl Wake for Unpark {
    fn wake(self: Arc<Self>) {
        self.0.unpark();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.0.unpark();
    }
}

/// Restores the flag on exit, so a nested [`block_on`] leaves it set.
struct CallerDriven(bool);

impl CallerDriven {
    fn enter() -> Self {
        Self(CALLER_DRIVEN.replace(true))
    }
}

impl Drop for CallerDriven {
    fn drop(&mut self) {
        CALLER_DRIVEN.set(self.0);
    }
}
