// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Whether the pipeline goes on after a plugin.
//!
//! Every phase that waits for its plugins asks here, so that a failure means the
//! same in each of them. The executor reports what became of a plugin and does
//! what the answer says.

use crate::plugin::OnError;
#[cfg(verus)]
use vstd::prelude::*;

#[cfg(verus)]
verus! {

/// The request may go on after this plugin: it said so, or it failed and its
/// `on_error` accepts that.
pub(super) open spec fn permits(ending: Ending, on_error: OnError) -> bool {
    ending is Allowed || (ending is Failed && !(on_error is Fail))
}

/// Another plugin's denial explains why this one said nothing.
pub(super) open spec fn permits_or_cancelled(ending: Ending, on_error: OnError) -> bool {
    permits(ending, on_error) || ending is Cancelled
}

} // verus!

/// What became of a plugin.
#[cfg_attr(verus, verus_verify(external_derive))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Ending {
    /// It let the request continue.
    Allowed,
    /// It was stopped because another plugin of its phase had denied.
    Cancelled,
    /// It asked to stop the request.
    Denied,
    /// It failed, panicked, ran out of time or returned an unreadable result.
    Failed,
    /// Its task ended and nobody knows what it decided.
    Lost,
}

/// What the pipeline does next.
#[cfg_attr(verus, verus_verify(external_derive))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Ruling {
    /// Report the failure and go on.
    Excuse {
        /// Whether the plugin is also turned off.
        disables: bool,
    },
    /// Deny the request.
    Halt,
    /// Go on.
    Proceed,
}

/// Rule on one plugin. `can_block` is whether its phase may stop the request.
#[cfg_attr(verus, verus_spec(ruling =>
    ensures
        can_block ==> (ruling is Halt <==> !permits_or_cancelled(ending, on_error)),
        !can_block ==> !(ruling is Halt),
        ruling is Excuse <==> !(ruling is Halt) && (ending is Failed || ending is Lost),
        ruling is Excuse ==> ruling == (Ruling::Excuse { disables: on_error is Disable }),
))]
pub(super) fn rule(ending: Ending, on_error: OnError, can_block: bool) -> Ruling {
    match ending {
        Ending::Allowed | Ending::Cancelled => Ruling::Proceed,
        Ending::Denied if can_block => Ruling::Halt,
        Ending::Denied => Ruling::Proceed,
        // Under every `on_error`, since nobody knows what it would have decided.
        Ending::Lost if can_block => Ruling::Halt,
        Ending::Failed if can_block && matches!(on_error, OnError::Fail) => Ruling::Halt,
        Ending::Failed | Ending::Lost => Ruling::Excuse {
            disables: matches!(on_error, OnError::Disable),
        },
    }
}

/// The first of `plugins` that halts a phase whose plugins ran side by side.
///
/// A cancelled plugin counts if none halts. That a denial explains every
/// cancellation is up to the code that cancels, and a mistake there must not
/// let the request through.
#[cfg_attr(verus, verus_spec(halting =>
    ensures
        halting is None ==> forall|i: int| 0 <= i < plugins.len() ==> permits(#[trigger] plugins[i].0, plugins[i].1),
        halting is Some ==> halting->0 < plugins.len(),
        halting is Some ==> !permits(plugins[halting->0 as int].0, plugins[halting->0 as int].1),
        halting is Some && !(plugins[halting->0 as int].0 is Cancelled) ==> forall|i: int| 0 <= i < halting->0
            ==> permits_or_cancelled(#[trigger] plugins[i].0, plugins[i].1),
        halting is Some && plugins[halting->0 as int].0 is Cancelled ==> forall|i: int| 0 <= i < plugins.len()
            ==> permits_or_cancelled(#[trigger] plugins[i].0, plugins[i].1),
))]
pub(super) fn first_halt(plugins: &[(Ending, OnError)]) -> Option<usize> {
    let mut cancelled = None;
    let mut index = 0;
    #[cfg_attr(verus, verus_spec(
        invariant
            index <= plugins.len(),
            cancelled is None ==> forall|i: int| 0 <= i < index ==> permits(#[trigger] plugins[i].0, plugins[i].1),
            cancelled is Some ==> cancelled->0 < index && plugins[cancelled->0 as int].0 is Cancelled,
            forall|i: int| 0 <= i < index ==> permits_or_cancelled(#[trigger] plugins[i].0, plugins[i].1),
        ensures
            index == plugins.len(),
        decreases plugins.len() - index,
    ))]
    while let Some(&(ending, on_error)) = plugins.get(index) {
        if matches!(rule(ending, on_error, true), Ruling::Halt) {
            return Some(index);
        }
        if cancelled.is_none() && matches!(ending, Ending::Cancelled) {
            cancelled = Some(index);
        }
        index += 1;
    }
    cancelled
}

#[cfg(test)]
mod tests {
    use super::*;

    const ENDINGS: [Ending; 5] = [
        Ending::Allowed,
        Ending::Cancelled,
        Ending::Denied,
        Ending::Failed,
        Ending::Lost,
    ];
    const SETTINGS: [OnError; 3] = [OnError::Fail, OnError::Ignore, OnError::Disable];

    #[test]
    fn only_a_blocking_phase_halts() {
        for ending in ENDINGS {
            for on_error in SETTINGS {
                assert_ne!(rule(ending, on_error, false), Ruling::Halt, "{ending:?}");
            }
        }
    }

    #[test]
    fn on_error_excuses_a_failure_but_not_a_denial_or_a_lost_task() {
        for on_error in SETTINGS {
            assert_eq!(rule(Ending::Denied, on_error, true), Ruling::Halt);
            assert_eq!(rule(Ending::Lost, on_error, true), Ruling::Halt);
        }
        for (on_error, expected) in [
            (OnError::Fail, Ruling::Halt),
            (OnError::Ignore, Ruling::Excuse { disables: false }),
            (OnError::Disable, Ruling::Excuse { disables: true }),
        ] {
            assert_eq!(rule(Ending::Failed, on_error, true), expected);
        }
    }

    #[test]
    fn a_phase_halts_at_its_first_halting_plugin() {
        let ignored = (Ending::Failed, OnError::Ignore);
        let denied = (Ending::Denied, OnError::Ignore);
        let cancelled = (Ending::Cancelled, OnError::Fail);
        for (plugins, expected) in [
            (vec![], None),
            (vec![(Ending::Allowed, OnError::Fail), ignored], None),
            (vec![ignored, denied, denied], Some(1)),
            (vec![cancelled, denied], Some(1)),
            (vec![ignored, cancelled, cancelled], Some(1)),
        ] {
            assert_eq!(first_halt(&plugins), expected, "{plugins:?}");
        }
    }
}
