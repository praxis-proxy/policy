// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Which branch of a `first_applicable:` group a request runs, and whether that
//! branch did its part. Verus proves both.

#[cfg(verus)]
mod proofs;

#[cfg(verus)]
use proofs::*;
#[cfg(verus)]
use vstd::prelude::*;

/// What the condition of a branch says about a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(verus, verus_verify(external_derive))]
pub(super) enum Answer {
    Holds,
    Fails,
    /// The branch has no condition.
    Unconditional,
}

/// The branches are named by their position in the group.
#[derive(Debug, PartialEq, Eq)]
#[cfg_attr(verus, verus_verify(external_derive))]
pub(super) enum Choice {
    Run(usize),
    /// More than one branch of an exclusive group holds.
    Ambiguous(Vec<usize>),
    NoBranch,
}

/// Whether the branches after these cannot change the choice, so their conditions
/// need no evaluation.
#[cfg_attr(verus, verus_spec(result =>
    ensures
        result ==> cannot_change(exclusive, answers@),
))]
pub(super) fn settled(exclusive: bool, answers: &[Answer]) -> bool {
    let last = answers.len();
    if last == 0 {
        return false;
    }
    let result = match answers.get(last - 1) {
        Some(Answer::Unconditional) => true,
        Some(Answer::Holds) => !exclusive,
        _ => false,
    };
    #[cfg(verus)]
    proof! {
        if result {
            nothing_after_it_matters(exclusive, answers@);
        }
    }
    result
}

/// Choose from the answers of a group's branches, in their order.
#[cfg_attr(verus, verus_spec(result =>
    ensures
        is_the_choice(exclusive, answers@, result),
))]
pub(super) fn choose(exclusive: bool, answers: &[Answer]) -> Choice {
    let mut held: Vec<usize> = Vec::new();
    let mut fallback = None;
    let mut next = 0;
    #[cfg_attr(verus, verus_spec(
        invariant
            next <= answers.len(),
            forall|i: int| 0 <= i < next ==> !(#[trigger] answers@[i] is Unconditional),
            fallback matches Some(i) ==> i == next && next < answers.len() && answers@[next as int] is Unconditional,
            exclusive || held.len() == 0 && forall|i: int| 0 <= i < next ==> #[trigger] answers@[i] is Fails,
            in_order(held@),
            forall|i: usize| #[trigger] held@.contains(i) <==> i < next && branch_applies(answers@, i as int),
        ensures
            fallback is None ==> next == answers.len(),
        decreases answers.len() - next,
    ))]
    while let Some(answer) = answers.get(next) {
        match answer {
            Answer::Unconditional => {
                fallback = Some(next);
                break;
            },
            Answer::Holds if !exclusive => return Choice::Run(next),
            Answer::Holds => {
                #[cfg(verus)]
                proof! { one_more_held(held@, next); }
                held.push(next);
            },
            Answer::Fails => {},
        }
        next += 1;
    }
    #[cfg(verus)]
    proof! {
        assert forall|i: int| held.len() == 0 && 0 <= i < next implies #[trigger] answers@[i] is Fails by {
            if answers@[i] is Holds {
                assert(held@.contains(i as usize));
            }
        }
        if held.len() == 1 {
            let only = held@[0];
            assert(held@.contains(only));
            assert forall|j: int| #[trigger] branch_applies(answers@, j) implies j == only by {
                assert(held@.contains(j as usize));
            }
        }
    }
    if held.len() > 1 {
        return Choice::Ambiguous(held);
    }
    match (held.pop(), fallback) {
        (Some(branch), _) | (None, Some(branch)) => Choice::Run(branch),
        (None, None) => Choice::NoBranch,
    }
}

/// How far a resolver of the chosen branch got.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(verus, verus_verify(external_derive))]
pub(super) enum Progress {
    NotRun,
    Started,
    Completed,
}

/// What the chosen branch left undone.
#[derive(Debug, PartialEq, Eq)]
#[cfg_attr(verus, verus_verify(external_derive))]
pub(super) enum Fault {
    /// The resolver at this position did not complete.
    Resolver(usize),
    /// The slot that the group fills is empty.
    Slot,
}

/// `slot_filled` is `None` for a group without `fills:`.
#[cfg_attr(verus, verus_spec(result =>
    ensures
        result is None <==> all_completed(resolvers@) && slot_filled != Some(false),
        result matches Some(Fault::Resolver(i)) ==> i < resolvers.len() && !(resolvers@[i as int] is Completed),
))]
pub(super) fn fault(resolvers: &[Progress], slot_filled: Option<bool>) -> Option<Fault> {
    let mut next = 0;
    #[cfg_attr(verus, verus_spec(
        invariant
            next <= resolvers.len(),
            forall|i: int| 0 <= i < next ==> #[trigger] resolvers@[i] is Completed,
        ensures
            next == resolvers.len(),
        decreases resolvers.len() - next,
    ))]
    while let Some(progress) = resolvers.get(next) {
        if !matches!(progress, Progress::Completed) {
            return Some(Fault::Resolver(next));
        }
        next += 1;
    }
    if matches!(slot_filled, Some(false)) {
        return Some(Fault::Slot);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every list of up to four answers.
    fn every_list() -> Vec<Vec<Answer>> {
        let mut lists = vec![Vec::new()];
        let mut longest = lists.clone();
        for _ in 0..4 {
            longest = longest
                .iter()
                .flat_map(|list| {
                    [Answer::Holds, Answer::Fails, Answer::Unconditional].map(|answer| {
                        let mut longer = list.clone();
                        longer.push(answer);
                        longer
                    })
                })
                .collect();
            lists.extend(longest.iter().cloned());
        }
        lists
    }

    /// The choice as the guide words it.
    fn expected(exclusive: bool, answers: &[Answer]) -> Choice {
        let end = answers
            .iter()
            .position(|answer| *answer == Answer::Unconditional);
        let mut held: Vec<usize> = (0..end.unwrap_or(answers.len()))
            .filter(|at| answers.get(*at) == Some(&Answer::Holds))
            .collect();
        if exclusive && held.len() > 1 {
            return Choice::Ambiguous(held);
        }
        held.truncate(1);
        held.pop().or(end).map_or(Choice::NoBranch, Choice::Run)
    }

    #[test]
    fn the_first_branch_that_applies_is_chosen() {
        for answers in every_list() {
            for exclusive in [false, true] {
                assert_eq!(
                    choose(exclusive, &answers),
                    expected(exclusive, &answers),
                    "{exclusive} {answers:?}"
                );
            }
        }
    }

    /// Also the other way round: no condition is evaluated for nothing.
    #[test]
    fn a_settled_choice_stays_the_same() {
        for answers in every_list() {
            for exclusive in [false, true] {
                let settled = (0..=answers.len()).find(|asked| {
                    let (asked, _) = answers.split_at(*asked);
                    settled(exclusive, asked)
                });
                let first = answers.iter().position(|answer| {
                    *answer == Answer::Unconditional || !exclusive && *answer == Answer::Holds
                });
                assert_eq!(settled, first.map(|at| at + 1), "{exclusive} {answers:?}");
                if let Some(asked) = settled {
                    let (asked, _) = answers.split_at(asked);
                    assert_eq!(choose(exclusive, asked), choose(exclusive, &answers));
                }
            }
        }
    }

    #[test]
    fn a_branch_is_at_fault_until_all_of_it_is_done() {
        use Progress::{Completed, NotRun, Started};
        for (resolvers, slot_filled, expected) in [
            (&[Completed, Completed][..], None, None),
            (&[Completed], Some(true), None),
            (&[Completed], Some(false), Some(Fault::Slot)),
            (
                &[Completed, Started, NotRun],
                Some(false),
                Some(Fault::Resolver(1)),
            ),
            (&[NotRun, Completed], Some(true), Some(Fault::Resolver(0))),
        ] {
            assert_eq!(fault(resolvers, slot_filled), expected);
        }
    }
}
