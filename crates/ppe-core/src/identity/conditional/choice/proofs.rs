// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! What it means to choose the right branch.

use vstd::prelude::*;

use super::{Answer, Choice, Progress};

verus! {

/// The condition of this branch holds, and no branch before it is unconditional.
pub(in crate::identity::conditional) open spec fn branch_applies(answers: Seq<Answer>, i: int) -> bool {
    &&& 0 <= i < answers.len()
    &&& answers[i] is Holds
    &&& forall|j: int| 0 <= j < i ==> !(#[trigger] answers[j] is Unconditional)
}

/// This branch has no condition, and the one of every branch before it fails.
pub(in crate::identity::conditional) open spec fn is_the_fallback(answers: Seq<Answer>, i: int) -> bool {
    &&& 0 <= i < answers.len()
    &&& answers[i] is Unconditional
    &&& forall|j: int| 0 <= j < i ==> #[trigger] answers[j] is Fails
}

/// Whether `choice` is the one that the documentation of the group promises.
pub(in crate::identity::conditional) open spec fn is_the_choice(exclusive: bool, answers: Seq<Answer>, choice: Choice) -> bool {
    match choice {
        Choice::Run(i) => {
            ||| is_the_fallback(answers, i as int)
            ||| branch_applies(answers, i as int) && forall|j: int| j != i && #[trigger] branch_applies(answers, j)
                ==> !exclusive && i < j
        },
        Choice::Ambiguous(held) => {
            &&& exclusive
            &&& held.len() >= 2
            &&& in_order(held@)
            &&& forall|i: usize| #[trigger] held@.contains(i) <==> branch_applies(answers, i as int)
        },
        Choice::NoBranch => forall|i: int| 0 <= i < answers.len() ==> #[trigger] answers[i] is Fails,
    }
}

/// Whatever the branches after these say, the choice is the same.
pub(in crate::identity::conditional) open spec fn cannot_change(exclusive: bool, answers: Seq<Answer>) -> bool {
    forall|more: Seq<Answer>, choice: Choice| is_the_choice(exclusive, answers, choice)
        ==> #[trigger] is_the_choice(exclusive, answers + more, choice)
}

/// Each position once.
pub(in crate::identity::conditional) open spec fn in_order(positions: Seq<usize>) -> bool {
    forall|i: int, j: int| 0 <= i < j < positions.len() ==> positions[i] < positions[j]
}

pub(in crate::identity::conditional) open spec fn all_completed(resolvers: Seq<Progress>) -> bool {
    forall|i: int| 0 <= i < resolvers.len() ==> #[trigger] resolvers[i] is Completed
}

pub(in crate::identity::conditional) proof fn nothing_after_it_matters(exclusive: bool, answers: Seq<Answer>)
    requires
        answers.len() > 0,
        answers.last() is Unconditional || !exclusive && answers.last() is Holds,
    ensures
        cannot_change(exclusive, answers),
{
    let last = answers.len() - 1;
    assert forall|more: Seq<Answer>, choice: Choice| is_the_choice(exclusive, answers, choice) implies #[trigger]
        is_the_choice(exclusive, answers + more, choice) by {
        let all = answers + more;
        assert forall|i: int| 0 <= i < answers.len() implies all[i] == answers[i] by {}
        assert forall|i: int| 0 <= i < answers.len() implies branch_applies(all, i) == branch_applies(answers, i) by {
            assert forall|j: int| 0 <= j < i implies all[j] == answers[j] by {}
        }
        if answers.last() is Unconditional {
            assert forall|i: int| answers.len() <= i implies !branch_applies(all, i) by {
                assert(all[last] is Unconditional);
            }
        }
        match choice {
            Choice::Run(i) => {
                if is_the_fallback(answers, i as int) {
                    assert(is_the_fallback(all, i as int));
                } else {
                    assert(branch_applies(all, i as int));
                }
            },
            Choice::Ambiguous(held) => {
                assert forall|i: usize| #[trigger] held@.contains(i) <==> branch_applies(all, i as int) by {
                    if i < answers.len() {
                        assert(branch_applies(all, i as int) == branch_applies(answers, i as int));
                    }
                }
            },
            Choice::NoBranch => assert(answers[last] is Fails),
        }
    }
}

pub(in crate::identity::conditional) proof fn one_more_held(held: Seq<usize>, next: usize)
    requires
        in_order(held),
        forall|i: usize| #[trigger] held.contains(i) ==> i < next,
    ensures
        in_order(held.push(next)),
        forall|i: usize| #[trigger] held.push(next).contains(i) <==> held.contains(i) || i == next,
{
    let more = held.push(next);
    assert forall|i: int, j: int| 0 <= i < j < more.len() implies more[i] < more[j] by {
        assert(held.contains(held[i]));
    }
    assert forall|i: usize| #[trigger] more.contains(i) <==> held.contains(i) || i == next by {
        if held.contains(i) {
            let at = choose|at: int| 0 <= at < held.len() && held[at] == i;
            assert(more[at] == i);
        }
        assert(more[held.len() as int] == next);
    }
}

} // verus!
