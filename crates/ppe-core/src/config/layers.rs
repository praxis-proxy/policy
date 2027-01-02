// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Which layers of a block are in force when they are stacked from the most
//! general to the most specific.

#[cfg(verus)]
use vstd::prelude::*;

#[cfg(verus)]
verus! {

/// The layers that count: a layer that replaces what it inherits drops every
/// layer before it, and no other layer drops anything.
pub(in crate::config) open spec fn standing<L>(layers: Seq<L>, replaces: spec_fn(L) -> bool) -> Seq<L>
    decreases layers.len(),
{
    if layers.len() == 0 {
        layers
    } else if replaces(layers.last()) {
        Seq::empty().push(layers.last())
    } else {
        standing(layers.drop_last(), replaces).push(layers.last())
    }
}

} // verus!

/// The layers in force, in the order they stack. A layer for which `replaces`
/// holds drops the ones before it.
#[cfg_attr(verus, verus_spec(result =>
    requires
        forall|layer: &L| #[trigger] replaces.requires((layer,)),
    ensures
        forall|says: spec_fn(L) -> bool| (forall|layer: &L, answer: bool| #[trigger] replaces.ensures((layer,), answer)
            ==> answer == says(*layer)) ==> result@ == #[trigger] standing(layers@, says),
))]
pub(super) fn in_force<L>(layers: Vec<L>, replaces: impl Fn(&L) -> bool) -> Vec<L> {
    let mut kept = Vec::new();
    #[cfg_attr(verus, verus_spec(it =>
        invariant
            it.seq() == layers@,
            forall|layer: &L| #[trigger] replaces.requires((layer,)),
            forall|says: spec_fn(L) -> bool| (forall|layer: &L, answer: bool| #[trigger] replaces.ensures((layer,), answer)
                ==> answer == says(*layer)) ==> kept@ == #[trigger] standing(layers@.take(it.index@), says),
    ))]
    for layer in layers {
        #[cfg(verus)]
        proof_decl! {
            let ghost before = kept@;
            let ghost seen = it.index@ as int;
        }
        let starts_over = replaces(&layer);
        if starts_over {
            kept.clear();
        }
        kept.push(layer);
        #[cfg(verus)]
        proof! {
            assert(layers@.take(seen + 1).drop_last() == layers@.take(seen));
            assert(replaces.ensures((&layer,), starts_over));
            assert forall|says: spec_fn(L) -> bool| (forall|layer: &L, answer: bool| #[trigger] replaces.ensures((layer,), answer)
                ==> answer == says(*layer)) implies kept@ == #[trigger] standing(layers@.take(seen + 1), says) by {
                assert(before == standing(layers@.take(seen), says));
                assert(starts_over == says(layer));
            }
        }
    }
    #[cfg(verus)]
    proof! {
        assert(layers@.take(layers@.len() as int) == layers@);
    }
    kept
}
