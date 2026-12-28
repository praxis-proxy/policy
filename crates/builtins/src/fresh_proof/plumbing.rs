// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! The steps of [`super::UsedProofs`] that Verus cannot read.
//!
//! Verus believes the contracts here and does not read the code behind them, so
//! that code may use any Rust. Each contract has a test that must fail when the
//! code breaks it.

use std::collections::{BTreeSet, HashMap};

use praxis_policy_core::extensions::KeyBinding;
#[cfg(verus)]
use vstd::prelude::*;

use super::ProofId;

/// How many proofs of each scope are remembered.
#[cfg_attr(verus, verus_verify(external_body))]
pub(crate) struct Held(HashMap<String, usize>);

#[cfg_attr(verus, verus_verify)]
impl Held {
    /// No proof of any scope.
    #[cfg_attr(verus, verus_verify(external_body))]
    pub(super) fn new() -> Self {
        Self(HashMap::new())
    }

    /// How many there are of `scope`.
    #[cfg_attr(verus, verus_verify(external_body))]
    pub(super) fn count(&self, scope: &str) -> usize {
        self.0.get(scope).copied().unwrap_or(0)
    }

    /// Count one more of `scope`.
    #[cfg_attr(verus, verus_verify(external_body))]
    pub(super) fn add(&mut self, scope: &str) {
        *self.0.entry(scope.to_owned()).or_default() += 1;
    }

    /// Count one less of `scope`.
    #[cfg_attr(verus, verus_verify(external_body))]
    pub(super) fn release(&mut self, scope: &str) {
        if let Some(count) = self.0.get_mut(scope) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                self.0.remove(scope);
            }
        }
    }
}

/// Take out the entry with the earliest time, if that time is over at `now`.
#[cfg_attr(verus, verus_verify(external_body))]
#[cfg_attr(verus, verus_spec(result =>
    ensures
        match result {
            Some(entry) => {
                &&& old(entries)@.contains(entry)
                &&& entry.0 <= now
                &&& final(entries)@ == old(entries)@.remove(entry)
                &&& final(entries)@.len() < old(entries)@.len()
            },
            None => {
                &&& final(entries)@ == old(entries)@
                &&& forall|entry: (i64, String, String)| #[trigger] old(entries)@.contains(entry) ==> entry.0 > now
            },
        },
))]
pub(super) fn take_expired(
    entries: &mut BTreeSet<(i64, String, String)>,
    now: i64,
) -> Option<(i64, String, String)> {
    if entries.first()?.0 > now {
        return None;
    }
    entries.pop_first()
}

/// Put in a proof that is remembered `until` then.
#[cfg_attr(verus, verus_verify(external_body))]
#[cfg_attr(verus, verus_spec(
    ensures
        final(entries)@ == old(entries)@.insert((until, id.0, id.1)),
))]
pub(super) fn file(entries: &mut BTreeSet<(i64, String, String)>, until: i64, id: &ProofId) {
    let (scope, id) = id.clone();
    entries.insert((until, scope, id));
}

/// Whether two bindings are the same.
#[cfg_attr(verus, verus_verify(external_body))]
pub(super) fn same_binding(one: &KeyBinding, other: &KeyBinding) -> bool {
    one == other
}
