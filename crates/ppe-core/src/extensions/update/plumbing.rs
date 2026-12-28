// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Steps of [`super::apply`] that copy and collect values.
//!
//! Verus believes the contracts here and does not read the code behind them, so
//! that code may use any Rust. Each contract has a test in `super::tests` that
//! must fail when the code breaks it. A step that decides what a plugin may
//! change belongs in [`super`], where it is proved.

use std::collections::HashMap;
use std::sync::Arc;

#[cfg(verus)]
use vstd::prelude::*;

#[cfg(verus)]
use super::proofs::older_of;

use crate::extensions::raw_credentials::{DelegationKey, RawDelegatedToken};

/// A copy of the canonical slot to merge into, or an empty one.
#[cfg_attr(verus, verus_verify(external_body))]
#[cfg_attr(verus, verus_spec(copy =>
    ensures
        canonical is Some ==> cloned(*canonical->0, copy),
        canonical is None ==> T::default.ensures((), copy),
))]
pub(super) fn copy_or_default<T: Clone + Default>(canonical: Option<Arc<T>>) -> T {
    canonical.as_deref().cloned().unwrap_or_default()
}

/// The greater of two ages. A standing age stays unless the other is greater, so
/// it also stays when one of them is not a number.
#[cfg_attr(verus, verus_verify(external_body))]
#[cfg_attr(verus, verus_spec(age =>
    ensures
        age == older_of(standing, returned),
))]
pub(super) fn older(standing: f64, returned: f64) -> f64 {
    if returned > standing {
        returned
    } else {
        standing
    }
}

/// Add each minted token whose key is new. An existing key keeps its token.
#[cfg_attr(verus, verus_verify(external_body))]
#[cfg_attr(verus, verus_spec(
    ensures
        final(tokens)@ == minted@.union_prefer_right(old(tokens)@),
))]
pub(super) fn add_missing_tokens(
    tokens: &mut HashMap<DelegationKey, RawDelegatedToken>,
    minted: &HashMap<DelegationKey, RawDelegatedToken>,
) {
    for (key, token) in minted {
        tokens.entry(key.clone()).or_insert_with(|| token.clone());
    }
}
