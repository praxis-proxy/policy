// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Steps of [`CompiledRoute::apply_layer`] that compare fields and merge maps.
//!
//! Verus believes the contracts here and does not read the code behind them, so
//! that code may use any Rust. Each contract has a test that must fail when the
//! code breaks it.
//!
//! [`CompiledRoute::apply_layer`]: crate::rules::CompiledRoute::apply_layer

use std::collections::{HashMap, HashSet};

#[cfg(verus)]
use vstd::prelude::*;

#[cfg(verus)]
use super::proofs::is_redefined;
use crate::pipeline::FieldRule;
use crate::plugin_decl::PluginOverride;

/// Remove the rules for fields that `newer` has a rule for.
#[cfg_attr(verus, verus_verify(external_body))]
#[cfg_attr(verus, verus_spec(
    ensures
        final(rules)@ == old(rules)@.filter(|rule: FieldRule| !is_redefined(rule, newer@)),
))]
pub(super) fn drop_redefined(rules: &mut Vec<FieldRule>, newer: &[FieldRule]) {
    let redefined: HashSet<&str> = newer.iter().map(|rule| rule.field.as_str()).collect();
    rules.retain(|rule| !redefined.contains(rule.field.as_str()));
}

/// Add the overrides of a more specific layer, which win for the same plugin.
#[cfg_attr(verus, verus_verify(external_body))]
#[cfg_attr(verus, verus_spec(
    ensures
        final(overrides)@ == old(overrides)@.union_prefer_right(newer@),
))]
pub(super) fn add_overrides(
    overrides: &mut HashMap<String, PluginOverride>,
    newer: HashMap<String, PluginOverride>,
) {
    overrides.extend(newer);
}
