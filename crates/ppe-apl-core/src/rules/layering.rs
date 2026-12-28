// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! How the policy layers that apply to a route are stacked.

mod plumbing;
#[cfg(verus)]
mod proofs;
#[cfg(verus)]
mod trusted;

#[cfg(verus)]
use proofs::layered;
#[cfg(verus)]
use vstd::prelude::*;

use super::CompiledRoute;

impl CompiledRoute {
    /// Apply a more-specific policy layer on top of this one. Used by
    /// orchestrators (praxis-policy-apl-runtime's visitor) to stack the unified-config
    /// hierarchy least-to-most-specific:
    ///
    /// ```text
    /// effective = CompiledRoute::default()
    /// effective.apply_layer(global_block)
    /// effective.apply_layer(default_block)
    /// effective.apply_layer(tag_block)
    /// effective.apply_layer(route_block)
    /// ```
    ///
    /// Each call adds the parameter on top of what's already there;
    /// `more_specific` wins on collisions because it represents a
    /// later/narrower layer in the inheritance chain.
    ///
    /// Merge semantics:
    /// - **`pre_invocation` / `post_invocation`**: `more_specific`'s steps append
    ///   *after* self's. Earlier layers run first — globals deny before
    ///   route-specific rules get a chance.
    /// - **`args` / `result`**: per-field; if both layers declare the
    ///   same field, `more_specific`'s rule replaces self's. Fields
    ///   only in self stay and run first; those of `more_specific` follow.
    /// - **`plugin_overrides`**: `HashMap` merge; `more_specific` wins
    ///   on key collisions, otherwise prefix's entries fill gaps.
    ///
    /// `self.route_key` is preserved — `apply_layer` doesn't overwrite
    /// identity, just policy content.
    #[cfg_attr(verus, verus_spec(
        ensures
            final(self).pre_invocation@ == old(self).pre_invocation@ + more_specific.pre_invocation@,
            final(self).post_invocation@ == old(self).post_invocation@ + more_specific.post_invocation@,
            final(self).args@ == layered(old(self).args@, more_specific.args@),
            final(self).result@ == layered(old(self).result@, more_specific.result@),
            final(self).plugin_overrides@
                == old(self).plugin_overrides@.union_prefer_right(more_specific.plugin_overrides@),
            final(self).route_key == old(self).route_key,
            final(self).response == old(self).response,
    ))]
    pub fn apply_layer(&mut self, more_specific: CompiledRoute) {
        let mut newer = more_specific;
        // pre/post-invocation: the newer steps append AFTER self.
        // Order of accumulated calls = order of evaluation.
        self.pre_invocation.append(&mut newer.pre_invocation);
        self.post_invocation.append(&mut newer.post_invocation);

        // args and result: the newer layer wins on field collision, so drop
        // the rules it redefines, then push its own.
        plumbing::drop_redefined(&mut self.args, &newer.args);
        self.args.append(&mut newer.args);
        plumbing::drop_redefined(&mut self.result, &newer.result);
        self.result.append(&mut newer.result);

        plumbing::add_overrides(&mut self.plugin_overrides, newer.plugin_overrides);

        // response: deliberately NOT layered. A custom denial response is
        // scope-local — the entity-less HTTP handler carries the `global`
        // block directly, and an entity route carries only its own
        // `response:`. Propagating it here let a `global` catch-all
        // `denyWith` leak onto every inherited entity (MCP tool / llm /
        // prompt / resource) denial with no way to opt back out. Callers
        // set `response` explicitly at the scope that owns it.
    }
}
