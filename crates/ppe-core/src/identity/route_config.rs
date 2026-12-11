// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

// Route-level identity configuration — the parsed shape of a
// route's `authentication:` block in unified-config YAML.
//
// # Semantic note
//
// Identity binding is **hook-specific**: the `authentication:`
// block binds plugins ONLY for the `identity.resolve` hook on this
// route, independent of whatever the route's `plugins:` block does.
// This matters because in APL-driven routes, the `plugins:` block
// has different meaning (it's a per-route config-override list,
// not a dispatch list — APL controls the dispatch). Identity
// needs its own binding mechanism so the meaning is unambiguous
// regardless of whether APL is annotating the route.
//
// # YAML shapes
//
// Two accepted forms parse to the same IR. The visitor / parser
// logic in `crate::config` discriminates them.
//
// ```yaml
// # List form — implicit additive, common case
// authentication:
//   - corp-jwt
//   - spiffe-attestor
//
// # Object form — when the override flag is needed
// authentication:
//   replace_inherited: true
//   steps:
//     - legacy-basic-auth
// ```
//
// Each entry is a resolver (a bare plugin name, `run(name)`, or a map with
// `name:` + optional `config:`), a `when:`/`do:` step that runs its resolvers
// when a condition on the request holds, or a `first_applicable:` group that
// runs the first branch whose condition holds:
//
// ```yaml
// authentication:
//   - corp-jwt                       # bare name
//   - name: spiffe-attestor          # map form
//     config:
//       verify_attestation: strict
//   - when: "exists(http.request_headers['x-workload-token'])"
//     do: [workload-token]
//   - first_applicable:
//       fills: subject
//       steps:
//         - when: "http.authorization.scheme == 'bearer'"
//           do: [cluster-token]
//         - session-cookie
// ```
//
// The entries' syntax belongs to praxis-policy-apl-core, which parses them the
// way it parses `authorization:`'s steps; how they run belongs to the engine.

pub use praxis_policy_apl_core::authentication::{
    AuthenticationCondition, AuthenticationEntry, Branch, FirstApplicable, IdentitySlot,
    ResolverStep,
};
use serde::{Deserialize, Serialize};

/// A route's parsed `authentication:` block. Drives dispatch of the
/// `identity.resolve` hook for the route.
///
/// `None` on a `RouteEntry` means "no identity declared for this
/// route" — `invoke_named::<IdentityHook>` will return an empty
/// entry list when filtered for this route, and the host's
/// `IdentityPayload` flows through unchanged (no resolvers fire).
///
/// Inheritance walks `global → entity default → tags → route`,
/// appending each layer's steps to the running list. A layer setting
/// `replace_inherited` drops everything accumulated before it
/// first. See `crate::config::resolve_identity_plugins_for_route`,
/// which is where the merge lives.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RouteIdentityConfig {
    /// Ordered list of authentication entries. Empty list is valid:
    /// `authentication: { replace_inherited: true, steps: [] }` is
    /// the "explicitly opt out of inherited identity" knob.
    ///
    /// An entry can hold several resolvers, in a `when:`/`do:` step or a
    /// group's branches. Code that checks every resolver a block names, such
    /// as a host validating config overrides, walks
    /// [`resolver_steps`](Self::resolver_steps) rather than this list.
    pub steps: Vec<AuthenticationEntry>,

    /// When true, this block replaces any inherited identity steps
    /// instead of appending to them. Set via the object-form YAML
    /// (`authentication: { replace_inherited: true, steps: [...] }`).
    /// The list-form YAML always produces `false`.
    ///
    /// `crate::config::resolve_identity_plugins_for_route` honors the
    /// flag at every scope it can be written at. On a route it drops
    /// every inherited layer. On an entity default or a tag bundle it
    /// drops what stacked before it, while the layers after it and the
    /// route still append, so declaration order decides what survives.
    /// A drop written above the route is reported at config load, since
    /// the route it strips is not where the flag is written.
    #[serde(default, skip_serializing_if = "is_false")]
    pub replace_inherited: bool,
}

impl RouteIdentityConfig {
    /// Every resolver the block names, in declaration order, including those
    /// in `when:`/`do:` steps and in group branches that may never be chosen.
    ///
    /// Each names a plugin registered under the `identity.resolve` hook. Its
    /// failure handling is the `on_error:` of the plugin's own `plugins:`
    /// declaration. A `config_override` reuses the per-call override pathway:
    /// `create_override_instance` builds an instance with the merged config.
    ///
    /// The resolvers that run on a request compose: each contributes the slot
    /// it fills (JWT → `subject`; SPIFFE → `caller_workload`) to the
    /// accumulating `IdentityPayload`.
    pub fn resolver_steps(&self) -> impl Iterator<Item = &ResolverStep> {
        self.steps
            .iter()
            .flat_map(AuthenticationEntry::resolver_steps)
    }
}

/// `#[serde(skip_serializing_if = "is_false")]` helper — keeps
/// the YAML round-trip clean by omitting the default `false`.
fn is_false(b: &bool) -> bool {
    !*b
}

#[cfg(test)]
#[allow(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::print_stderr,
    clippy::print_stdout,
    clippy::unwrap_used,
    reason = "tests"
)]
mod tests {
    use super::*;

    fn bare(name: &str) -> AuthenticationEntry {
        AuthenticationEntry::Resolver(ResolverStep::bare(name))
    }

    #[test]
    fn resolver_steps_walks_into_conditions_and_every_branch() {
        let config: RouteIdentityConfig = serde_yaml::from_str(
            "steps:\n  - a\n  - { when: \"http.method == 'GET'\", do: [b, c] }\n  - \
             first_applicable: { steps: [ { when: \"http.method == 'POST'\", do: [d] }, e ] }\n",
        )
        .unwrap();
        let names: Vec<&str> = config.resolver_steps().map(|s| s.name.as_str()).collect();
        assert_eq!(names, ["a", "b", "c", "d", "e"]);
    }

    #[test]
    fn config_default_is_empty_additive() {
        let c = RouteIdentityConfig::default();
        assert!(c.steps.is_empty());
        assert!(!c.replace_inherited);
    }

    #[test]
    fn serializes_without_default_replace_inherited() {
        // `replace_inherited: false` should round-trip as absent —
        // it's the default and clutters the YAML otherwise.
        let c = RouteIdentityConfig {
            steps: vec![bare("corp-jwt")],
            replace_inherited: false,
        };
        let yaml = serde_yaml::to_string(&c).unwrap();
        assert!(!yaml.contains("replace_inherited"), "got: {yaml}");
        assert!(yaml.contains("corp-jwt"), "got: {yaml}");
    }

    #[test]
    fn serializes_with_explicit_replace_inherited() {
        let c = RouteIdentityConfig {
            steps: vec![bare("legacy-basic-auth")],
            replace_inherited: true,
        };
        let yaml = serde_yaml::to_string(&c).unwrap();
        assert!(yaml.contains("replace_inherited: true"), "got: {yaml}");
    }
}
