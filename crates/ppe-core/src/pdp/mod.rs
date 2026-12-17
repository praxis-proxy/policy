// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

// Decision points. A host registers a `PdpFactory` per backend kind, and its
// own resolvers, on the engine. Each config load builds `global.pdp[]` through
// the factories into a `PdpRouter` beside the host's resolvers, and commits it
// in the same snapshot as the routes that call it, so a reload cannot pair one
// config's policy with another's decision points.

/// Optional bounded cache around PDP Allow/Deny decisions.
pub mod decision_cache;
/// Builds a decision point from config, with the host services it may use.
pub mod factory;
/// Routes a decision point call to the resolver for its dialect.
pub mod router;

pub use decision_cache::{
    CachedPdpResolver, DecisionCacheConfig, DecisionCacheConfigError, DecisionCacheStats,
    split_cache_block,
};
pub use factory::{PdpFactory, PdpHostServices};
pub use router::PdpRouter;
