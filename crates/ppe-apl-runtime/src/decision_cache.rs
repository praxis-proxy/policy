// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

// The PDP decision cache lives in `praxis_policy_core::pdp`, where the engine
// builds decision points. Re-exported here so existing paths keep working.

pub use praxis_policy_core::pdp::decision_cache::{
    CachedPdpResolver, DecisionCacheConfig, DecisionCacheConfigError, DecisionCacheStats,
    split_cache_block,
};
