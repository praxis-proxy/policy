// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! By-kind plugins the engine instantiates from a config `kind:` string.
//!
//! Module paths are fixed here rather than per extension as it lands: these are
//! public API from first publish, so a later rename is a breaking change.
//!
//! - `identity_jwt` (`jwt` or `jwt-openssl-fips`): kind `identity/jwt`
//! - `identity_api_key` (`api-key`) — kind `identity/api-key`
//! - `identity_basic` (`basic`): kind `identity/basic`. The module also
//!   publishes the decode, directory and verifier APIs a host can drive
//!   directly.
//! - `identity_kubernetes` (`kubernetes-token-review`): kind
//!   `identity/kubernetes-token-review`
//! - `metadata_http` (`metadata-http`): kind `metadata/http`
//! - `delegator_oauth` (`oauth`) — kind `delegator/oauth`
//! - `delegator_vault` (`delegator-vault`) — kind `delegator/vault`
//! - `elicitation_ciba` (`elicitation-ciba`) — kind `elicitation/ciba`
//! - `budget` (`experimental-budget`): admission-flag normalization
//! - `quota` (`experimental-quota`) — kind `quota/limitador`
//! - `ratelimit` (`experimental-ratelimit`): kind `ratelimit/limitador`
//! - `oauth_introspection` (`oauth-introspection`): kind `oauth/introspection`

#[cfg(feature = "_jwt")]
pub mod identity_jwt;

#[cfg(feature = "api-key")]
pub mod identity_api_key;

#[cfg(feature = "basic")]
pub mod identity_basic;

#[cfg(feature = "kubernetes-token-review")]
pub mod identity_kubernetes;

#[cfg(feature = "metadata-http")]
mod metadata_common;

#[cfg(feature = "metadata-http")]
pub mod metadata_http;

#[cfg(feature = "oauth")]
pub mod delegator_oauth;

#[cfg(feature = "elicitation-ciba")]
pub mod elicitation_ciba;

#[cfg(feature = "delegator-vault")]
pub mod delegator_vault;

#[cfg(feature = "experimental-budget")]
pub mod budget;

#[cfg(feature = "experimental-quota")]
pub mod quota;

#[cfg(feature = "experimental-ratelimit")]
pub mod ratelimit;

#[cfg(feature = "oauth-introspection")]
pub mod oauth_introspection;
