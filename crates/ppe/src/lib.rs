// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! **PPE is a policy enforcement runtime for AI agents.**
//!
//! It is a deterministic reference monitor between an agent and every
//! capability it invokes: tools, prompts, resources, inference providers, and
//! A2A methods. Each operation runs through a policy-defined pipeline that can
//! resolve identity, make an authorization decision (delegated to an engine
//! like Cedar or CEL), exchange and reduce credentials before a downstream
//! call, redact inputs and outputs, track information flow across calls, and
//! audit. You write that policy declaratively in APL, the configuration that
//! defines each operation's pipeline; PPE evaluates and enforces it at the
//! boundary, against state the model cannot observe or forge.
//!
//! - Source and issues: <https://github.com/praxis-proxy/policy>
//!
//! # This crate
//!
//! `praxis-policy` is the **host facade**: one dependency that re-exports the PPE
//! runtime (`praxis-policy-core`, `praxis-policy-apl-core`, `praxis-policy-apl-cmf`, `praxis-policy-apl-runtime`), so a host depends
//! on this crate instead of pinning each of them separately.
//!
//! By default it is the **engine only**: no builtin plugins are compiled in.
//! The bundled plugins, PDPs and session stores are registered from here, each
//! behind a feature, and only what you enable is compiled.
//!
//! # Usage
//!
//! Engine only (register your own factories):
//!
//! ```no_run
//! use std::sync::Arc;
//! use praxis_policy::PolicyEngine;
//!
//! let mgr = Arc::new(PolicyEngine::default());
//! // ... register host factories, then `praxis_policy_apl_runtime::register_apl(&mgr, opts)`.
//! ```
//!
//! With the bundled builtins (enable the `builtins` feature):
//!
//! ```ignore
//! use std::sync::Arc;
//! use praxis_policy::PolicyEngine;
//!
//! let mgr = Arc::new(PolicyEngine::default());
//! // Register every enabled builtin factory and install the APL config
//! // visitor (in-process defaults) in one call:
//! praxis_policy::install_builtins(&mgr);
//! // ... then load a config that references the enabled `kind`s.
//! ```
//!
//! # Features
//!
//! No plugins are on by default (`praxis-policy` alone is the engine).
//! `crypto-rustcrypto` is the default Policy SHA-256 backend; a build without
//! defaults must select it or `fips`. `builtins`
//! enables every bundled extension, including the Valkey session
//! store; or pick a granular subset (`jwt`, `api-key`, `basic`,
//! `kubernetes-token-review`, `metadata-http`, `oauth`, `elicitation-ciba`,
//! `oauth-introspection`, `cedar`, `cel`, `kubernetes-sar`, `opa`, `valkey`,
//! `secrets-vault`; or `jwt-openssl-fips` in
//! place of `jwt`). Any of them brings in the registration
//! helpers, and each one re-exports its own concrete factory type here.
//!
//! The FIPS profile is `default-features = false` with `fips`, which selects
//! OpenSSL FIPS for Policy's shared SHA-256. `api-key` and `jwt-openssl-fips`
//! are optional identity builtins; JWT and `DPoP` signatures use OpenSSL too.
//! At startup, require [`CryptoCapabilityReport::fips_profile_is_safe`] from
//! [`crypto_capability_report`], which checks the compiled selection.
//! [`PolicyEngine::initialize`] checks shared SHA-256 availability. HMAC is
//! unavailable, so configuration that enables keyed content provenance is
//! rejected.
//!
//! `jwt-openssl-fips` verifies RS256 to RS512, PS256 to PS512, ES256 and
//! ES384 with OpenSSL, and refuses HMAC (HS*) and `EdDSA` at config load. It
//! needs the FIPS provider as the OpenSSL default (`default_properties =
//! fips=yes`, or a FIPS-mode host); a JWT resolver refuses to build
//! otherwise. Do not install another `jsonwebtoken` crypto provider in the
//! same process.
//!
//! ```toml
//! praxis-policy = { version = "0.10.0", default-features = false, features = [
//!   "fips", "jwt-openssl-fips",
//! ] }
//! ```
//!
//! # Plugins the host supplies
//!
//! A plugin does not have to be bundled. Implement [`PluginFactory`] and hand it
//! to [`PolicyEngine::register_factory`] under the `kind:` your YAML names;
//! [`prelude`] is the surface to write it against. An unrecognised `kind` is a
//! load-time error, so a missing registration fails at startup rather than
//! silently skipping the plugin.
//!
//! `reference/plugins/` in this repository holds two worked examples, a PII
//! scanner and an audit logger. Neither is published or bundled; a host registers
//! them.
//!
//! # Execution modes
//!
//! With the default `tokio` feature, each call runs its plugins, PDPs and route
//! branches on the Tokio runtime driving it. A host with no async runtime sets
//! `default-features = false` (no Tokio is linked unless a selected builtin
//! needs it) and drives the same engine through the blocking methods, which
//! run every call inline on the calling thread:
//!
//! ```
//! use std::sync::Arc;
//!
//! use praxis_policy::prelude::{CmfHook, Extensions, Message, MessagePayload, Role};
//! use praxis_policy::{AplOptions, PolicyEngine, register_apl};
//!
//! let engine = Arc::new(PolicyEngine::default());
//! register_apl(&engine, AplOptions::in_process());
//! engine.load_config_yaml(
//!     "engine_settings:\n  dispatch: policy\nroutes:\n  - tool: get_weather\n    \
//!      authorization:\n      pre_invocation:\n        - \"!subject.roles contains 'admin': deny\"\n",
//! )?;
//! engine.initialize_blocking()?;
//!
//! let extensions = Extensions {
//!     meta: Some(Arc::new(praxis_policy::praxis_policy_core::extensions::MetaExtension {
//!         entity_type: Some("tool".to_owned()),
//!         entity_name: Some("get_weather".to_owned()),
//!         ..Default::default()
//!     })),
//!     ..Default::default()
//! };
//! let payload = MessagePayload {
//!     message: Message::text(Role::User, "hello"),
//! };
//! let result =
//!     engine.invoke_named_blocking::<CmfHook>("cmf.tool_pre_invoke", payload, extensions, None);
//! assert!(result.is_denied(), "a caller without the admin role is denied");
//!
//! engine.shutdown_blocking().expect("no async work is in flight");
//! # Ok::<(), Box<praxis_policy::prelude::PluginError>>(())
//! ```
//!
//! On the calling thread, concurrent plugins and `parallel:` blocks run one at
//! a time in order, a timeout is checked when the call returns, and
//! `fire_and_forget` plugins are refused at `initialize`. Builtins that do
//! network or file I/O enable `tokio`. The guide
//! `docs/content/guides/execution-modes.md` lists each difference.

#[cfg(all(feature = "fips", feature = "http-hyper"))]
compile_error!("the `fips` profile cannot enable `http-hyper`, which links ring for TLS");
#[cfg(all(feature = "jwt", feature = "jwt-openssl-fips"))]
compile_error!("select one JWT backend: `jwt` or `jwt-openssl-fips`");
#[cfg(all(feature = "jwt-openssl-fips", not(feature = "fips")))]
compile_error!("the `jwt-openssl-fips` feature requires `fips`");

// Whole-crate re-exports for advanced use (types not surfaced below).

pub use {
    praxis_policy_apl_cmf, praxis_policy_apl_core, praxis_policy_apl_runtime, praxis_policy_core,
};

pub use praxis_policy_apl_runtime::{
    AplOptions, DispatchCache, MemorySessionStore, PdpFactory, PdpHostServices, SessionStore,
    SessionStoreFactory, register_apl,
};
pub use praxis_policy_core::config::ContentKeySource;
pub use praxis_policy_core::engine::PolicyEngine;

pub use praxis_policy_builtins::BundledCryptoCapability;
pub use praxis_policy_core::validate_crypto_backend;
/// Types for the selected backend and fallible hashing operations.
///
/// Match errors with a fallback for future variants:
///
/// ```
/// use praxis_policy::CryptoError;
///
/// let error = CryptoError::DigestLength;
/// let reason = match error {
///     CryptoError::DigestLength => "invalid digest length",
///     _ => "crypto backend unavailable",
/// };
/// assert_eq!(reason, "invalid digest length");
/// ```
pub use praxis_policy_core::{CRYPTO_FAILED_CODE, CryptoBackend, CryptoError};

/// Crypto backends and builtin operations compiled into this Policy graph.
///
/// Describes Policy's own feature selection only. It does not scan the
/// host's other dependencies or check that a FIPS provider is loaded.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct CryptoCapabilityReport {
    /// Backend used for API-key credential hashing, when that builtin is enabled.
    pub api_key_backend: Option<CryptoBackend>,
    /// Enabled builtins that do their own crypto outside the Policy backend.
    pub default_builtin_crypto: Vec<BundledCryptoCapability>,
    /// Backend used by Policy's always-enabled SHA-256 operations.
    pub policy_backend: CryptoBackend,
}

impl CryptoCapabilityReport {
    /// Whether this graph meets Policy's supported FIPS selection: the FIPS
    /// shared backend, API-key on it when enabled, and no builtin with its own
    /// non-FIPS crypto.
    #[must_use]
    pub fn fips_profile_is_safe(&self) -> bool {
        self.policy_backend == CryptoBackend::OpenSslFips
            && self
                .api_key_backend
                .is_none_or(|backend| backend == CryptoBackend::OpenSslFips)
            && self.default_builtin_crypto.is_empty()
    }
}

/// Report crypto backends selected by the unified Cargo feature set.
#[must_use]
pub fn crypto_capability_report() -> CryptoCapabilityReport {
    CryptoCapabilityReport {
        api_key_backend: cfg!(feature = "api-key").then(praxis_policy_core::crypto_backend),
        default_builtin_crypto: praxis_policy_builtins::bundled_crypto_capabilities(),
        policy_backend: praxis_policy_core::crypto_backend(),
    }
}

/// The two types a host needs to accept a plugin it did not compile in:
/// [`PolicyEngine::register_factory`] takes a `Box<dyn PluginFactory>`, and
/// [`PluginInstance`] is what that factory returns.
///
/// Surfaced here so a host embedding the engine can name them without reaching
/// through to `praxis_policy_core`. Plugin *authors* get the same two names from
/// [`prelude`].
pub use praxis_policy_core::factory::{FactoryContext, PluginFactory, PluginInstance};

/// What a host needs to bind a routed provider credential.
///
/// An allow on a route that opted in carries a [`CredentialPlan`]. After
/// routing, the host passes it to `PolicyEngine::bind_credential` with a
/// [`CredentialSelector`] naming the chosen candidate's [`CredentialReference`],
/// and applies the [`CredentialBinding`] it gets back. A plan has no
/// constructor and cannot be copied, so only the host that received one can
/// bind it, and only once.
pub use praxis_policy_core::assertions::{CredentialReference, CredentialReferenceError};
pub use praxis_policy_core::credential_plan::{
    CredentialAudit, CredentialBindResult, CredentialBinding, CredentialPlan, CredentialSelector,
    CredentialStrategy,
};

/// What a host needs to give the engine its secrets.
///
/// A host builds a [`SecretProviderRegistry`] holding the backends this build
/// carries and installs it with `PolicyEngine::set_secret_providers` before
/// `initialize()`. [`SecretProviderFactory`] is what a host implements to add a
/// backend of its own, and [`SecretRef`] is the handle a consumer keeps so a
/// later refresh reaches it. A consumer that rebuilds something on rotation
/// reads [`SecretRef::snapshot`], which pairs the value with the generation it
/// belongs to.
///
/// `env` and `file` are always registered by
/// [`SecretProviderRegistry::with_builtin_backends`]. Vault KV v2 is behind
/// the `secrets-vault` feature: the host constructs `VaultSecretProviderFactory`
/// with its `HttpTransport` and registers it (or calls `registry_with_vault`).
/// Nothing here spawns a Vault session ticker; token renewal is lazy on
/// the next read.
///
/// There is no handle here that reads every declared value. A host drives
/// refresh with `PolicyEngine::refresh_secrets` and watches for staleness with
/// `PolicyEngine::secrets_last_success`, neither of which yields secret
/// material. Use [`PolicyEngine::reload_secrets`] to apply changes to a
/// `secrets:` block after startup. [`PolicyEngine::reload_secrets_with_key`]
/// selects a provenance key from the replacement block.
/// [`PolicyEngine::load_config`] is synchronous and refuses those changes.
///
/// [`PolicyEngine::reload_secrets`]: crate::PolicyEngine::reload_secrets
/// [`PolicyEngine::reload_secrets_with_key`]: crate::PolicyEngine::reload_secrets_with_key
/// [`PolicyEngine::load_config`]: crate::PolicyEngine::load_config
pub use praxis_policy_core::secrets::{
    ProviderFailure, ProviderHealth, RefreshOutcome, RefreshReport, SecretError, SecretProvider,
    SecretProviderFactory, SecretProviderRegistry, SecretRef, SecretSnapshot, SecretsConfig,
    SecretsHealth,
};

/// Curated re-exports for plugin authors, so a plugin crate can depend on this
/// facade alone. See [`praxis_policy_core::prelude`].
pub use praxis_policy_core::prelude;

// Concrete factory types + KIND consts, each behind its feature.
#[cfg(feature = "cedar")]
pub use praxis_policy_builtins::pdps::cedar_direct::CedarDirectPdpFactory;
#[cfg(feature = "cel")]
pub use praxis_policy_builtins::pdps::cel::CelPdpFactory;
#[cfg(feature = "kubernetes-sar")]
pub use praxis_policy_builtins::pdps::kubernetes_sar::SubjectAccessReviewPdpFactory;
#[cfg(feature = "opa")]
pub use praxis_policy_builtins::pdps::opa::OpaPdpFactory;
#[cfg(feature = "oauth")]
pub use praxis_policy_builtins::plugins::delegator_oauth::{
    KIND as OAUTH_KIND, OAuthDelegatorFactory,
};
#[cfg(feature = "delegator-vault")]
pub use praxis_policy_builtins::plugins::delegator_vault::{
    KIND as VAULT_DELEGATOR_KIND, VaultDelegatorFactory,
};
#[cfg(feature = "elicitation-ciba")]
pub use praxis_policy_builtins::plugins::elicitation_ciba::{
    CibaApproverFactory, KIND as CIBA_KIND,
};
#[cfg(feature = "api-key")]
pub use praxis_policy_builtins::plugins::identity_api_key::{
    ApiKeyCryptoBackend, ApiKeyCryptoError, ApiKeyIdentityFactory, KIND as API_KEY_KIND,
    api_key_crypto_backend,
};
#[cfg(feature = "basic")]
pub use praxis_policy_builtins::plugins::identity_basic::{
    BasicIdentityFactory, KIND as BASIC_KIND,
};
#[cfg(feature = "_jwt")]
pub use praxis_policy_builtins::plugins::identity_jwt::dpop::{
    DEFAULT_REPLAY_CAPACITY, DEFAULT_REPLAY_CAPACITY_PER_KEY, InMemoryReplayGuard, ReplayGuard,
    ReplayUnavailable,
};
#[cfg(all(feature = "_jwt", feature = "valkey"))]
pub use praxis_policy_builtins::plugins::identity_jwt::dpop_valkey::ValkeyReplayGuard;
#[cfg(feature = "_jwt")]
pub use praxis_policy_builtins::plugins::identity_jwt::{
    JwtIdentityFactory, JwtIdentityFactoryWithReplay, KIND as JWT_KIND,
};
#[cfg(feature = "kubernetes-token-review")]
pub use praxis_policy_builtins::plugins::identity_kubernetes::{
    KIND as KUBERNETES_TOKEN_REVIEW_KIND, TokenReviewIdentityFactory,
};
#[cfg(feature = "metadata-http")]
pub use praxis_policy_builtins::plugins::metadata_http::{
    KIND as METADATA_HTTP_KIND, MetadataHttpFactory,
};
#[cfg(feature = "oauth-introspection")]
pub use praxis_policy_builtins::plugins::oauth_introspection::{
    IntrospectionFactory, KIND as OAUTH_INTROSPECTION_KIND,
};
#[cfg(feature = "experimental-quota")]
pub use praxis_policy_builtins::plugins::quota::{KIND as QUOTA_KIND, QuotaFactory};
#[cfg(feature = "experimental-ratelimit")]
pub use praxis_policy_builtins::plugins::ratelimit::{KIND as RATELIMIT_KIND, RateLimitFactory};
#[cfg(feature = "secrets-vault")]
pub use praxis_policy_builtins::secrets::vault::{
    KIND as VAULT_SECRET_KIND, VaultSecretProviderFactory,
    register as register_vault_secret_provider, registry_with_vault,
};
#[cfg(feature = "valkey")]
pub use praxis_policy_builtins::session::valkey::{
    KIND as VALKEY_KIND, PasswordSource as ValkeyPasswordSource, ValkeyConfig,
    ValkeySessionStoreFactory,
};

// =============================================================================
// Builtin registration
// =============================================================================
//
// The feature list, the factory re-exports above, and the registration table
// below all describe the same set, so they belong in one crate. Split across two,
// each side needs its own umbrella feature forwarding to the other, and the two
// can disagree: an umbrella that compiles every builtin in while exporting none
// of their types still builds.

/// Generate [`register_builtin_plugins`] from a feature to factory table. Each
/// entry expands to a `#[cfg(feature = ...)]`-gated, **explicit**
/// `register_factory(KIND, Box::new(Factory))` call keyed off the builtin
/// crate's own `KIND` const.
///
/// Explicit calls (rather than `inventory` / `linkme` link-section registration)
/// are deliberate: when this engine is linked into a static library the linker
/// garbage-collects sections nothing references, which would silently drop
/// auto-registered plugins. Naming each factory here keeps its object code
/// alive.
#[cfg(feature = "_builtin")]
macro_rules! register_builtins {
    ( $( feature $feat:literal => $krate:ident :: $factory:ident ),* $(,)? ) => {
        /// Register every enabled by-kind plugin factory on `mgr`: identity
        /// (`jwt`, `api-key`, `basic`, `kubernetes-token-review`), delegators
        /// (`oauth`), elicitation approvers (`elicitation-ciba`), and RFC 7662
        /// introspection (`oauth-introspection`). Call before loading a config
        /// so the engine can instantiate plugins whose YAML `kind:` matches.
        ///
        /// A host adds its own with [`PolicyEngine::register_factory`], after
        /// this call so a host registration wins on a shared `kind`.
        ///
        /// PDP and session-store factories are wired through [`AplOptions`]
        /// instead; see [`builtin_pdp_factories`] and
        /// [`builtin_session_store_factories`], or use [`install_builtins`].
        #[allow(unused_variables)]
        pub fn register_builtin_plugins(mgr: &std::sync::Arc<PolicyEngine>) {
            $(
                #[cfg(feature = $feat)]
                mgr.register_factory($krate::KIND, Box::new($krate::$factory));
            )*
        }
    };
}

// Module aliases for the `register_builtins!` arms below. The macro matches a
// single identifier and uses it for both `KIND` and the factory type, which a
// multi-segment module path cannot satisfy; aliasing keeps the registration
// keyed off each extension's own `KIND` const.
#[cfg(feature = "oauth")]
use praxis_policy_builtins::plugins::delegator_oauth as oauth_builtin;
#[cfg(feature = "delegator-vault")]
use praxis_policy_builtins::plugins::delegator_vault as vault_delegator_builtin;
#[cfg(feature = "elicitation-ciba")]
use praxis_policy_builtins::plugins::elicitation_ciba as ciba_builtin;
#[cfg(feature = "api-key")]
use praxis_policy_builtins::plugins::identity_api_key as api_key_builtin;
#[cfg(feature = "basic")]
use praxis_policy_builtins::plugins::identity_basic as basic_builtin;
#[cfg(feature = "_jwt")]
use praxis_policy_builtins::plugins::identity_jwt as jwt_builtin;
#[cfg(feature = "kubernetes-token-review")]
use praxis_policy_builtins::plugins::identity_kubernetes as token_review_builtin;
#[cfg(feature = "metadata-http")]
use praxis_policy_builtins::plugins::metadata_http as metadata_http_builtin;
#[cfg(feature = "oauth-introspection")]
use praxis_policy_builtins::plugins::oauth_introspection as introspection_builtin;
#[cfg(feature = "experimental-quota")]
use praxis_policy_builtins::plugins::quota as quota_builtin;
#[cfg(feature = "experimental-ratelimit")]
use praxis_policy_builtins::plugins::ratelimit as ratelimit_builtin;

#[cfg(feature = "_builtin")]
register_builtins! {
    feature "_jwt"               => jwt_builtin::JwtIdentityFactory,
    feature "api-key"            => api_key_builtin::ApiKeyIdentityFactory,
    feature "basic"              => basic_builtin::BasicIdentityFactory,
    feature "kubernetes-token-review" => token_review_builtin::TokenReviewIdentityFactory,
    feature "metadata-http"       => metadata_http_builtin::MetadataHttpFactory,
    feature "oauth"              => oauth_builtin::OAuthDelegatorFactory,
    feature "delegator-vault"    => vault_delegator_builtin::VaultDelegatorFactory,
    feature "elicitation-ciba"   => ciba_builtin::CibaApproverFactory,
    feature "oauth-introspection" => introspection_builtin::IntrospectionFactory,
    // Experimental: registers only when `experimental-quota` is named, never via `builtins`.
    feature "experimental-quota" => quota_builtin::QuotaFactory,
    feature "experimental-ratelimit" => ratelimit_builtin::RateLimitFactory,
}

/// The enabled PDP factories, ready to drop into
/// [`AplOptions::pdp_factories`]. A route's `cedar:`, `cel:`, `opa:` or
/// `pdp(kubernetes-sar):` step selects which one runs.
// `vec![]` can't replace the conditional pushes: each element is
// `#[cfg]`-gated on its feature, so the set is built incrementally.
#[cfg(feature = "_builtin")]
#[allow(unused_mut, clippy::vec_init_then_push)]
pub fn builtin_pdp_factories() -> Vec<std::sync::Arc<dyn PdpFactory>> {
    let mut factories: Vec<std::sync::Arc<dyn PdpFactory>> = Vec::new();
    #[cfg(feature = "cedar")]
    factories.push(std::sync::Arc::new(CedarDirectPdpFactory::new()));
    #[cfg(feature = "cel")]
    factories.push(std::sync::Arc::new(CelPdpFactory::new()));
    #[cfg(feature = "kubernetes-sar")]
    factories.push(std::sync::Arc::new(SubjectAccessReviewPdpFactory::new()));
    #[cfg(feature = "opa")]
    factories.push(std::sync::Arc::new(OpaPdpFactory::new()));
    factories
}

/// The enabled session-store factories, ready to drop into
/// [`AplOptions::session_store_factories`]. A `global.session_store:
/// { kind: ... }` config block selects one; absent that, the in-process
/// [`MemorySessionStore`] default stays active.
#[cfg(feature = "_builtin")]
#[allow(unused_mut, clippy::vec_init_then_push)]
pub fn builtin_session_store_factories() -> Vec<std::sync::Arc<dyn SessionStoreFactory>> {
    let mut factories: Vec<std::sync::Arc<dyn SessionStoreFactory>> = Vec::new();
    #[cfg(feature = "valkey")]
    factories.push(std::sync::Arc::new(ValkeySessionStoreFactory::new()));
    factories
}

/// Register every enabled plugin factory and install the APL config visitor on
/// `mgr` with in-process defaults (a [`MemorySessionStore`] and the default
/// baseline capabilities). The enabled PDP and session-store factories are wired
/// in, so a later config load can reference any of them by `kind`.
///
/// Secret backends are not registered here. `env` and `file` live on
/// `SecretProviderRegistry::with_builtin_backends`. Vault (`kind: vault`)
/// is compiled with the `secrets-vault` feature but still needs
/// `register_vault_secret_provider` with a host `HttpTransport`.
///
/// This is the one-call path; reach for [`register_builtin_plugins`] and
/// [`AplOptions`] directly when you need to customize capabilities or the
/// default store.
#[cfg(feature = "_builtin")]
pub fn install_builtins(mgr: &std::sync::Arc<PolicyEngine>) {
    register_builtin_plugins(mgr);

    let mut opts = AplOptions::in_process();
    opts.pdp_factories = builtin_pdp_factories();
    opts.session_store_factories = builtin_session_store_factories();

    let _visitor = register_apl(mgr, opts);
}

/// Warn that experimental extensions are compiled in. Gated on `experimental`,
/// which every `experimental-*` feature sets; call at host startup.
#[cfg(feature = "experimental")]
pub fn warn_experimental_features() {
    tracing::warn!("experimental features are enabled that should not be used in production");
}

/// A default `HttpTransport` on hyper, for hosts that inject none.
///
/// Available with the `http-hyper` feature.
#[cfg(feature = "http-hyper")]
pub mod http_hyper;

#[cfg(feature = "http-hyper")]
pub use http_hyper::{HyperTransport, TlsProfile};

/// Install the bundled hyper transport so plugins can perform outbound
/// HTTP.
///
/// PPE performs no HTTP itself, so without a transport a plugin that
/// needs one — a JWKS fetch, a token exchange — fails at initialization
/// with a message saying so. A host embedding PPE in a process that
/// already has an HTTP stack should install *that* instead, via
/// [`PolicyEngine::set_http_transport`], so the process keeps one
/// connection pool and one egress path.
///
/// Deliberately not folded into [`install_builtins`]. A host calling
/// `install_builtins` should not acquire a second HTTP stack because
/// some unrelated crate in its dependency graph happened to turn this
/// feature on. Wiring an egress path is worth one explicit line.
///
/// The transport builds its pool on first use, so calling this from a
/// short-lived initialization runtime is safe.
///
/// Destinations in the shared address table — loopback, RFC 1918,
/// link-local (including cloud metadata), CGNAT — are refused as
/// [`praxis_policy_core::http::HttpTransportError::Rejected`], including
/// a hostname that resolves only to those addresses. A local `IdP` or
/// in-cluster Vault needs
/// [`HyperTransport::with_allow_private_destinations`] installed via
/// [`PolicyEngine::set_http_transport`] instead of this helper.
///
/// Returns `false` if a transport was already installed, in which case
/// the existing one is kept.
#[cfg(feature = "http-hyper")]
pub fn install_default_http_transport(mgr: &std::sync::Arc<PolicyEngine>) -> bool {
    mgr.set_http_transport(std::sync::Arc::new(http_hyper::HyperTransport::new()))
}

/// Register the enabled builtins and use hyper when the host has not already
/// installed an HTTP transport.
///
/// Call [`PolicyEngine::set_http_transport`] first when the host has its own
/// transport. This helper keeps that transport and returns `false`; otherwise
/// it installs the bundled hyper transport and returns `true`. The bundled
/// transport refuses private destinations by default, so an in-cluster
/// Limitador needs a host transport configured to permit that destination.
#[cfg(all(feature = "_builtin", feature = "http-hyper"))]
pub fn install_builtins_with_default_http_transport(mgr: &std::sync::Arc<PolicyEngine>) -> bool {
    let installed = install_default_http_transport(mgr);
    install_builtins(mgr);
    installed
}

/// The expected builtin list comes from `PPE_EXPECT_BUILTIN_CRYPTO`, set per
/// feature set by `make test-fips-no-provider`, rather than from the report
/// under test.
#[cfg(test)]
#[allow(clippy::expect_used, clippy::panic, reason = "tests")]
mod crypto_capability_tests {
    use super::{BundledCryptoCapability, CryptoBackend, crypto_capability_report};

    #[cfg(not(feature = "fips"))]
    #[test]
    fn rustcrypto_build_is_never_fips_safe() {
        let report = crypto_capability_report();
        assert_eq!(report.policy_backend, CryptoBackend::RustCrypto);
        assert!(!report.fips_profile_is_safe());
    }

    #[cfg(feature = "basic")]
    #[test]
    fn basic_reports_its_bundled_password_hashing() {
        let report = crypto_capability_report();

        assert!(
            report
                .default_builtin_crypto
                .contains(&BundledCryptoCapability::BasicPasswords),
            "the `basic` feature compiles in argon2, bcrypt and sha-crypt, so a report that \
             omitted it would let a host preflight a graph carrying three unvalidated \
             password-hashing crates"
        );
        assert!(
            !report.fips_profile_is_safe(),
            "the profile flag asserts the supported API-key-only FIPS slice, which a build \
             carrying Basic is not, whichever hash scheme its directory holds"
        );
    }

    #[test]
    fn an_absent_api_key_backend_does_not_bypass_the_other_checks() {
        let report = |policy_backend, api_key_backend, default_builtin_crypto| {
            super::CryptoCapabilityReport {
                api_key_backend,
                default_builtin_crypto,
                policy_backend,
            }
        };
        let fips = CryptoBackend::OpenSslFips;
        let rust = CryptoBackend::RustCrypto;
        let jwt = vec![BundledCryptoCapability::Jwt];
        let basic = vec![BundledCryptoCapability::BasicPasswords];
        for (case, safe, name) in [
            (report(fips, None, vec![]), true, "engine or JWT only"),
            (report(fips, Some(fips), vec![]), true, "API-key on FIPS"),
            (
                report(fips, Some(fips), basic),
                false,
                "Basic password crypto has no OpenSSL path",
            ),
            (
                report(fips, Some(rust), vec![]),
                false,
                "API-key on RustCrypto",
            ),
            (
                report(fips, None, jwt.clone()),
                false,
                "unsafe builtin, no API-key",
            ),
            (
                report(rust, None, vec![]),
                false,
                "RustCrypto shared backend",
            ),
            (report(rust, Some(rust), jwt), false, "ordinary build"),
        ] {
            assert_eq!(case.fips_profile_is_safe(), safe, "{name}");
        }
    }

    #[cfg(feature = "fips")]
    #[tokio::test]
    async fn initialize_checks_the_shared_backend_in_every_fips_selection() {
        let engine = super::PolicyEngine::default();
        if praxis_policy_core::validate_crypto_backend().is_ok() {
            engine
                .initialize()
                .await
                .expect("FIPS SHA-256 is available");
            engine.shutdown().await;
            return;
        }
        assert!(
            std::env::var_os("PRAXIS_REQUIRE_FIPS_PROVIDER").is_none(),
            "the FIPS provider is required in this environment"
        );
        let error = engine
            .initialize()
            .await
            .expect_err("startup refuses without FIPS SHA-256");
        assert!(
            matches!(
                error.as_ref(),
                praxis_policy_core::error::PluginError::Crypto { .. }
            ),
            "the refusal is a crypto error: {error}"
        );
    }

    #[test]
    fn report_matches_the_expected_builtins() {
        let report = crypto_capability_report();
        let Some(expected) = expected_builtin_crypto() else {
            #[cfg(feature = "fips")]
            panic!("a FIPS run must set PPE_EXPECT_BUILTIN_CRYPTO to state the expected report");
            #[cfg(not(feature = "fips"))]
            return;
        };
        assert_eq!(report.default_builtin_crypto, expected);
        if cfg!(feature = "fips") {
            assert_eq!(report.policy_backend, CryptoBackend::OpenSslFips);
            assert_eq!(
                report.api_key_backend,
                cfg!(feature = "api-key").then_some(CryptoBackend::OpenSslFips),
                "API-key reports a backend only when enabled"
            );
            assert_eq!(report.fips_profile_is_safe(), expected.is_empty());
        }
    }

    // -----------------------------------------------------------------------------
    // Test Utilities
    // -----------------------------------------------------------------------------

    /// The builtin list from `PPE_EXPECT_BUILTIN_CRYPTO`, or `None` when the
    /// invocation does not state one. A workspace run unifies builtin
    /// features across members, so only a package-scoped run can.
    fn expected_builtin_crypto() -> Option<Vec<BundledCryptoCapability>> {
        let names = std::env::var("PPE_EXPECT_BUILTIN_CRYPTO").ok()?;
        let parsed = names
            .split(',')
            .filter(|name| !name.is_empty())
            .map(|name| match name {
                "basic" => BundledCryptoCapability::BasicPasswords,
                "jwt" => BundledCryptoCapability::Jwt,
                "oauth" => BundledCryptoCapability::OAuth,
                "delegator-vault" => BundledCryptoCapability::VaultDelegation,
                "valkey" => BundledCryptoCapability::Valkey,
                other => panic!("unknown builtin in PPE_EXPECT_BUILTIN_CRYPTO: {other}"),
            })
            .collect();
        Some(parsed)
    }
}

#[cfg(all(test, feature = "_builtin"))]
mod tests {
    use super::*;
    use std::sync::Arc;

    #[test]
    fn install_builtins_runs_without_panic() {
        let mgr = Arc::new(PolicyEngine::default());
        install_builtins(&mgr);
    }

    #[cfg(feature = "http-hyper")]
    #[test]
    fn combined_bootstrap_installs_hyper_only_without_an_injected_transport() {
        let standalone = Arc::new(PolicyEngine::default());
        assert!(install_builtins_with_default_http_transport(&standalone));

        let embedded = Arc::new(PolicyEngine::default());
        assert!(embedded.set_http_transport(Arc::new(
            HyperTransport::new().with_allow_private_destinations()
        )));
        assert!(!install_builtins_with_default_http_transport(&embedded));
    }

    #[test]
    fn pdp_factories_track_enabled_features() {
        let expected = usize::from(cfg!(feature = "cedar"))
            + usize::from(cfg!(feature = "cel"))
            + usize::from(cfg!(feature = "kubernetes-sar"))
            + usize::from(cfg!(feature = "opa"));
        assert_eq!(
            builtin_pdp_factories().len(),
            expected,
            "one PDP factory per enabled feature",
        );
    }

    #[test]
    fn every_builtin_pdp_kind_is_in_the_differential_harness() {
        // Source of truth is the harness crate, not a local copy. A new
        // factory in `builtin_pdp_factories` that is not on that list means
        // the dialect was added to the router/facade without the differential
        // harness — which is what issue #25 forbids.
        use praxis_policy_pdp_diff::HARNESS_PDP_KINDS;
        for factory in builtin_pdp_factories() {
            assert!(
                HARNESS_PDP_KINDS.contains(&factory.kind())
                    || EXTERNAL_AUTHORIZER_PDP_KINDS.contains(&factory.kind()),
                "kind '{}' is registered in builtin_pdp_factories but not in \
                 the ppe-pdp-diff harness. Add a Dialect arm and catalog \
                 coverage there; registering it on PdpRouter is not enough.",
                factory.kind()
            );
        }
    }

    /// Decision points that defer to an external authorizer. They hold no
    /// policy of their own to express in the other dialects, so the
    /// differential harness has nothing to compare them on.
    const EXTERNAL_AUTHORIZER_PDP_KINDS: &[&str] = &["kubernetes-sar"];

    #[test]
    fn session_store_factories_track_enabled_features() {
        let expected = usize::from(cfg!(feature = "valkey"));
        assert_eq!(
            builtin_session_store_factories().len(),
            expected,
            "one session-store factory per enabled feature",
        );
    }

    /// Load a one-plugin config against a engine with the builtins installed,
    /// and return the error text (empty string on success).
    ///
    /// Goes through `load_config_yaml` rather than inspecting the registry
    /// because that is the path an operator hits: the question is whether their
    /// YAML `kind:` resolves, not what the map contains.
    fn load_error_for_kind(kind: &str) -> String {
        let mgr = Arc::new(PolicyEngine::default());
        install_builtins(&mgr);
        let yaml =
            format!("plugins:\n  - name: probe\n    kind: {kind}\n    hooks: [identity.resolve]\n");
        match mgr.load_config_yaml(&yaml) {
            Ok(()) => String::new(),
            Err(e) => format!("{e}"),
        }
    }

    /// The by-kind plugin table had no test, unlike the PDP and session-store
    /// lists. So a builtin could leave the umbrella, or quietly rejoin it, with
    /// nothing failing. This pins the set.
    ///
    /// Each enabled builtin must resolve its `kind`. The probe config is
    /// deliberately minimal, so most of these still fail on their own settings —
    /// what matters is that they fail on settings rather than on a missing
    /// factory, which is a different message and a different operator problem.
    #[test]
    fn every_enabled_builtin_resolves_its_kind() {
        let expected = [
            (cfg!(feature = "_jwt"), "identity/jwt"),
            (cfg!(feature = "api-key"), "identity/api-key"),
            (cfg!(feature = "basic"), "identity/basic"),
            (
                cfg!(feature = "kubernetes-token-review"),
                "identity/kubernetes-token-review",
            ),
            (cfg!(feature = "metadata-http"), "metadata/http"),
            (cfg!(feature = "oauth"), "delegator/oauth"),
            (cfg!(feature = "delegator-vault"), "delegator/vault"),
            (cfg!(feature = "elicitation-ciba"), "elicitation/ciba"),
            (cfg!(feature = "oauth-introspection"), "oauth/introspection"),
        ];
        for (enabled, kind) in expected {
            if !enabled {
                continue;
            }
            let err = load_error_for_kind(kind);
            assert!(
                !err.contains("no factory registered"),
                "{kind} is enabled, so its factory must be registered; got: {err}"
            );
        }
    }

    /// The PII scanner and audit logger are reference implementations now, so the
    /// umbrella must not register them. A host supplies them instead.
    ///
    /// Asserted as the exact operator-visible failure, because that message is
    /// what tells someone their config needs a host registration rather than a
    /// different feature flag.
    #[test]
    fn the_reference_plugins_are_not_registered_by_the_umbrella() {
        for kind in ["validator/pii-scan", "audit/logger"] {
            let err = load_error_for_kind(kind);
            assert!(
                err.contains("no factory registered"),
                "{kind} must not be bundled; got: {err}"
            );
            assert!(
                err.contains(kind),
                "the error must name the unresolved kind: {err}"
            );
        }
    }

    /// quota is experimental: `builtins` alone must not register it.
    #[cfg(not(feature = "experimental-quota"))]
    #[test]
    fn quota_is_not_registered_without_the_experimental_feature() {
        let err = load_error_for_kind("quota/limitador");
        assert!(
            err.contains("no factory registered"),
            "quota must not register without experimental-quota; got: {err}"
        );
    }

    /// With `experimental-quota` named, `install_builtins` registers quota (it
    /// then fails on config, not on a missing factory).
    #[cfg(feature = "experimental-quota")]
    #[test]
    fn quota_registers_with_the_experimental_feature() {
        let err = load_error_for_kind("quota/limitador");
        assert!(
            !err.contains("no factory registered"),
            "experimental-quota is on, so quota must register; got: {err}"
        );
    }

    #[cfg(not(feature = "experimental-ratelimit"))]
    #[test]
    fn ratelimit_is_not_registered_without_the_experimental_feature() {
        let err = load_error_for_kind("ratelimit/limitador");
        assert!(
            err.contains("no factory registered"),
            "ratelimit must stay opt-in; got: {err}"
        );
    }

    #[cfg(feature = "experimental-ratelimit")]
    #[test]
    fn ratelimit_registers_with_the_experimental_feature() {
        let err = load_error_for_kind("ratelimit/limitador");
        assert!(
            !err.contains("no factory registered"),
            "experimental-ratelimit is on, so its factory must register; got: {err}"
        );
    }
}
