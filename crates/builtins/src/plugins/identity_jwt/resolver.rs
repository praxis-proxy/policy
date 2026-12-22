// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

// `JwtIdentityResolver` — `HookHandler<IdentityHook>` that validates
// inbound JWTs and populates the request's `IdentityPayload`.
//
// # Construction
//
// Single entry point: `JwtIdentityResolver::new(cfg: PluginConfig)`.
// Reads `cfg.config` (the typed plugin-specific config field) and
// deserializes it into [`JwtIdentityResolverConfig`], builds the
// runtime `TrustedIssuer` list and the `ClaimMapper`. No alternate
// constructors that bypass the config-driven path — tests
// construct a `PluginConfig` with the right `config` value and go
// through `new` like production code does.
//
// # Runtime flow
//
//   1. Peek at the `iss` claim *without* validating to pick the
//      right trusted issuer config.
//   2. Validate the token (signature + exp + nbf + aud + iss) using
//      that issuer's `DecodingKey`. `iss` is re-checked here as
//      defense-in-depth.
//   3. Map validated claims to a `SubjectExtension` via the
//      configured claim mapper.
//   4. Stash the raw token in `RawCredentialsExtension.inbound_tokens`
//      under `TokenRole::User` for forwarding plugins downstream.
//   5. Return the updated payload via `PluginResult::modify_payload`.
//
// # Error handling
//
// Construction errors → `Box<PluginError>` (`PluginError::Config`).
// Runtime token rejections → `PluginResult::deny(PluginViolation::new(code, reason))`.
// Stable codes for runtime denials:
//
//   * `auth.missing_credential` — credential not found at the configured location
//   * `auth.empty_credential` — credential present but empty
//   * `auth.ambiguous_credential` — duplicate header casings, duplicate Cookie
//     headers, or duplicate cookie/query-param names
//   * `auth.malformed_credential` — JWT structure wrong, parse failure, or
//     malformed credential input
//   * `auth.untrusted_issuer` — `iss` not in trusted list
//   * `auth.signature_invalid` — signature failed
//   * `auth.token_expired` — `exp` in the past
//   * `auth.token_not_yet_valid` — `nbf` in the future
//   * `auth.audience_mismatch` — `aud` didn't include any configured aud
//   * `auth.algorithm_mismatch` — token uses unaccepted algo
//   * `auth.unsupported_critical_header` — token requires an unsupported extension
//   * `auth.mapping_failed` — claim mapper rejected the claims
//   * `auth.config_error` — issuer config was emptied after load (`audiences`)
//   * `auth.token_invalid` — any other validation failure
//   * `auth.dpop_missing`, `auth.dpop_invalid`, `auth.dpop_key_mismatch`,
//     `auth.dpop_replay`, `auth.dpop_replay_unavailable` — see
//     [`dpop::codes`](crate::plugins::identity_jwt::dpop::codes)

use std::sync::Arc;

use async_trait::async_trait;
use base64::Engine as _;
use jsonwebtoken::{Validation, decode};
use serde_json::Value;

use praxis_policy_core::context::PluginContext;
use praxis_policy_core::error::{PluginError, PluginViolation};
use praxis_policy_core::extensions::raw_credentials::{
    Credential, RawInboundToken, TokenKind, TokenRole,
};
use praxis_policy_core::hooks::payload::Extensions;
use praxis_policy_core::hooks::trait_def::{HookHandler, PluginResult};
use praxis_policy_core::identity::credential::{CredentialLocation, ExtractionError};
use praxis_policy_core::identity::{IdentityHook, IdentityPayload};
use praxis_policy_core::plugin::{OnError, Plugin, PluginConfig, PluginMode};

use crate::actor_chain;
use crate::plugins::identity_jwt::claim_map::JWT_MAPPING_PROFILE;
use crate::plugins::identity_jwt::config::DpopMode;
use crate::plugins::identity_jwt::config::{
    DecodingKeySource, JwksFetch, JwksFetchBudget, JwtIdentityResolverConfig, KeySourceError,
    TrustedIssuerConfig,
};
use crate::plugins::identity_jwt::discovery::OidcDiscoveryConfig;
use crate::plugins::identity_jwt::discovery_refresh;
use crate::plugins::identity_jwt::dpop::{
    DpopVerifier, InMemoryReplayGuard, PopDenial, PopRequest, ReplayGuard, codes as dpop_codes,
};
use crate::plugins::identity_jwt::presets;
use crate::plugins::identity_jwt::trusted_issuer::{KeyStore, TrustedIssuer};
use crate::plugins::identity_jwt::{KIND, alarm};
use praxis_policy_core::extensions::{HttpExtension, KeyBinding};
use praxis_policy_core::host::{HTTP_CAPABILITY, InitExtensions};
use praxis_policy_core::identity::mapping::ConfiguredClaimMap;
use praxis_policy_core::identity::mapping::{ClaimMap, ClaimMapper};
use praxis_policy_core::identity::mapping::{ClaimsOverrides, CompiledClaimsOverrides};

/// How long a request that needs new keys waits for an in-flight
/// refresh before giving up and denying.
///
/// Equal to the fetch's own bound, so a request that queues behind a
/// leader cannot cost more than the work at the head of the queue. The
/// alternative, an unbounded `lock().await`, is what let a slow `IdP`
/// stall every concurrent request for an issuer at once.
const REFRESH_WAIT_BUDGET: std::time::Duration = std::time::Duration::from_secs(2);

/// [`REFRESH_WAIT_BUDGET`] for a discovered issuer, whose refresh is two
/// request-path fetches back to back: the document, then its JWKS.
const DISCOVERY_REFRESH_WAIT_BUDGET: std::time::Duration = std::time::Duration::from_secs(4);

/// Default clock-skew tolerance, in seconds. Matches what most OIDC
/// clients use as a sane default for `exp` / `nbf`.
const DEFAULT_LEEWAY_SECONDS: u64 = 60;

/// JWT-based identity resolver. See module docs.
///
/// # Async key resolution
///
/// Trusted-issuer keys come in two flavors:
///
/// * **Inline / on-disk** (`Pem`, `PemFile`, `Jwk`, `Secret`) — built
///   eagerly during `new()`. They appear in `trusted_issuers`
///   immediately after construction.
/// * **`JwksUrl`** — deferred to `Plugin::initialize()`. The configs
///   sit in `pending_jwks` until `initialize()` runs; that hook
///   fetches all pending JWKS endpoints **concurrently** via
///   `futures::join_all` and merges the resolved issuers into the
///   `trusted_issuers` vec under the `RwLock`.
/// * **`OidcDiscovery`** — registered in `trusted_issuers` at `new()` with no
///   keys. `initialize()` discovers them alongside the JWKS fetches, and an
///   instance that is never initialized discovers on its first token.
///
/// The split keeps construction synchronous (matches the existing
/// `PluginFactory::create` trait surface across the workspace) while
/// putting the network I/O on the natural async hook the host
/// already drives via `PolicyEngine::initialize().await`.
pub struct JwtIdentityResolver {
    cfg: PluginConfig,
    /// Each issuer behind its own `Arc` so the verify path can clone
    /// one out and release the list lock before awaiting.
    ///
    /// On-demand refresh has to `.await` a fetch, and holding a
    /// `std::sync::RwLock` guard across an await is both a deadlock
    /// hazard and a denied lint. Cloning an `Arc` costs a refcount bump
    /// and the `KeyStore` inside is shared anyway, so a refresh through
    /// one handle is visible through every other.
    trusted_issuers: std::sync::RwLock<Vec<Arc<TrustedIssuer>>>,
    /// Issuer configs whose `decoding_key` is a `JwksUrl` —
    /// resolved during `initialize()`. Empty in deployments with
    /// only inline sources.
    pending_jwks: Vec<TrustedIssuerConfig>,
    claim_mapper: Arc<dyn ClaimMapper>,
    /// Where the claim map takes the subject's session id from, as
    /// [`PluginFactory::session_id_mapping`] reports it.
    ///
    /// [`PluginFactory::session_id_mapping`]: praxis_policy_core::factory::PluginFactory::session_id_mapping
    session_id_mapping: Option<String>,
    /// Which identity slot this resolver fills. Drives
    /// `IdentityPayload` slot selection and the `TokenRole` key under
    /// which the raw token gets stashed in
    /// `RawCredentialsExtension.inbound_tokens`.
    role: TokenRole,
    location: CredentialLocation,
    /// Remembers accepted `DPoP` proof ids, by configured issuer. [`Self::new`]
    /// gives each resolver its own in-memory guard for all its issuers; the
    /// factory shares one per issuer across the process, and hosts can inject a
    /// shared guard for replay detection across instances.
    replay: std::collections::HashMap<String, Arc<dyn ReplayGuard>>,
}

// Implement `Debug` manually because `cfg` and `pending_jwks` may contain HMAC
// signing secrets or inline PEM keys.
impl std::fmt::Debug for JwtIdentityResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JwtIdentityResolver")
            .field("name", &self.cfg.name)
            .field("role", &self.role)
            .field("location", &self.location)
            .field("replay", &self.replay)
            .field("pending_jwks_count", &self.pending_jwks.len())
            .field("cfg", &"<redacted>")
            .field("pending_jwks", &"<redacted>")
            .finish_non_exhaustive()
    }
}

impl JwtIdentityResolver {
    /// Build a resolver from a `PluginConfig`. Reads `cfg.config`
    /// (the plugin-specific config field — `Option<JsonValue>`),
    /// deserializes it into [`JwtIdentityResolverConfig`], builds
    /// the runtime `TrustedIssuer` list, and resolves the claim
    /// mapper by name.
    ///
    /// The resolver gets its own in-memory replay guard, which no other
    /// resolver sees. `JwtIdentityFactory` shares one per issuer across the
    /// process.
    ///
    /// Returns `PluginError::Config` for any config-time failure:
    /// missing config block, malformed JSON, no trusted issuers,
    /// unparsable decoding key, unknown claim mapper, etc.
    /// # Errors
    ///
    /// Returns `PluginError::Config` when the `config:` block is absent or does
    /// not deserialize into this plugin's settings, and when a validated field
    /// is out of range.
    pub fn new(cfg: PluginConfig) -> Result<Self, Box<PluginError>> {
        Self::with_replay_guard(cfg, Arc::new(InMemoryReplayGuard::default()))
    }

    /// Build a resolver with a host-owned replay guard. Hosts running more
    /// than one gateway instance must pass guards backed by the same atomic
    /// store so a proof accepted by one instance is refused by the others.
    ///
    /// # Errors
    ///
    /// Returns `PluginError::Config` for invalid resolver or issuer settings.
    pub fn with_replay_guard(
        cfg: PluginConfig,
        replay: Arc<dyn ReplayGuard>,
    ) -> Result<Self, Box<PluginError>> {
        Self::with_issuer_replay_guards(cfg, |_| Arc::clone(&replay))
    }

    /// Build a resolver that records the proofs for each configured issuer in
    /// the guard `guard_for` returns for that issuer's `issuer` string.
    ///
    /// # Errors
    ///
    /// Returns `PluginError::Config` for invalid resolver or issuer settings.
    pub(crate) fn with_issuer_replay_guards(
        cfg: PluginConfig,
        guard_for: impl Fn(&str) -> Arc<dyn ReplayGuard>,
    ) -> Result<Self, Box<PluginError>> {
        #[cfg(feature = "jwt-openssl-fips")]
        crate::plugins::identity_jwt::openssl_fips::ensure_provider()?;

        // Only `sequential` can both fill the identity and refuse the request.
        // In `transform` a refused token is ignored and the request goes on
        // without this identity, which makes authentication silently optional;
        // the other modes cannot fill the identity at all. A DPoP proof is
        // also recorded only in a serial mode.
        if !matches!(cfg.mode, PluginMode::Sequential | PluginMode::Disabled) {
            return Err(Box::new(PluginError::Config {
                message: format!(
                    "plugin '{}' ({KIND}): an identity resolver needs `mode: sequential`, \
                     which can refuse a token; mode {} cannot",
                    cfg.name, cfg.mode
                ),
            }));
        }
        // Under `ignore` or `disable` an error, timeout or panic would let the
        // request on without its token checked. The other resolvers refuse
        // both too.
        if cfg.on_error != OnError::Fail {
            return Err(Box::new(PluginError::Config {
                message: format!(
                    "plugin '{}' ({KIND}): an identity resolver needs `on_error: fail`; \
                     `on_error: {}` would admit a request whose token was never checked",
                    cfg.name, cfg.on_error
                ),
            }));
        }

        let raw_config = cfg.config.as_ref().ok_or_else(|| {
            Box::new(PluginError::Config {
                message: format!(
                    "plugin '{}' ({KIND}) requires a `config:` block — \
                     missing trusted_issuers etc.",
                    cfg.name
                ),
            })
        })?;

        let typed: JwtIdentityResolverConfig =
            serde_json::from_value(raw_config.clone()).map_err(|e| {
                Box::new(PluginError::Config {
                    message: format!("plugin '{}' ({KIND}) config parse failed: {e}", cfg.name),
                })
            })?;

        if typed.header.is_some() && typed.credential.is_some() {
            return Err(Box::new(PluginError::Config {
                message: format!(
                    "plugin '{}' ({KIND}): configure either `header` or `credential`; \
                     migrate `header: NAME` to `credential: {{ kind: header, name: NAME }}`",
                    cfg.name
                ),
            }));
        }

        let mut seen_issuers = std::collections::HashSet::new();
        if let Some(dup) = typed
            .trusted_issuers
            .iter()
            .find(|i| !seen_issuers.insert(i.issuer.as_str()))
        {
            return Err(Box::new(PluginError::Config {
                message: format!(
                    "plugin '{}' ({KIND}): trusted_issuer '{}' is listed more than once; a \
                     token is matched to an issuer by `iss`, so only one entry could apply",
                    cfg.name, dup.issuer
                ),
            }));
        }

        if typed.trusted_issuers.is_empty() {
            return Err(Box::new(PluginError::Config {
                message: format!(
                    "plugin '{}' ({KIND}) requires at least one \
                     entry in `trusted_issuers`",
                    cfg.name
                ),
            }));
        }

        // A DPoP proof names the request's method and URL, which the resolver
        // reads from the request line. The host hands that over only to a plugin
        // granted `read_headers`, so without it every bound token would be
        // denied. Refuse at load instead.
        if let Some(issuer) = typed
            .trusted_issuers
            .iter()
            .find(|i| i.dpop.mode != DpopMode::Off)
            && !cfg.capabilities.contains("read_headers")
        {
            return Err(Box::new(PluginError::Config {
                message: format!(
                    "plugin '{}' ({KIND}): trusted_issuer '{}' turns on dpop, which checks \
                     the request's method and URL; grant the plugin the `read_headers` \
                     capability",
                    cfg.name, issuer.issuer
                ),
            }));
        }

        if let Some(issuer) = typed
            .trusted_issuers
            .iter()
            .find(|i| i.dpop.mode != DpopMode::Off)
            && matches!(
                typed.credential.as_ref(),
                Some(Credential::Cookie { .. } | Credential::QueryParam { .. })
            )
        {
            return Err(Box::new(PluginError::Config {
                message: format!(
                    "plugin '{}' ({KIND}): trusted_issuer '{}' enables DPoP, which requires \
                     a header credential; use a header credential or disable DPoP",
                    cfg.name, issuer.issuer
                ),
            }));
        }

        // Discovery is the whole point of the source, so a resolver that
        // could never make the request is refused now rather than loading an
        // issuer that denies every token.
        if let Some(issuer) = typed
            .trusted_issuers
            .iter()
            .find(|i| matches!(i.decoding_key, DecodingKeySource::OidcDiscovery(_)))
            && !cfg.capabilities.contains(HTTP_CAPABILITY)
        {
            return Err(Box::new(PluginError::Config {
                message: format!(
                    "plugin '{}' ({KIND}): trusted_issuer '{}' uses oidc_discovery, which \
                     fetches the issuer's provider configuration; grant the plugin the \
                     `{HTTP_CAPABILITY}` capability",
                    cfg.name, issuer.issuer
                ),
            }));
        }

        // Partition issuer configs:
        //   * Inline / on-disk decoding keys (Pem, PemFile, Jwk,
        //     Secret) → eagerly built into TrustedIssuers here.
        //   * JwksUrl decoding keys → deferred to initialize() so
        //     the host's PolicyEngine can drive the HTTP fetches
        //     concurrently across all resolvers.
        let issuer_names: Vec<String> = typed
            .trusted_issuers
            .iter()
            .map(|i| i.issuer.clone())
            .collect();
        let mut trusted_issuers: Vec<Arc<TrustedIssuer>> = Vec::new();
        let mut pending_jwks: Vec<TrustedIssuerConfig> = Vec::new();
        for raw in typed.trusted_issuers {
            // Validate shape eagerly so bad YAML fails at load_config
            // rather than at the async initialize() boundary.
            raw.validate().map_err(|e| {
                Box::new(PluginError::Config {
                    message: format!("plugin '{}' ({KIND}): {e}", cfg.name),
                })
            })?;
            #[cfg(feature = "jwt-openssl-fips")]
            {
                use crate::plugins::identity_jwt::openssl_fips::{
                    APPROVED_ALGORITHMS, probe_algorithms,
                };
                // A discovery issuer with no configured `algorithms` takes
                // them from its document, so everything the document can
                // select is probed at load: under this feature that is
                // exactly `APPROVED_ALGORITHMS`. A configured list can only
                // narrow the document, so probing it is enough.
                probe_algorithms(raw.probed_algorithms(&APPROVED_ALGORITHMS))?;
                if raw.dpop.mode != DpopMode::Off {
                    probe_algorithms(&raw.dpop.algorithms)?;
                }
            }
            if matches!(raw.decoding_key, DecodingKeySource::OidcDiscovery(_)) {
                // Registered now, keys or not, so an instance whose
                // `initialize_with` never runs still knows the issuer and
                // discovers on its first token. The engine builds such
                // instances when it loads a config after initialization.
                trusted_issuers.push(Arc::new(raw.into_trusted_issuer(KeyStore::empty())));
            } else if raw.decoding_key.needs_async() {
                pending_jwks.push(raw);
            } else {
                let built = raw.build().map_err(|e| {
                    Box::new(PluginError::Config {
                        message: format!("plugin '{}' ({KIND}): {e}", cfg.name),
                    })
                })?;
                trusted_issuers.push(Arc::new(built));
            }
        }

        // Reject `role: Custom(...)` at construction — the framework
        // has slots for User / Client / Workload (the three named
        // entries on SecurityExtension). Custom roles would write to
        // `inbound_tokens` only, with no SecurityExtension home, so
        // downstream `subject.*` / `client.*` predicates wouldn't see
        // them. If we ever want custom slots, that's its own slice.
        if matches!(typed.role, TokenRole::Custom(_)) {
            return Err(Box::new(PluginError::Config {
                message: format!(
                    "plugin '{}' ({KIND}): role: Custom(...) is not \
                     yet supported — pick one of `user`, `client`, `workload`",
                    cfg.name
                ),
            }));
        }

        // Resolve the claim map: an inline `claim_map`, a preset named by
        // `claim_mapper`, the preset extended by the inline map field by field
        // when both are set, or the standard preset. Unknown names and malformed
        // maps are config errors rather than silent fallbacks, so an operator's
        // typo fails at load rather than denying every request.
        let config_error = |message: String| {
            Box::new(PluginError::Config {
                message: format!("plugin '{}' ({KIND}): {message}", cfg.name),
            })
        };

        let claims_overrides: CompiledClaimsOverrides = match typed.claims.as_ref() {
            Some(value) => {
                let parsed: ClaimsOverrides =
                    serde_json::from_value(value.clone()).map_err(|e| {
                        config_error(format!(
                            "`claims` takes `exclude` and `include` lists of claim names: {e}"
                        ))
                    })?;
                parsed.compile().map_err(&config_error)?
            },
            None => CompiledClaimsOverrides::default(),
        };

        // A workload identity carries no claims bag, so the overrides would sit
        // there doing nothing. Same treatment as the undeclared anchor below:
        // the condition is static, so say it once at load.
        if matches!(typed.role, TokenRole::CallerWorkload) && !claims_overrides.is_empty() {
            tracing::warn!(
                plugin = %cfg.name,
                "`claims` has no effect under `role: caller_workload`, which carries no claims \
                 bag; the overrides will be ignored",
            );
        }

        let compiled = match (typed.claim_map.as_ref(), typed.claim_mapper.as_deref()) {
            (Some(inline), Some(named)) => presets::lookup(named)
                .map_err(&config_error)?
                .authored()
                .extended_by(inline)
                .compile()
                .map_err(|e| {
                    config_error(format!(
                        "`claim_map` extending `claim_mapper: {named}` is not usable: {e}"
                    ))
                })?,
            (Some(inline), None) => inline
                .compile()
                .map_err(|e| config_error(format!("`claim_map` is not usable: {e}")))?,
            (None, named) => presets::lookup(named.unwrap_or(presets::DEFAULT_PRESET))
                .map_err(&config_error)?
                .into_claim_map(),
        };

        let compiled = compiled.with_claims(claims_overrides);

        // Require the section matching the configured role now, so a
        // misconfigured pairing is a startup failure rather than a resolver that
        // denies every request.
        let section = compiled.role(&typed.role).map_err(&config_error)?;

        // A section that declares no path for its anchor compiles, because
        // declaring the role is what the section check asks. It then denies every
        // token, so say so at load rather than leaving it to be discovered one
        // denial at a time.
        let anchor = match typed.role {
            TokenRole::Client => "client_id",
            TokenRole::CallerWorkload => "spiffe_id",
            _ => "id",
        };
        if section.field(anchor).is_none() {
            tracing::warn!(
                plugin = %cfg.name,
                role = ?typed.role,
                field = anchor,
                "claim map declares no path for its anchor, so every token will be declined",
            );
        }

        let mapper = ConfiguredClaimMap::new(compiled, JWT_MAPPING_PROFILE);
        let session_id_mapping = mapper.session_id_mapping(&typed.role);
        let claim_mapper: Arc<dyn ClaimMapper> = Arc::new(mapper);

        let uses_legacy_header = typed.header.is_some();
        let credential = typed
            .credential
            .or_else(|| typed.header.map(|name| Credential::Header { name }))
            .unwrap_or_else(|| Credential::Header {
                name: "Authorization".to_owned(),
            });

        // The JWT resolver accepts bare tokens; the prefix gate would reject them.
        let location = CredentialLocation::new(credential.clone(), None);
        location.validate().map_err(&config_error)?;

        if uses_legacy_header && let Credential::Header { name } = &credential {
            tracing::warn!(
                plugin = %cfg.name,
                "deprecated `header:` setting; use \
                 `credential: {{ kind: header, name: {name} }}` instead"
            );
        }

        // Infrastructure may log raw URLs, so warn before serving requests.
        if matches!(credential, Credential::QueryParam { .. }) {
            if !cfg.capabilities.contains("read_query") {
                return Err(config_error(
                    "`credential.kind: query_param` needs the `read_query` capability".to_owned(),
                ));
            }
            tracing::warn!(
                plugin = %cfg.name,
                "resolver '{}' configured for query_param credential — ensure infrastructure \
                 logs do not capture raw query strings",
                cfg.name,
            );
        }

        // Last, so a config that fails to load asks for no guard.
        let replay = issuer_names
            .into_iter()
            .map(|issuer| {
                let guard = guard_for(&issuer);
                (issuer, guard)
            })
            .collect();
        Ok(Self {
            cfg,
            trusted_issuers: std::sync::RwLock::new(trusted_issuers),
            pending_jwks,
            claim_mapper,
            session_id_mapping,
            role: typed.role,
            location,
            replay,
        })
    }

    /// Where this resolver takes the subject's session id from, as
    /// [`PluginFactory::session_id_mapping`] reports it.
    ///
    /// [`PluginFactory::session_id_mapping`]: praxis_policy_core::factory::PluginFactory::session_id_mapping
    pub(crate) fn session_id_mapping(&self) -> Option<String> {
        self.session_id_mapping.clone()
    }

    /// The replay guard recording proofs for `issuer`.
    #[cfg(test)]
    pub(crate) fn replay_guard(&self, issuer: &str) -> Option<&Arc<dyn ReplayGuard>> {
        self.replay.get(issuer)
    }
}

#[async_trait]
impl Plugin for JwtIdentityResolver {
    fn config(&self) -> &PluginConfig {
        &self.cfg
    }

    /// Resolve any `JwksUrl` decoding keys deferred at construction.
    ///
    /// Refresh afterwards is not scheduled here. It happens on the
    /// verify path, driven by the failures whose cause is stale keys —
    /// see `refresh_issuer` for why a spawned ticker could not do the
    /// job.
    ///
    /// **Soft-fail semantics:** an unreachable / slow /
    /// malformed JWKS at startup logs a warning and leaves the
    /// issuer's `KeyStore` *empty*. The plugin still loads and the
    /// gateway still boots, so a transient `IdP` outage during boot
    /// recovers on its own as soon as the first verify triggers a
    /// refresh. Verify-time requests against an issuer with an empty
    /// `KeyStore` receive `auth.jwks_unavailable` rather than crashing
    /// the request.
    ///
    /// **Configuration faults are not soft-failed.** A
    /// [`KeySourceError::Fatal`] — a `jwks_url` the config forbids, a
    /// host that wired no transport, a `perform_http` that was never
    /// granted — fails initialization instead. Booting on one produces a
    /// gateway that denies every token from the issuer until someone
    /// restarts it, and denies it with `auth.jwks_unavailable`, which
    /// names an `IdP` that was never contacted. Every fatal issuer is
    /// listed in the one error.
    ///
    /// # Errors
    ///
    /// [`PluginError::Config`] when any `jwks_url` issuer is
    /// misconfigured, naming each one.
    ///
    /// Initial fetches happen concurrently — N pending issuers
    /// → one `join_all`, not N sequential round-trips — so the
    /// time-to-ready scales with the slowest `IdP`, not the sum.
    ///
    /// The `PolicyEngine` drives this once per plugin lifetime
    /// (before any hooks fire). Idempotent: if `pending_jwks` is
    /// empty (no `JwksUrl` sources) and no issuer uses discovery, this is a
    /// free no-op. A discovered issuer that already holds an accepted
    /// discovery document is skipped, so a second call after a successful one
    /// fetches nothing for it.
    async fn initialize_with(&self, ext: &InitExtensions) -> Result<(), Box<PluginError>> {
        let discovered = self.discovered_issuers();
        if self.pending_jwks.is_empty() && discovered.is_empty() {
            // No `jwks_url` or discovered issuer, so nothing here needs
            // egress. A deployment on inline keys must not be made to declare
            // `perform_http` for a call it never makes.
            return Ok(());
        }

        // 1. Initial concurrent fetch. Each result is (config,
        //    outcome) — we keep the config alongside the result
        //    so the soft-fail path can construct an empty
        //    KeyStore that still carries the source a later verify
        //    needs to re-fetch it. Discovered issuers are already
        //    registered and fill their own keys in place.
        let fetches = self.pending_jwks.iter().cloned().map(|cfg| async move {
            let outcome = cfg.clone().build_async(ext, JwksFetchBudget::Startup).await;
            (cfg, outcome)
        });
        let warm_ups = discovered
            .iter()
            .map(|(issuer, source)| self.warm_up(issuer, source, ext));
        let (resolved, warmed): (
            Vec<(TrustedIssuerConfig, Result<TrustedIssuer, KeySourceError>)>,
            Vec<Result<(), KeySourceError>>,
        ) = futures::future::join(
            futures::future::join_all(fetches),
            futures::future::join_all(warm_ups),
        )
        .await;

        // 2. A configuration fault is fatal before anything is installed.
        //    Soft-failing one would boot a gateway that denies every token
        //    from that issuer for the life of the process, and denies it
        //    with `auth.jwks_unavailable`, which sends the operator to an
        //    `IdP` that was never contacted. Nothing about waiting fixes
        //    a URL the config forbids or a capability never granted.
        //
        //    Every fatal issuer is reported together, so a deployment with
        //    three mistakes takes one fix-and-restart cycle, not three.
        let fatal: Vec<String> = resolved
            .iter()
            .filter_map(|(cfg, outcome)| match outcome {
                Err(e) if e.is_fatal() => Some(format!("issuer '{}': {e}", cfg.issuer)),
                _ => None,
            })
            .chain(
                discovered
                    .iter()
                    .zip(&warmed)
                    .filter_map(|((issuer, _), outcome)| {
                        outcome
                            .as_ref()
                            .err()
                            .map(|e| format!("issuer '{}': {e}", issuer.issuer))
                    }),
            )
            .collect();
        if !fatal.is_empty() {
            return Err(PluginError::Config {
                message: format!(
                    "identity resolver '{}' cannot start, {} of {} JWKS issuer(s) are \
                     misconfigured: {}",
                    self.cfg.name,
                    fatal.len(),
                    resolved.len() + discovered.len(),
                    fatal.join("; "),
                ),
            }
            .boxed());
        }

        let mut issuers = self
            .trusted_issuers
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        for (cfg, outcome) in resolved {
            // Get the shared store: from the successful fetch's
            // TrustedIssuer if we have one, else an empty store
            // bound to a freshly-constructed TrustedIssuer shell.
            // Either way we end up with one TrustedIssuer in
            // `issuers`, whose `Arc<RwLock<KeyStore>>` a later
            // refresh swaps in place.
            let (shared, plugin_name) = (self.cfg.name.clone(), cfg.issuer.clone());
            let issuer = match outcome {
                Ok(iss) => {
                    // The boot fetch counts as a success, so the
                    // staleness clock starts now rather than treating a
                    // freshly-fetched store as never-fetched.
                    iss.refresh.mark_success();
                    iss
                },
                Err(e) => {
                    tracing::warn!(
                        plugin = %shared,
                        issuer = %plugin_name,
                        error = %e,
                        "initial JWKS fetch failed; soft-fail. Verify requests \
                         against this issuer will receive auth.jwks_unavailable \
                         until refresh succeeds."
                    );
                    // Build a TrustedIssuer with an empty KeyStore
                    // so a refresh can swap a fresh store in
                    // without re-running validation logic. It carries the
                    // source, which is what makes the empty store
                    // recoverable: the first verify that needs a key will
                    // re-fetch rather than denying for the life of the
                    // process.
                    cfg.into_trusted_issuer(KeyStore::empty())
                },
            };

            // No refresh task. Keys are re-fetched from the verify
            // path instead — see `RefreshGate`. A spawned ticker binds
            // to whichever runtime called `initialize()`, and a host
            // that initializes on a short-lived runtime (a sync filter
            // factory driving async init on a throwaway one) has that
            // task cancelled before it ticks even once. Rotation then
            // never happens and nothing says so.

            issuers.push(Arc::new(issuer));
        }

        Ok(())
    }
}

/// Why the verify path is asking for a refresh.
///
/// The two differ in what the requesting call is owed, so they must not
/// share a waiting policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RefreshUrgency {
    /// The token cannot be validated without keys we do not hold — an
    /// unknown `kid`, or an empty store from a failed boot fetch.
    ///
    /// Denying without trying would reject a token the `IdP` can
    /// perfectly well vouch for, so this request waits. Bounded: the
    /// wait is worth something, but not unboundedly.
    Required,

    /// The token validates against the keys we hold, and the key set is
    /// merely older than `refresh_secs`.
    ///
    /// The request already has its correct answer. Refreshing anyway is
    /// what bounds how long a key the `IdP` has *withdrawn* keeps being
    /// honoured, which is why this is not simply dropped — but the cost
    /// must not fall on a request that needed nothing.
    Opportunistic,
}

impl JwtIdentityResolver {
    /// Re-fetch one issuer's keys, if the gate allows it now.
    ///
    /// Returns whether the store was replaced, so the caller knows
    /// whether re-validating is worth anything.
    ///
    /// Both urgencies are single-flighted through `RefreshGate::fetching`
    /// and floored by `min_refresh_interval_secs`, and neither retries
    /// in-call — see [`JwksFetchBudget::RequestPath`].
    ///
    /// [`JwksFetchBudget::RequestPath`]: crate::plugins::identity_jwt::config::JwksFetchBudget::RequestPath
    async fn refresh_issuer(
        &self,
        issuer: &TrustedIssuer,
        ext: &Extensions,
        urgency: RefreshUrgency,
    ) -> bool {
        if issuer.source.refresh_interval().is_none() {
            // An inline key is static for the resolver's lifetime.
            // Nothing to re-fetch, and no request should be able to
            // make us try.
            return false;
        }

        // Snapshot before queueing, so a change across the wait tells
        // this caller the winner already did the work.
        let generation_before = issuer.refresh.generation();

        // Single-flight, but the two urgencies queue differently.
        //
        // `Required` waits: whoever holds the lock is fetching the very
        // keys this request needs, so their result is worth waiting for
        // rather than adding to a stampede at the moment the `IdP` just
        // rolled. The wait is bounded by the same budget as the fetch,
        // so a queue cannot cost more than the work at the head of it.
        //
        // `Opportunistic` never waits. Another request already fetching
        // means the work is happening; queueing behind it would charge
        // this request for a result it does not need, and a burst would
        // charge every one of them.
        let _guard = match urgency {
            RefreshUrgency::Required => {
                let budget = match issuer.source {
                    DecodingKeySource::OidcDiscovery(_) => DISCOVERY_REFRESH_WAIT_BUDGET,
                    _ => REFRESH_WAIT_BUDGET,
                };
                let waited = tokio::time::timeout(budget, issuer.refresh.fetching.lock()).await;
                let Ok(guard) = waited else {
                    tracing::warn!(
                        plugin = %self.cfg.name,
                        issuer = %issuer.issuer,
                        "gave up waiting for an in-flight JWKS refresh; \
                         denying rather than holding the request longer"
                    );
                    return false;
                };
                guard
            },
            RefreshUrgency::Opportunistic => {
                let Ok(guard) = issuer.refresh.fetching.try_lock() else {
                    return false;
                };
                guard
            },
        };

        if issuer.refresh.generation() != generation_before {
            // Someone refreshed while we waited. Re-validate against
            // their result instead of fetching the same document again.
            return true;
        }

        if !issuer
            .refresh
            .claim_attempt(issuer.source.min_refresh_interval())
        {
            // Inside the floor. The bound that stops invented `kid`s
            // from becoming an amplification attack on the `IdP`.
            return false;
        }

        let outcome = match &issuer.source {
            DecodingKeySource::OidcDiscovery(source) => {
                discovery_refresh::refresh(
                    issuer,
                    source,
                    ext,
                    JwksFetchBudget::RequestPath,
                    &self.cfg.name,
                )
                .await
            },
            _ => self.refresh_jwks(issuer, ext).await,
        };
        match outcome {
            Ok(changed) => changed,
            // A fatal error is reachable here even though initialization
            // refuses to start on one: the request-path capability gate is
            // evaluated per request, so `perform_http` can be revoked from
            // under a resolver that booted with it. Logged at `error`
            // rather than `warn` because no amount of waiting clears it,
            // and every subsequent refresh will fail the same way.
            Err(e) => {
                tracing::error!(
                    plugin = %self.cfg.name,
                    issuer = %issuer.issuer,
                    error = %e,
                    "on-demand JWKS refresh cannot run and will not recover \
                     on its own; keys for this issuer are frozen until the \
                     configuration is fixed"
                );
                false
            },
        }
    }

    /// Re-fetch a `jwks_url` issuer's keys. Call with the gate claimed.
    ///
    /// Returns whether the store was replaced. Recoverable failures are
    /// logged here and keep the previous store.
    ///
    /// # Errors
    ///
    /// Only a [`KeySourceError::Fatal`]: no later attempt fixes it.
    async fn refresh_jwks(
        &self,
        issuer: &TrustedIssuer,
        ext: &Extensions,
    ) -> Result<bool, KeySourceError> {
        // Conditional when we hold a validator, which is what keeps the
        // common refresh — stale keys, an `IdP` that has not rotated — to
        // a round trip rather than a document.
        match issuer
            .source
            .fetch_async(
                ext,
                JwksFetchBudget::RequestPath,
                issuer.refresh.etag().as_deref(),
            )
            .await
        {
            Ok(JwksFetch::Fetched { keys, etag }) => {
                let mut guard = issuer
                    .keys
                    .write()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                *guard = keys;
                drop(guard);
                issuer.refresh.set_etag(etag);
                issuer.refresh.mark_success();
                tracing::info!(
                    plugin = %self.cfg.name,
                    issuer = %issuer.issuer,
                    "refreshed JWKS on demand"
                );
                Ok(true)
            },
            Ok(JwksFetch::NotModified) => {
                // The keys we hold are current, so the staleness clock
                // resets — otherwise every later request would try again.
                // No generation bump and no re-validation: nothing
                // changed, so a token that failed for want of a key still
                // fails, and it is right that it denies.
                issuer.refresh.mark_current();
                tracing::debug!(
                    plugin = %self.cfg.name,
                    issuer = %issuer.issuer,
                    "JWKS unchanged since the last fetch"
                );
                Ok(false)
            },
            Err(e) if e.is_fatal() => Err(e),
            Err(e) => {
                // Keep the previous store. A failed refresh must not
                // widen the blast radius: tokens signed by a key we
                // already hold keep verifying.
                tracing::warn!(
                    plugin = %self.cfg.name,
                    issuer = %issuer.issuer,
                    error = %e,
                    "on-demand JWKS refresh failed; keeping the existing keys"
                );
                Ok(false)
            },
        }
    }

    /// The registered issuers whose keys come from OIDC discovery, with
    /// their discovery settings.
    fn discovered_issuers(&self) -> Vec<(Arc<TrustedIssuer>, OidcDiscoveryConfig)> {
        self.trusted_issuers
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .filter_map(|issuer| match &issuer.source {
                DecodingKeySource::OidcDiscovery(source) => {
                    Some((Arc::clone(issuer), source.clone()))
                },
                _ => None,
            })
            .collect()
    }

    /// Discover one issuer at startup, under its single-flight lock.
    ///
    /// The refresh floor is not claimed, as with the `jwks_url` boot fetch:
    /// after a failed boot the first token retries at once, and that
    /// request-path attempt claims the floor. An issuer that already holds an
    /// accepted discovery state is left alone, which is what makes a second
    /// `initialize_with` fetch nothing.
    ///
    /// # Errors
    ///
    /// Only a [`KeySourceError::Fatal`]. Everything else soft-fails: it is
    /// logged, and the first token tries again.
    async fn warm_up(
        &self,
        issuer: &TrustedIssuer,
        source: &OidcDiscoveryConfig,
        ext: &InitExtensions,
    ) -> Result<(), KeySourceError> {
        let _guard = issuer.refresh.fetching.lock().await;
        if issuer.refresh.discovery().discovered_at.is_some() {
            return Ok(());
        }
        discovery_refresh::refresh(
            issuer,
            source,
            ext,
            JwksFetchBudget::Startup,
            &self.cfg.name,
        )
        .await
        .map(drop)
    }
}

impl JwtIdentityResolver {
    fn extract_token(
        &self,
        payload: &IdentityPayload,
        ext: &Extensions,
    ) -> Result<(AuthScheme, String), Box<PluginViolation>> {
        if let Credential::Header { name } = &self.location.credential
            && payload.headers().is_empty()
            && !payload.raw_token().is_empty()
            && (payload
                .source_header()
                .is_some_and(|source| source.eq_ignore_ascii_case(name))
                || (payload.source_header().is_none()
                    && name.eq_ignore_ascii_case("Authorization")))
        {
            return Ok((AuthScheme::PreExtracted, payload.raw_token().to_owned()));
        }

        let raw = self
            .location
            .raw_from_ext(payload.headers(), ext)
            .map_err(|extraction| {
                Box::new(match extraction {
                    ExtractionError::Missing => PluginViolation::new(
                        "auth.missing_credential",
                        format!("{} not found in request", self.location.credential),
                    ),
                    ExtractionError::Empty => PluginViolation::new(
                        "auth.empty_credential",
                        format!("{} is present but empty", self.location.credential),
                    ),
                    ExtractionError::Ambiguous => PluginViolation::new(
                        "auth.ambiguous_credential",
                        format!("ambiguous credential at {}", self.location.credential),
                    ),
                    ExtractionError::Malformed => PluginViolation::new(
                        "auth.malformed_credential",
                        format!("malformed credential at {}", self.location.credential),
                    ),
                    ExtractionError::WrongPrefix => PluginViolation::new(
                        "auth.missing_credential",
                        format!(
                            "{} does not match the configured prefix",
                            self.location.credential
                        ),
                    ),
                    _ => PluginViolation::new(
                        "auth.malformed_credential",
                        format!(
                            "unexpected extraction outcome for {}",
                            self.location.credential
                        ),
                    ),
                })
            })?;

        if matches!(self.location.credential, Credential::Header { .. }) {
            let (scheme, token) = split_auth_scheme(&raw);
            if token.is_empty() {
                return Err(Box::new(PluginViolation::new(
                    "auth.empty_credential",
                    format!("{} is present but empty", self.location.credential),
                )));
            }
            Ok((scheme, token.to_owned()))
        } else {
            Ok((AuthScheme::Unspecified, raw))
        }
    }
}

impl HookHandler<IdentityHook> for JwtIdentityResolver {
    async fn handle(
        &self,
        payload: &IdentityPayload,
        ext: &Extensions,
        ctx: &mut PluginContext,
    ) -> PluginResult<IdentityPayload> {
        let (scheme, raw_token) = match self.extract_token(payload, ext) {
            Ok(t) => t,
            Err(violation) => return PluginResult::deny(*violation),
        };

        // 1. Peek at `iss` to find the matching TrustedIssuer config.
        let iss = match peek_issuer(&raw_token) {
            Some(iss) => iss,
            None => {
                return PluginResult::deny(PluginViolation::new(
                    "auth.malformed_credential",
                    "JWT not well-formed or missing `iss` claim",
                ));
            },
        };
        // Read-lock the issuer list. After `initialize()` it's
        // immutable for the resolver's lifetime; reads are cheap.
        // Recover from a poisoned lock (a panic somewhere else
        // while holding the write lock) — the data is still valid.
        let issuer = {
            let issuers = self
                .trusted_issuers
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            match issuers.iter().find(|i| i.issuer == iss) {
                Some(i) => Arc::clone(i),
                None => {
                    return PluginResult::deny(PluginViolation::new(
                        "auth.untrusted_issuer",
                        format!("issuer '{iss}' is not in the trusted-issuer list"),
                    ));
                },
            }
            // Guard drops here: an on-demand refresh below awaits, and
            // a `std::sync::RwLock` guard must not be held across that.
        };
        let issuer = issuer.as_ref();

        // 2. Validate signature + standard claims, after kid-driven
        //    key selection. Three distinct deny codes so operators
        //    can tell:
        //      - rotation lag (`auth.unknown_kid`): the IdP rolled
        //        and our refresh hasn't yet pulled the new key.
        //      - JWKS-unavailable (`auth.jwks_unavailable`): the
        //        initial fetch failed and refresh hasn't recovered
        //        — the gateway didn't crash by design, but it
        //        also can't verify tokens for this issuer right now.
        //      - forgery / corruption (`auth.signature_invalid` and
        //        friends): the standard jsonwebtoken outcomes.
        // Validate once, and keep the answer. Re-validating buys nothing
        // unless a refresh actually replaced the store, and
        // `refresh_issuer` reports exactly that — so the second call
        // below is conditional rather than unconditional.
        let mut outcome = validate_token(&raw_token, issuer);

        // A stale key set is recoverable, so try once before denying.
        // `refresh_issuer` decides whether a fetch is allowed; this only
        // decides whether one is worth asking for, and how much this
        // request should be made to pay for it.
        //
        // The two are exclusive on purpose. A token that fails for want
        // of keys is owed a bounded wait. A token that already validated
        // is owed nothing: refreshing behind it bounds how long a
        // withdrawn key stays honoured, but not at the cost of the
        // latency of the request that happened to notice.
        let refreshed = if matches!(
            outcome,
            Err(ValidateError::UnknownKid(_) | ValidateError::KeysUnavailable)
        ) {
            self.refresh_issuer(issuer, ext, RefreshUrgency::Required)
                .await
        } else if issuer.is_stale() {
            self.refresh_issuer(issuer, ext, RefreshUrgency::Opportunistic)
                .await
        } else {
            false
        };

        // Validate once more, but only against a store that changed.
        // Once, deliberately: a `kid` the `IdP` genuinely does not
        // publish must deny rather than spin.
        if refreshed {
            outcome = validate_token(&raw_token, issuer);
        }

        let token_data = match outcome {
            Ok(td) => td,
            Err(ValidateError::KeysUnavailable) => {
                let cause = match issuer.source {
                    DecodingKeySource::OidcDiscovery(_) => "OIDC discovery or its JWKS fetch",
                    _ => "initial JWKS fetch",
                };
                return PluginResult::deny(PluginViolation::new(
                    "auth.jwks_unavailable",
                    format!(
                        "issuer '{iss}' has no signing keys available — \
                         {cause} failed and refresh has not \
                         yet succeeded; check upstream IdP reachability"
                    ),
                ));
            },
            Err(ValidateError::UnknownKid(kid)) => {
                let reason = match kid {
                    Some(k) => format!(
                        "token's header `kid` = '{k}' did not match any of the issuer's keys"
                    ),
                    None => {
                        "token has no `kid` header; the issuer's keys all need a kid".to_owned()
                    },
                };
                return PluginResult::deny(PluginViolation::new("auth.unknown_kid", reason));
            },
            Err(ValidateError::NoAlgorithms) => {
                return PluginResult::deny(PluginViolation::new(
                    "auth.no_algorithms",
                    format!(
                        "issuer '{iss}' accepts no signature algorithms, so no \
                         token from it can be verified; this is a configuration \
                         fault rather than a problem with the token"
                    ),
                ));
            },
            Err(ValidateError::NoAudiences) => {
                return PluginResult::deny(PluginViolation::new(
                    "auth.config_error",
                    format!(
                        "issuer '{iss}' lists no audiences and did not set \
                         skip_audience_validation, so a token minted for any \
                         app would be accepted; this is a configuration fault \
                         discovered at request time because `audiences` is a \
                         public field, not a problem with the token"
                    ),
                ));
            },
            Err(ValidateError::UnsupportedCriticalHeader) => {
                return PluginResult::deny(PluginViolation::new(
                    "auth.unsupported_critical_header",
                    "token requires a critical JWT header extension this resolver does not implement",
                ));
            },
            Err(ValidateError::Jwt(e)) => {
                if let jsonwebtoken::errors::ErrorKind::Provider(detail) = e.kind() {
                    alarm::crypto_failure(alarm::Op::JwtVerify, detail);
                    return PluginResult::deny(PluginViolation::new(
                        praxis_policy_core::CRYPTO_FAILED_CODE,
                        "the token signature could not be checked",
                    ));
                }
                let (code, reason) = classify_jwt_error(&e);
                return PluginResult::deny(PluginViolation::new(code, reason));
            },
        };

        // 3. Proof of possession, for an issuer that binds tokens to keys.
        //    After validation, so a forged token never reaches the replay
        //    store, and before mapping, so a failed proof leaves no identity.
        let presented = Presented {
            scheme,
            token: &raw_token,
            claims: &token_data.claims,
            payload,
            ext,
        };
        let key_binding = match self.check_key_binding(issuer, &presented, ctx).await {
            Ok(binding) => binding,
            Err(denial) => {
                return PluginResult::deny(PluginViolation::new(denial.code, denial.reason));
            },
        };

        // 4. Build the updated payload by mapping claims into the
        //    typed slot for our configured role, recording the verified
        //    key binding on that slot.
        let mut updated = payload.clone();
        match &self.role {
            TokenRole::User => match self.claim_mapper.map_subject(&token_data.claims) {
                Some(mut s) => {
                    s.key_binding = key_binding;
                    // An `act` claim is the delegation chain: read it from the
                    // verified token as presented, and refuse a malformed one
                    // rather than let a delegated call pass as direct.
                    match actor_chain::read(&token_data.claims, s.id.as_deref(), chrono::Utc::now())
                    {
                        // The slot is replaced, not merged: this resolver owns the
                        // delegation of the subject it resolves, so a token without
                        // `act` clears a chain an earlier resolver left behind.
                        Ok(chain) => updated.delegation = chain,
                        Err(e) => {
                            return PluginResult::deny(PluginViolation::new(
                                "auth.mapping_failed",
                                e.reason(),
                            ));
                        },
                    }
                    updated.subject = Some(s);
                },
                None => {
                    return PluginResult::deny(PluginViolation::new(
                        "auth.mapping_failed",
                        "the claim map produced no subject: no candidate resolved for the \
                         subject id, or a field declaring `on_missing: deny` resolved \
                         nothing. Raise the log level to debug to see which fields and \
                         which paths were tried",
                    ));
                },
            },
            TokenRole::Client | TokenRole::CallerWorkload
                if actor_chain::is_present(&token_data.claims) =>
            {
                // Only a `user` token carries a delegation chain. Reading
                // `delegated = false` from a token that names an actor would
                // let a delegated call pass as direct.
                return PluginResult::deny(PluginViolation::new(
                    "auth.mapping_failed",
                    "the token carries an `act` claim, which only a `role: user` resolver \
                     reads as a delegation chain. Resolve it with `role: user`, or present a \
                     token without `act`",
                ));
            },
            TokenRole::Client => match self.claim_mapper.map_client(&token_data.claims) {
                Some(mut c) => {
                    c.key_binding = key_binding;
                    updated.client = Some(c);
                },
                None => {
                    return PluginResult::deny(PluginViolation::new(
                        "auth.mapping_failed",
                        "the claim map produced no client: no candidate resolved for the \
                         client id, or a field declaring `on_missing: deny` resolved \
                         nothing. Raise the log level to debug to see which fields and \
                         which paths were tried",
                    ));
                },
            },
            TokenRole::CallerWorkload => match self.claim_mapper.map_workload(&token_data.claims) {
                Some(mut w) => {
                    w.key_binding = key_binding;
                    updated.caller_workload = Some(w);
                },
                None => {
                    return PluginResult::deny(PluginViolation::new(
                        "auth.mapping_failed",
                        "the claim map produced no workload: no candidate resolved to a \
                         `spiffe://` identity carrying a trust domain, which every \
                         candidate must, or a field declaring `on_missing: deny` resolved \
                         nothing. Raise the log level to debug to see which fields and \
                         which paths were tried",
                    ));
                },
            },
            TokenRole::Custom(_) => {
                // Filtered out at construction; defense in depth.
                return PluginResult::deny(PluginViolation::new(
                    "auth.misconfigured",
                    "role: Custom(...) is not supported",
                ));
            },
            // TokenRole is #[non_exhaustive]; future variants must be
            // explicitly handled. Until then, treat unknown roles the
            // same as Custom — surface as misconfigured rather than
            // silently dropping the token.
            _ => {
                return PluginResult::deny(PluginViolation::new(
                    "auth.misconfigured",
                    "unsupported TokenRole variant",
                ));
            },
        }

        // 5. Stash the raw token for forwarding plugins. Key the
        //    stash by the resolver's configured role so multi-token
        //    deployments (user + client + workload) keep each
        //    credential addressable.
        //
        //    Record the wire format accurately. A Workload token that
        //    reached this point has already been through
        //    `map_workload`, which only succeeds on a SPIFFE-shaped
        //    `sub` — so by construction it is a JWT-SVID, not a
        //    generic JWT. Consumers that branch on `TokenKind` (audit
        //    attribution, SPIFFE-aware validation) get the truth
        //    rather than having to re-parse the token to discover it.
        let kind = match self.role {
            TokenRole::CallerWorkload => TokenKind::SpiffeJwt,
            _ => TokenKind::Jwt,
        };
        //
        //    Supplied through the payload rather than written into the map,
        //    so the token stays bound to the identity this call produced
        //    even when an earlier resolver held the same bytes.
        updated.supply_inbound_token(
            self.role.clone(),
            RawInboundToken::new(raw_token, self.location.credential.clone(), kind),
        );
        updated.resolved_at = Some(chrono::Utc::now());
        // Pass the full claim map through `raw_claims` so audit /
        // downstream policy that wants uncategorized claims has them.
        // For multi-resolver chains, the last resolver wins; if
        // operators need per-role raw claims they should read from
        // the typed slots (subject.claims / client.claims) instead.
        updated.raw_claims = token_data.claims;

        PluginResult::modify_payload(updated)
    }
}

/// Pull the `iss` claim out of a JWT *without* verifying the
/// signature. Used purely to look up which trusted issuer config
/// to validate against next.
///
/// **Security note:** the value returned here is untrusted until
/// the subsequent validation pass succeeds. We use it only to
/// select the right `DecodingKey`; validation re-enforces `iss`
/// against the matched config.
fn peek_issuer(token: &str) -> Option<String> {
    // Exactly three dot-separated segments, matching the previous length check.
    let mut segments = token.split('.');
    let (Some(_header), Some(payload_b64), Some(_signature), None) = (
        segments.next(),
        segments.next(),
        segments.next(),
        segments.next(),
    ) else {
        return None;
    };
    let payload_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload_b64)
        .ok()?;
    let value: Value = serde_json::from_slice(&payload_bytes).ok()?;
    value.get("iss")?.as_str().map(String::from)
}

/// The resolver's configuration-fault code, shared with the other checks that
/// discover a misconfiguration at request time.
const CONFIG_ERROR: &str = "auth.config_error";

/// How the token was presented.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AuthScheme {
    /// `Bearer <token>`.
    Bearer,
    /// `DPoP <token>` ([RFC 9449 Section 7.1]).
    ///
    /// [RFC 9449 Section 7.1]: https://datatracker.ietf.org/doc/html/rfc9449#section-7.1
    Dpop,
    /// A bare token in the configured header.
    Unspecified,
    /// The host supplied a token without its original authorization scheme.
    PreExtracted,
}

/// Split a leading `Bearer` or `DPoP` auth-scheme from a header value.
///
/// Schemes are case-insensitive per [RFC 9110 Section 11.1]. Bare tokens in
/// the configured header are returned unchanged as `Unspecified`.
///
/// [RFC 9110 Section 11.1]: https://datatracker.ietf.org/doc/html/rfc9110#section-11.1
fn split_auth_scheme(value: &str) -> (AuthScheme, &str) {
    match value.split_once(' ') {
        Some((scheme, after)) if scheme.eq_ignore_ascii_case("bearer") => {
            (AuthScheme::Bearer, after.trim_start_matches(' '))
        },
        Some((scheme, after)) if scheme.eq_ignore_ascii_case("dpop") => {
            (AuthScheme::Dpop, after.trim_start_matches(' '))
        },
        _ => (AuthScheme::Unspecified, value),
    }
}

/// The URL the client addressed: the configured external base plus the request
/// path, or the request's own scheme, host and path.
fn request_url(http: &HttpExtension, external_base_url: Option<&str>) -> Result<String, String> {
    let path = http.path.as_deref().ok_or_else(|| {
        "the host supplied no request path, so a DPoP proof's htu cannot be checked".to_owned()
    })?;
    let path = path.split(['?', '#']).next().unwrap_or("/");
    if let Some(base) = external_base_url {
        return Ok(format!("{}{path}", base.trim_end_matches('/')));
    }
    match (http.scheme.as_deref(), http.host.as_deref()) {
        (Some(scheme), Some(host)) => Ok(format!("{scheme}://{host}{path}")),
        _ => Err(
            "the host supplied no request scheme and host, so a DPoP proof's htu \
                  cannot be checked; set dpop.external_base_url on the issuer"
                .to_owned(),
        ),
    }
}

impl JwtIdentityResolver {
    /// Apply the issuer's `DPoP` setting to a validated token.
    ///
    /// Returns the verified binding, `None` for a token accepted without one,
    /// or the denial.
    async fn check_key_binding(
        &self,
        issuer: &TrustedIssuer,
        presented: &Presented<'_>,
        ctx: &mut PluginContext,
    ) -> Result<Option<KeyBinding>, PopDenial> {
        let Presented {
            scheme,
            token,
            claims,
            payload,
            ext,
        } = *presented;
        let denial = |code: &'static str, reason: String| PopDenial { code, reason };
        if issuer.dpop.mode == DpopMode::Off {
            if scheme == AuthScheme::Dpop {
                return Err(denial(
                    dpop_codes::DPOP_INVALID,
                    format!(
                        "issuer '{}' is not configured for DPoP, so a token presented with the \
                         DPoP scheme cannot have its proof checked",
                        issuer.issuer
                    ),
                ));
            }
            return Ok(None);
        }

        // A token whose `cnf` is present but carries no usable `jkt` is bound
        // to something this check cannot verify: a malformed `jkt`, or another
        // method such as a certificate (`x5t#S256`). Treating it as unbound
        // would accept a bound token as a bearer token, so it is denied.
        let cnf = claims.get("cnf");
        let bound_thumbprint = cnf.and_then(|c| c.get("jkt")).and_then(Value::as_str);
        if cnf.is_some() && bound_thumbprint.is_none() {
            return Err(denial(
                dpop_codes::DPOP_INVALID,
                "the token carries a cnf claim with no usable jkt, so it is bound in a way \
                 this issuer's DPoP check cannot verify"
                    .to_owned(),
            ));
        }
        let Some(bound_thumbprint) = bound_thumbprint else {
            if scheme == AuthScheme::Dpop {
                return Err(denial(
                    dpop_codes::DPOP_INVALID,
                    "the token was presented with the DPoP scheme but is not bound to a key \
                     (no cnf.jkt)"
                        .to_owned(),
                ));
            }
            if issuer.dpop.mode == DpopMode::Required {
                return Err(denial(
                    dpop_codes::DPOP_MISSING,
                    format!(
                        "issuer '{}' requires DPoP-bound tokens and this token carries no cnf.jkt",
                        issuer.issuer
                    ),
                ));
            }
            return Ok(None);
        };
        if matches!(scheme, AuthScheme::Bearer | AuthScheme::Unspecified) {
            return Err(denial(
                dpop_codes::DPOP_MISSING,
                "the token is bound to a key but was not presented with the DPoP scheme; present \
                 it with the DPoP scheme and a proof"
                    .to_owned(),
            ));
        }

        // The three faults below are the host's or the configuration's, not the
        // client's, so they carry the resolver's existing configuration code.
        let Some(http) = ext.http.as_deref() else {
            return Err(denial(
                CONFIG_ERROR,
                "the host supplied no request line, so a DPoP proof cannot be checked".to_owned(),
            ));
        };
        let Some(method) = http.method.as_deref() else {
            return Err(denial(
                CONFIG_ERROR,
                "the host supplied no request method, so a DPoP proof cannot be checked".to_owned(),
            ));
        };
        let url = request_url(http, issuer.dpop.external_base_url.as_deref())
            .map_err(|reason| denial(CONFIG_ERROR, reason))?;

        // Every configured issuer has a guard, so a miss is a fault: deny.
        let Some(replay) = self.replay.get(&issuer.issuer) else {
            return Err(denial(
                dpop_codes::DPOP_REPLAY_UNAVAILABLE,
                format!("no replay guard for issuer '{}'", issuer.issuer),
            ));
        };
        let verifier = DpopVerifier::new(&issuer.dpop, replay.as_ref());
        let request = PopRequest {
            issuer: &issuer.issuer,
            access_token: token,
            bound_thumbprint,
            proof: payload.headers().get("dpop").map(String::as_str),
            method,
            url: &url,
            now: chrono::Utc::now().timestamp(),
        };
        verifier.verify_in(&request, ctx).await.map(Some)
    }
}

/// A validated token and the request it came with.
#[derive(Clone, Copy)]
struct Presented<'a> {
    scheme: AuthScheme,
    token: &'a str,
    claims: &'a ClaimMap,
    payload: &'a IdentityPayload,
    ext: &'a Extensions,
}

/// Reason `validate_token` couldn't verify the JWT. Wraps the
/// usual `jsonwebtoken::errors::Error` plus the kid-selection
/// and JWKS-availability cases.
enum ValidateError {
    /// No JWT header extensions are implemented by this resolver.
    UnsupportedCriticalHeader,
    /// The JWT's header `kid` didn't match any key the issuer's
    /// `KeyStore` knows about. Distinct from `InvalidSignature` so
    /// the verify path can surface `auth.unknown_kid` with the
    /// specific kid that was missing — operators can match this
    /// against their `IdP`'s currently-published JWKS to confirm
    /// rotation propagated.
    UnknownKid(Option<String>),
    /// The issuer's `KeyStore` is empty: initial JWKS fetch failed
    /// at `initialize_with()` and no refresh has yet succeeded. The
    /// gateway didn't crash (soft-fail by design), but it also
    /// can't verify any token from this issuer until refresh
    /// catches up. Surfaces as `auth.jwks_unavailable` so
    /// operators see "JWKS issue at `IdP` X" rather than the more
    /// alarming `auth.signature_invalid` they'd see if we
    /// silently fell back to e.g. an empty key.
    KeysUnavailable,
    /// The issuer carries no accepted algorithms, so there is nothing to
    /// verify a signature against.
    ///
    /// `TrustedIssuerConfig::validate` rejects an empty list, and every
    /// construction path inside this module runs it, so a configured issuer
    /// cannot reach this. It stays reachable because `algorithms` is a public
    /// field: a caller holding `&mut TrustedIssuer` can empty it after a valid
    /// build. Rejecting the token is the only safe response. Treating an empty
    /// list as "accept any algorithm" would let an attacker pick the algorithm,
    /// which is the classic JWT confusion attack.
    NoAlgorithms,
    /// The issuer carries no audiences and did not opt out of `aud`
    /// checking. Same class as [`NoAlgorithms`]: an empty list read as
    /// "any audience is acceptable" accepts a token minted for another
    /// app. Config load rejects this; the variant exists because
    /// `audiences` is a public field.
    NoAudiences,
    /// jsonwebtoken's own validation outcome (signature, exp,
    /// nbf, iss, aud, algorithm).
    Jwt(jsonwebtoken::errors::Error),
}

/// Validate the token against the matched issuer's config:
/// `kid`-driven key selection, then signature, exp, nbf, aud, iss.
///
/// Two-step lookup:
///   1. Decode just the JWT header (no signature check yet) to
///      read the `kid` claim. We don't trust the result for
///      authorization decisions — we use it only to pick a
///      candidate key from the issuer's `KeyStore`.
///   2. If a key is found, run jsonwebtoken's full validation
///      against it. Failure modes (bad sig, expired, etc.) flow
///      through unchanged.
///   3. If no key matches, return `UnknownKid` — distinct from
///      `InvalidSignature` so operators can tell rotation lag
///      from a forgery attempt at the audit layer.
fn validate_token(
    token: &str,
    issuer: &TrustedIssuer,
) -> Result<jsonwebtoken::TokenData<ClaimMap>, ValidateError> {
    let header = jsonwebtoken::decode_header(token).map_err(ValidateError::Jwt)?;
    if has_unsupported_critical_extensions(&header) {
        return Err(ValidateError::UnsupportedCriticalHeader);
    }
    let kid = header.kid.as_deref();

    // Acquire a read guard on the issuer's KeyStore. The guard is
    // held for the duration of `decode()` below — sync, no .await
    // between acquire and release, so no risk of deadlock against
    // a refresh's write lock. Refresh writes block until
    // outstanding readers release; a verify in flight when refresh
    // fires waits a few µs at most.
    let keys = issuer
        .keys
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner);

    if keys.is_empty() {
        return Err(ValidateError::KeysUnavailable);
    }

    let key = match keys.select(kid) {
        Some(k) => k,
        None => return Err(ValidateError::UnknownKid(kid.map(String::from))),
    };

    // A discovered issuer's algorithms travel with its keys, read under the
    // same guard, so a refresh that changes both is seen whole.
    let algorithms = keys.algorithms().unwrap_or(&issuer.algorithms);
    if algorithms.is_empty() {
        return Err(ValidateError::NoAlgorithms);
    }
    // Membership is checked here, and jsonwebtoken is handed only the token's
    // own algorithm. It refuses a token when any listed algorithm belongs to
    // another key family than the token's, so passing the whole accepted set
    // would deny every token from an issuer that accepts both RSA and EC
    // algorithms, as most providers advertise. The selected key must belong
    // to the token's family too: an ES256 token naming an RSA key is an
    // algorithm mismatch, whatever else the issuer accepts.
    if !algorithms.contains(&header.alg) || key.family() != header.alg.family() {
        return Err(ValidateError::Jwt(
            jsonwebtoken::errors::ErrorKind::InvalidAlgorithm.into(),
        ));
    }
    let mut validation = Validation::new(header.alg);
    validation.set_issuer(&[&issuer.issuer]);
    // `nbf` is off by default in jsonwebtoken, unlike `exp`. Leaving it off
    // accepts a token whose own issuer says it is not valid yet, which is how a
    // credential minted ahead of time becomes usable the moment it is minted.
    // The same `leeway` below covers clock skew between us and the IdP.
    validation.validate_nbf = true;
    validation.leeway = if issuer.leeway_seconds == 0 {
        DEFAULT_LEEWAY_SECONDS
    } else {
        issuer.leeway_seconds
    };
    if issuer.skip_audience_validation {
        validation.validate_aud = false;
    } else if issuer.audiences.is_empty() {
        return Err(ValidateError::NoAudiences);
    } else {
        let aud_refs: Vec<&str> = issuer.audiences.iter().map(String::as_str).collect();
        validation.set_audience(&aud_refs);
        // jsonwebtoken only checks `aud` when the claim is present.
        // `set_required_spec_claims` replaces the set (default is `exp`),
        // so `exp` and `iss` stay required alongside `aud`. A token with
        // no audience is then a missing-claim error, not a pass.
        validation.set_required_spec_claims(&["exp", "iss", "aud"]);
    }
    decode::<ClaimMap>(token, key, &validation).map_err(ValidateError::Jwt)
}

fn has_unsupported_critical_extensions(header: &jsonwebtoken::Header) -> bool {
    header.crit.as_ref().is_some_and(|crit| !crit.is_empty())
}

/// Map jsonwebtoken errors to stable violation codes.
fn classify_jwt_error(e: &jsonwebtoken::errors::Error) -> (&'static str, String) {
    use jsonwebtoken::errors::ErrorKind;
    let code = match e.kind() {
        ErrorKind::ExpiredSignature => "auth.token_expired",
        ErrorKind::InvalidSignature => "auth.signature_invalid",
        ErrorKind::ImmatureSignature => "auth.token_not_yet_valid",
        ErrorKind::InvalidAudience => "auth.audience_mismatch",
        ErrorKind::MissingRequiredClaim(c) if c == "aud" => "auth.audience_mismatch",
        ErrorKind::InvalidIssuer => "auth.untrusted_issuer",
        ErrorKind::InvalidAlgorithm | ErrorKind::InvalidAlgorithmName => "auth.algorithm_mismatch",
        ErrorKind::Base64(_) | ErrorKind::Json(_) => "auth.malformed_credential",
        _ => "auth.token_invalid",
    };
    (code, e.to_string())
}

#[cfg(test)]
#[allow(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unwrap_used,
    reason = "tests"
)]
mod tests {
    use super::*;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use serde_json::json;

    fn jwt_with_payload(payload_json: &str) -> String {
        let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"HS256","typ":"JWT"}"#);
        let payload = URL_SAFE_NO_PAD.encode(payload_json.as_bytes());
        let sig = URL_SAFE_NO_PAD.encode(b"fake-signature");
        format!("{header}.{payload}.{sig}")
    }

    /// Name a `ValidateError` variant for an assertion message. The enum
    /// carries no `Debug`, and "the error was wrong" without saying which error
    /// is the difference between a one-minute and a ten-minute diagnosis.
    fn variant_of(e: &ValidateError) -> String {
        match e {
            ValidateError::UnsupportedCriticalHeader => "UnsupportedCriticalHeader".to_owned(),
            ValidateError::UnknownKid(kid) => format!("UnknownKid({kid:?})"),
            ValidateError::KeysUnavailable => "KeysUnavailable".to_owned(),
            ValidateError::NoAlgorithms => "NoAlgorithms".to_owned(),
            ValidateError::NoAudiences => "NoAudiences".to_owned(),
            ValidateError::Jwt(inner) => format!("Jwt({inner})"),
        }
    }

    #[test]
    fn critical_header_extensions_are_rejected() {
        let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::HS256);
        assert!(!has_unsupported_critical_extensions(&header));
        header.crit = Some(vec!["must-understand".into()]);
        assert!(has_unsupported_critical_extensions(&header));
    }

    fn cfg_with_config(name: &str, config: Value) -> PluginConfig {
        PluginConfig {
            name: name.into(),
            config: Some(config),
            ..Default::default()
        }
    }

    #[test]
    fn empty_algorithm_list_rejects_the_token() {
        let issuer = TrustedIssuer {
            issuer: "https://idp.example".into(),
            audiences: vec!["test-aud".into()],
            skip_audience_validation: false,
            keys: std::sync::Arc::new(std::sync::RwLock::new(KeyStore::single_fallback(
                jsonwebtoken::DecodingKey::from_secret(b"secret").expect("nonempty test secret"),
            ))),
            algorithms: vec![],
            leeway_seconds: 0,
            dpop: crate::plugins::identity_jwt::config::DpopConfig::default(),
            source: crate::plugins::identity_jwt::config::DecodingKeySource::Secret {
                secret: "k".into(),
            },
            refresh: crate::plugins::identity_jwt::trusted_issuer::RefreshGate::default(),
        };
        let token = jwt_with_payload(r#"{"iss":"https://idp.example","sub":"alice"}"#);

        let err = validate_token(&token, &issuer)
            .expect_err("an issuer with no algorithms cannot verify anything");
        assert!(
            matches!(err, ValidateError::NoAlgorithms),
            "an empty algorithm list must surface as NoAlgorithms, not as a \
             signature or kid failure that hides the configuration fault"
        );
    }

    /// Same class as [`empty_algorithm_list_rejects_the_token`]: emptying
    /// `audiences` after a valid build must not turn into "any `aud` is
    /// acceptable".
    #[test]
    fn empty_audience_list_rejects_the_token() {
        let issuer = TrustedIssuer {
            issuer: "https://idp.example".into(),
            audiences: vec![],
            skip_audience_validation: false,
            keys: std::sync::Arc::new(std::sync::RwLock::new(KeyStore::single_fallback(
                jsonwebtoken::DecodingKey::from_secret(b"secret").expect("nonempty test secret"),
            ))),
            algorithms: vec![jsonwebtoken::Algorithm::HS256],
            leeway_seconds: 0,
            dpop: crate::plugins::identity_jwt::config::DpopConfig::default(),
            source: crate::plugins::identity_jwt::config::DecodingKeySource::Secret {
                secret: "k".into(),
            },
            refresh: crate::plugins::identity_jwt::trusted_issuer::RefreshGate::default(),
        };
        let token = jwt_with_payload(r#"{"iss":"https://idp.example","sub":"alice"}"#);

        let err = validate_token(&token, &issuer)
            .expect_err("an issuer with no audiences cannot skip aud checking");
        assert!(
            matches!(err, ValidateError::NoAudiences),
            "an empty audience list must surface as NoAudiences, got {}",
            variant_of(&err)
        );
    }

    /// Config load rejects this; the runtime path is a fallback because
    /// `audiences` is a public field. The deny code is a config fault, not
    /// an authentication failure on the token.
    #[tokio::test]
    async fn emptied_audiences_after_load_deny_as_config_error() {
        let resolver = resolver_on_header("authorization");
        {
            let mut issuers = resolver.trusted_issuers.write().unwrap();
            let current = &issuers[0];
            let replacement = TrustedIssuer {
                issuer: current.issuer.clone(),
                audiences: vec![],
                skip_audience_validation: false,
                keys: Arc::clone(&current.keys),
                algorithms: current.algorithms.clone(),
                leeway_seconds: current.leeway_seconds,
                dpop: crate::plugins::identity_jwt::config::DpopConfig::default(),
                source: current.source.clone(),
                refresh: crate::plugins::identity_jwt::trusted_issuer::RefreshGate::default(),
            };
            issuers[0] = Arc::new(replacement);
        }
        let payload = IdentityPayload::new(
            jwt_with_payload(r#"{"iss":"https://idp.example","sub":"alice"}"#),
            TokenSource::Bearer,
        );
        assert_eq!(deny_code_for(&resolver, payload).await, "auth.config_error");
    }

    #[test]
    fn split_auth_scheme_is_case_insensitive() {
        let token = |v: &'static str| split_auth_scheme(v).1;
        assert_eq!(token("Bearer abc.def.ghi"), "abc.def.ghi");
        assert_eq!(token("bearer abc.def.ghi"), "abc.def.ghi");
        assert_eq!(token("BEARER abc.def.ghi"), "abc.def.ghi");
        assert_eq!(token("BeArEr abc.def.ghi"), "abc.def.ghi");
        assert_eq!(token("bearer   abc.def.ghi"), "abc.def.ghi");
        assert_eq!(token("abc.def.ghi"), "abc.def.ghi");
        assert_eq!(token("bearerish"), "bearerish");
        assert_eq!(split_auth_scheme("DPoP abc").0, AuthScheme::Dpop);
        assert_eq!(split_auth_scheme("dpop abc"), (AuthScheme::Dpop, "abc"));
        assert_eq!(split_auth_scheme("abc").0, AuthScheme::Unspecified);
    }

    #[test]
    fn new_rejects_missing_config_block() {
        let cfg = PluginConfig {
            name: "jwt".into(),
            config: None,
            ..Default::default()
        };
        let err = JwtIdentityResolver::new(cfg).expect_err("missing config should fail");
        assert!(format!("{err}").contains("config"));
    }

    #[test]
    fn new_rejects_empty_trusted_issuers() {
        let cfg = cfg_with_config("jwt", json!({ "trusted_issuers": [] }));
        let err = JwtIdentityResolver::new(cfg).expect_err("empty trusted_issuers should fail");
        assert!(format!("{err}").contains("trusted_issuers"));
    }

    /// A config carrying the test issuer plus whatever mapper settings the case
    /// needs. Every claim-map test goes through `new` like production does.
    fn cfg_with_mapper(settings: Value) -> PluginConfig {
        let mut config = json!({
            "trusted_issuers": [{
                "issuer": "https://idp.example.com",
                "audiences": ["test-aud"],
                "algorithms": ["HS256"],
                "decoding_key": { "kind": "secret", "secret": "x" },
            }],
        });
        if let (Some(target), Some(extra)) = (config.as_object_mut(), settings.as_object()) {
            for (key, value) in extra {
                target.insert(key.clone(), value.clone());
            }
        }
        cfg_with_config("jwt", config)
    }

    /// The resolver holds the parsed config, which carries HMAC secrets and
    /// inline PEM keys, and a host that logs its plugin list would print it.
    /// The manual `Debug` keeps the useful identity and elides the rest.
    #[test]
    fn debug_for_the_resolver_does_not_leak_key_material() {
        let resolver = JwtIdentityResolver::new(cfg_with_mapper(json!({
            "trusted_issuers": [{
                "issuer": "https://idp.example.com",
                "audiences": ["test-aud"],
                "algorithms": ["HS256"],
                "decoding_key": { "kind": "secret", "secret": "hunter2-shared-hmac" },
            }],
        })))
        .expect("this config builds");

        let rendered = format!("{resolver:?}");
        assert!(
            !rendered.contains("hunter2-shared-hmac"),
            "resolver Debug leaked the signing secret: {rendered}"
        );
        assert!(
            rendered.contains("jwt"),
            "should name the instance: {rendered}"
        );
        assert!(
            rendered.contains("<redacted>"),
            "should say what it withheld: {rendered}"
        );
    }

    fn build_err(settings: Value) -> String {
        format!(
            "{}",
            JwtIdentityResolver::new(cfg_with_mapper(settings))
                .expect_err("this config must not build")
        )
    }

    #[test]
    fn new_rejects_unknown_claim_mapper() {
        let err = build_err(json!({"claim_mapper": "made-up-mapper"}));
        assert!(err.contains("claim_mapper"), "{err}");
        assert!(err.contains("made-up-mapper"), "{err}");
        for name in presets::names() {
            assert!(err.contains(name), "'{name}' missing from: {err}");
        }
    }

    /// The two mapper settings are alternatives, not layers, so setting both is
    /// a mistake with no coherent reading. The message names both.
    /// Every field in this config is optional or defaulted, so a misspelling
    /// would deserialize to the default and take effect silently. `claim_maps`
    /// is the one that matters most: the resolver would stay on the standard
    /// preset while the operator believed their map was live.
    #[test]
    fn new_rejects_a_misspelled_config_key_and_names_it() {
        for typo in [
            "claim_maps",
            "claim_mappers",
            "roles",
            "headers",
            "trusted_issuer",
        ] {
            let err = build_err(json!({typo: "whatever"}));
            assert!(
                err.contains(typo),
                "a misspelled `{typo}` must be named, not ignored: {err}"
            );
        }
    }

    /// The same hole one level down: `audiences` is defaulted, and a
    /// misspelling used to deserialize as an empty list that turned
    /// audience checking off. Unknown keys are rejected so that cannot
    /// happen; an omitted list is refused at load unless
    /// `skip_audience_validation` is set.
    #[test]
    fn new_rejects_a_misspelled_issuer_key_rather_than_dropping_audience_validation() {
        let err = format!(
            "{}",
            JwtIdentityResolver::new(cfg_with_config(
                "jwt",
                json!({
                    "trusted_issuers": [{
                        "issuer": "https://idp.example.com",
                        "audience": ["my-api"],
                        "algorithms": ["HS256"],
                        "decoding_key": { "kind": "secret", "secret": "x" },
                    }],
                }),
            ))
            .expect_err("a misspelled `audiences` must not silently disable aud validation")
        );
        assert!(err.contains("audience"), "{err}");
    }

    /// The rejection must not be so eager that a valid config stops building.
    #[test]
    fn every_documented_config_key_is_still_accepted() {
        JwtIdentityResolver::new(cfg_with_config(
            "jwt",
            json!({
                "trusted_issuers": [{
                    "issuer": "https://idp.example.com",
                    "audiences": ["my-api"],
                    "algorithms": ["HS256"],
                    "decoding_key": { "kind": "secret", "secret": "x" },
                    "leeway_seconds": 30,
                    "skip_audience_validation": false,
                }],
                "role": "client",
                "credential": { "kind": "header", "name": "X-Client-Token" },
                "claim_mapper": "keycloak",
            }),
        ))
        .expect("every documented key together must still build");
    }

    /// A dotted override entry matches nothing, so the resolver refuses it at
    /// load rather than starting with a claim the operator meant to drop still
    /// visible to policy.
    #[test]
    fn new_rejects_a_dotted_claim_override() {
        let err = build_err(json!({"claims": {"exclude": ["realm_access.roles"]}}));
        assert!(err.contains("realm_access.roles"), "{err}");
        assert!(err.contains("exclude"), "{err}");
    }

    /// A workload identity has no claims bag, so the overrides cannot do
    /// anything. Building still succeeds, with a warning, which is how the
    /// undeclared anchor is handled one field over.
    #[test]
    fn a_workload_resolver_still_builds_with_claims_overrides_it_cannot_use() {
        JwtIdentityResolver::new(cfg_with_mapper(json!({
            "role": "caller_workload",
            "claims": {"include": ["iss"]},
        })))
        .expect("the overrides are inert here, not a config error");
    }

    #[test]
    fn a_bad_claim_map_field_over_a_preset_fails_the_load_naming_both() {
        let err = build_err(json!({
            "claim_mapper": "keycloak",
            "claim_map": {"subject": {"roles": "realm_access..roles"}},
        }));
        assert!(err.contains("claim_map"), "{err}");
        assert!(err.contains("keycloak"), "{err}");
        assert!(err.contains("subject.roles"), "{err}");
    }

    #[test]
    fn new_rejects_legacy_header_alongside_credential() {
        let err = build_err(json!({
            "header": "Authorization",
            "credential": {"kind": "header", "name": "X-User-Token"},
        }));
        assert!(
            err.contains("configure either `header` or `credential`"),
            "{err}"
        );
        assert!(err.contains("migrate `header: NAME`"), "{err}");
    }

    /// An absent setting and the `standard` name are the same thing, and both
    /// have to keep working: an upgrading deployment changes neither.
    /// The claims-bag overrides are a sibling of the two mapper fields, so they
    /// build alongside either one.
    #[test]
    fn claims_overrides_build_with_a_preset_and_with_an_inline_map() {
        for settings in [
            json!({"claim_mapper": "keycloak", "claims": {"include": ["iss"]}}),
            json!({
                "claim_map": {"subject": {"id": "sub"}},
                "claims": {"exclude": ["internal_debug"]},
            }),
            json!({"claims": {"include": ["iss"], "exclude": ["jti"]}}),
        ] {
            JwtIdentityResolver::new(cfg_with_mapper(settings.clone()))
                .unwrap_or_else(|e| panic!("{settings} must build: {e}"));
        }
    }

    /// A malformed or incoherent overrides block fails at load naming `claims`,
    /// rather than quietly dropping the overrides an operator asked for.
    #[test]
    fn a_bad_claims_block_is_refused_at_load_and_names_the_field() {
        for settings in [
            json!({"claims": {"exclude": "iss"}}),
            json!({"claims": {"include": 42}}),
            json!({"claims": ["iss"]}),
            json!({"claims": {"excludes": ["iss"]}}),
            json!({"claims": {"exclude": ["tenant"], "include": ["tenant"]}}),
        ] {
            let err = build_err(settings.clone());
            assert!(err.contains("claims"), "{settings}: {err}");
        }
    }

    /// The claim named in both lists is the one the message has to identify.
    #[test]
    fn a_claim_in_both_override_lists_is_named() {
        let err = build_err(json!({
            "claims": {"exclude": ["tenant", "jti"], "include": ["tenant"]}
        }));
        assert!(err.contains("tenant"), "{err}");
        assert!(err.contains("exclude") && err.contains("include"), "{err}");
    }

    #[test]
    fn an_absent_mapper_and_the_standard_name_both_build() {
        for settings in [json!({}), json!({"claim_mapper": "standard"})] {
            JwtIdentityResolver::new(cfg_with_mapper(settings.clone()))
                .unwrap_or_else(|e| panic!("{settings} must build: {e}"));
        }
    }

    #[test]
    fn every_shipped_preset_builds_a_resolver_for_a_role_it_declares() {
        for name in presets::names() {
            JwtIdentityResolver::new(cfg_with_mapper(json!({"claim_mapper": name})))
                .unwrap_or_else(|e| panic!("'{name}' must build for the default role: {e}"));
            JwtIdentityResolver::new(cfg_with_mapper(json!({
                "claim_mapper": name, "role": "client",
            })))
            .unwrap_or_else(|e| panic!("'{name}' must build for role: client: {e}"));
        }
    }

    /// `keycloak` is the case that motivated the work: it was rejected before,
    /// because only `standard` was a name the resolver knew.
    #[test]
    fn a_provider_preset_builds_where_it_previously_failed() {
        JwtIdentityResolver::new(cfg_with_mapper(json!({"claim_mapper": "keycloak"})))
            .expect("keycloak must build");
    }

    /// No provider preset has a workload shape, so pairing one with
    /// `role: workload` fails at load naming the role, which beats a section of
    /// guesses about a shape the provider does not mint.
    #[test]
    fn a_preset_without_a_workload_section_refuses_the_workload_role() {
        for name in ["auth0", "cognito", "ibmverify", "keycloak"] {
            let err = build_err(json!({"claim_mapper": name, "role": "workload"}));
            assert!(err.contains("workload"), "'{name}': {err}");
        }
        JwtIdentityResolver::new(cfg_with_mapper(json!({
            "claim_mapper": "standard", "role": "workload",
        })))
        .expect("standard declares a workload section");
    }

    #[test]
    fn an_inline_claim_map_builds() {
        JwtIdentityResolver::new(cfg_with_mapper(json!({
            "claim_map": {
                "subject": {
                    "id": "sub",
                    "roles": {
                        "paths": ["realm_access.roles", "resource_access.my-api.roles"],
                        "merge": "union",
                    },
                }
            }
        })))
        .expect("an inline map must build");
    }

    /// A map that declares the wrong section fails at load rather than denying
    /// every request, which is the whole point of checking at construction.
    #[test]
    fn an_inline_claim_map_missing_the_configured_role_names_the_role() {
        let err = build_err(json!({
            "claim_map": {"subject": {"id": "sub"}},
            "role": "client",
        }));
        assert!(err.contains("client"), "{err}");
    }

    #[test]
    fn a_malformed_path_in_an_inline_claim_map_names_the_field_and_the_path() {
        let err = build_err(json!({
            "claim_map": {"subject": {"id": "sub", "roles": "realm_access..roles"}}
        }));
        assert!(err.contains("subject.roles"), "{err}");
        assert!(err.contains("realm_access..roles"), "{err}");
    }

    /// A map of the wrong JSON shape entirely fails at construction, not at the
    /// first request.
    #[test]
    fn an_inline_claim_map_of_the_wrong_shape_is_refused_at_load() {
        for map in [
            json!({"claim_map": "standard"}),
            json!({"claim_map": {"subjekt": {"id": "sub"}}}),
            json!({"claim_map": {"subject": {"id": 42}}}),
            json!({"claim_map": {"subject": {"id": "sub"}, "claims": {"exclude": "iss"}}}),
        ] {
            let Err(err) = JwtIdentityResolver::new(cfg_with_mapper(map.clone())) else {
                panic!("{map} must not build");
            };
            let err = format!("{err}");
            assert!(
                err.contains(KIND),
                "{map}: the message must name the plugin: {err}"
            );
        }
    }

    #[test]
    fn new_accepts_well_formed_config() {
        let cfg = cfg_with_config(
            "jwt",
            json!({
                "trusted_issuers": [{
                    "issuer": "https://idp.example.com",
                    "audiences": ["my-api"],
                    "algorithms": ["HS256"],
                    "decoding_key": { "kind": "secret", "secret": "test-secret" },
                    "leeway_seconds": 30,
                }],
                "claim_mapper": "standard",
            }),
        );
        let resolver = JwtIdentityResolver::new(cfg).expect("should construct");
        let issuers = resolver.trusted_issuers.read().unwrap();
        assert_eq!(issuers.len(), 1);
        assert_eq!(issuers[0].issuer, "https://idp.example.com");
        assert!(resolver.pending_jwks.is_empty());
    }

    #[test]
    fn peek_issuer_extracts_iss() {
        let token = jwt_with_payload(r#"{"sub":"alice","iss":"https://idp.example.com"}"#);
        assert_eq!(
            peek_issuer(&token),
            Some("https://idp.example.com".to_owned()),
        );
    }

    #[test]
    fn peek_issuer_returns_none_for_malformed_token() {
        assert!(peek_issuer("not.a-jwt").is_none());
        assert!(peek_issuer("a.b.c.d").is_none());
        assert!(peek_issuer("").is_none());
    }

    #[test]
    fn peek_issuer_returns_none_when_iss_missing() {
        let token = jwt_with_payload(r#"{"sub":"alice"}"#);
        assert!(peek_issuer(&token).is_none());
    }

    #[test]
    fn classify_picks_expected_codes() {
        use jsonwebtoken::errors::{Error, ErrorKind};
        let cases = [
            (ErrorKind::ExpiredSignature, "auth.token_expired"),
            (ErrorKind::InvalidSignature, "auth.signature_invalid"),
            (ErrorKind::ImmatureSignature, "auth.token_not_yet_valid"),
            (ErrorKind::InvalidAudience, "auth.audience_mismatch"),
            (ErrorKind::InvalidIssuer, "auth.untrusted_issuer"),
        ];
        for (kind, expected_code) in cases {
            let err = Error::from(kind);
            let (code, _reason) = classify_jwt_error(&err);
            assert_eq!(code, expected_code);
        }
    }

    #[test]
    fn classify_jwt_error_uses_malformed_credential_for_base64() {
        use jsonwebtoken::errors::ErrorKind;
        let bad_token = "!!!.payload.sig";
        let key = jsonwebtoken::DecodingKey::from_secret(b"unused").expect("nonempty test secret");
        let validation = jsonwebtoken::Validation::default();
        let base64_err = jsonwebtoken::decode::<std::collections::HashMap<String, String>>(
            bad_token,
            &key,
            &validation,
        )
        .unwrap_err();
        assert!(
            matches!(base64_err.kind(), ErrorKind::Base64(_)),
            "expected Base64 error, got: {base64_err:?}"
        );
        let (code, _) = classify_jwt_error(&base64_err);
        assert_eq!(code, "auth.malformed_credential");
    }

    #[tokio::test]
    async fn a_malformed_jwt_from_a_cookie_reports_malformed_credential() {
        let resolver = resolver_on_cookie("jwt");
        let mut headers = std::collections::HashMap::new();
        headers.insert("cookie".to_owned(), "jwt=not-a-jwt".to_owned());
        let payload = IdentityPayload::new("", TokenSource::Bearer).with_headers(headers);
        assert_eq!(
            deny_code_for(&resolver, payload).await,
            "auth.malformed_credential",
        );
    }

    #[tokio::test]
    async fn a_malformed_jwt_from_a_query_param_reports_malformed_credential() {
        let resolver = resolver_on_query_param("token");
        let payload = IdentityPayload::new("", TokenSource::Bearer);
        assert_eq!(
            deny_code_for_ext(&resolver, payload, ext_with_query("token=not-a-jwt")).await,
            "auth.malformed_credential",
        );
    }

    use praxis_policy_core::identity::TokenSource;
    use std::collections::HashMap;

    /// A resolver reading a non-default header, so the tests below can control
    /// exactly which key it looks for.
    fn resolver_on_header(header: &str) -> JwtIdentityResolver {
        let cfg = cfg_with_config(
            "jwt",
            serde_json::json!({
                "trusted_issuers": [{
                    "issuer": "https://idp.example",
                    "audiences": ["test-aud"],
                    "algorithms": ["HS256"],
                    "decoding_key": { "kind": "secret", "secret": "test-secret" },
                }],
                "credential": { "kind": "header", "name": header },
                "claim_mapper": "standard",
            }),
        );
        JwtIdentityResolver::new(cfg).expect("a valid resolver config")
    }

    async fn deny_code_for(resolver: &JwtIdentityResolver, payload: IdentityPayload) -> String {
        deny_code_for_ext(resolver, payload, Extensions::default()).await
    }

    async fn deny_code_for_ext(
        resolver: &JwtIdentityResolver,
        payload: IdentityPayload,
        ext: Extensions,
    ) -> String {
        let r = resolver
            .handle(&payload, &ext, &mut PluginContext::new())
            .await;
        assert!(
            !r.continue_processing,
            "this input must deny, not fall through to allow"
        );
        r.violation.expect("a deny carries a violation").code
    }

    fn ext_with_query(qs: impl Into<String>) -> Extensions {
        use crate::plugins::identity_jwt::resolver::tests::*;
        Extensions {
            http: Some(std::sync::Arc::new(
                praxis_policy_core::extensions::HttpExtension {
                    query: Some(qs.into()),
                    ..Default::default()
                },
            )),
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn a_missing_header_and_no_fallback_token_denies() {
        let resolver = resolver_on_header("X-User-Token");
        let payload = IdentityPayload::new("", TokenSource::Bearer)
            .with_headers(HashMap::from([("other".to_owned(), "v".to_owned())]));
        assert_eq!(
            deny_code_for(&resolver, payload).await,
            "auth.missing_credential"
        );
    }

    /// Present but empty is its own case: the header map has the key, so the
    /// missing-header branch does not fire and an empty token would otherwise
    /// reach the parser.
    #[tokio::test]
    async fn a_present_but_empty_header_denies() {
        let resolver = resolver_on_header("x-user-token");
        let payload = IdentityPayload::new("", TokenSource::Bearer)
            .with_headers(HashMap::from([("x-user-token".to_owned(), String::new())]));
        assert_eq!(
            deny_code_for(&resolver, payload).await,
            "auth.empty_credential"
        );
    }

    // -----------------------------------------------------------------------------
    // RFC 6750 Section 2.1
    // -----------------------------------------------------------------------------

    /// A [RFC 6750 Section 2.1] Bearer scheme without a token is empty.
    ///
    /// [RFC 6750 Section 2.1]: https://datatracker.ietf.org/doc/html/rfc6750#section-2.1
    #[tokio::test]
    async fn rfc6750_section_2_1_scheme_only_bearer_header_denies_as_empty() {
        let resolver = resolver_on_header("authorization");
        let payload =
            IdentityPayload::new("", TokenSource::Bearer).with_headers(HashMap::from([(
                "authorization".to_owned(),
                "Bearer ".to_owned(),
            )]));
        assert_eq!(
            deny_code_for(&resolver, payload).await,
            "auth.empty_credential"
        );
    }

    /// Header lookup is case-insensitive per RFC 7230, so a config naming
    /// `X-User-Token` has to match a map keyed `x-user-token`. Getting this wrong
    /// means the credential is never found in a host that canonicalises keys.
    #[tokio::test]
    async fn the_configured_header_is_matched_case_insensitively() {
        let resolver = resolver_on_header("X-User-Token");
        let payload =
            IdentityPayload::new("", TokenSource::Bearer).with_headers(HashMap::from([(
                "x-user-token".to_owned(),
                jwt_with_payload(r#"{"iss":"https://nobody.example","sub":"alice"}"#),
            )]));
        assert_eq!(
            deny_code_for(&resolver, payload).await,
            "auth.untrusted_issuer",
            "a case-differing header must still be found"
        );
    }

    /// The `Bearer ` prefix is stripped. Without that, the token handed to the
    /// parser starts with "Bearer " and fails as malformed rather than being
    /// evaluated.
    #[tokio::test]
    async fn a_bearer_prefix_is_stripped_from_the_header_value() {
        let resolver = resolver_on_header("authorization");
        let token = jwt_with_payload(r#"{"iss":"https://nobody.example","sub":"alice"}"#);
        let payload =
            IdentityPayload::new("", TokenSource::Bearer).with_headers(HashMap::from([(
                "authorization".to_owned(),
                format!("Bearer {token}"),
            )]));
        assert_eq!(
            deny_code_for(&resolver, payload).await,
            "auth.untrusted_issuer",
            "the prefix must be stripped so the token itself is parsed"
        );
    }

    #[tokio::test]
    async fn a_pre_extracted_token_is_used_when_its_source_matches_the_header() {
        let resolver = resolver_on_header("X-User-Token");
        let token = jwt_with_payload(r#"{"iss":"https://nobody.example","sub":"alice"}"#);
        let payload =
            IdentityPayload::new(token, TokenSource::Bearer).with_source_header("X-User-Token");
        assert_eq!(
            deny_code_for(&resolver, payload).await,
            "auth.untrusted_issuer",
            "the named source must supply the token rather than denying on the header"
        );
    }

    #[tokio::test]
    async fn a_custom_header_does_not_use_an_unattributed_pre_extracted_token() {
        let resolver = resolver_on_header("X-User-Token");
        let token = jwt_with_payload(r#"{"iss":"https://nobody.example","sub":"alice"}"#);
        let payload = IdentityPayload::new(token, TokenSource::Bearer);

        assert_eq!(
            deny_code_for(&resolver, payload).await,
            "auth.missing_credential",
            "a custom header must have matching source provenance"
        );
    }

    #[tokio::test]
    async fn a_custom_header_rejects_a_different_pre_extracted_source() {
        let resolver = resolver_on_header("X-User-Token");
        let token = jwt_with_payload(r#"{"iss":"https://nobody.example","sub":"alice"}"#);
        let payload =
            IdentityPayload::new(token, TokenSource::Bearer).with_source_header("Authorization");

        assert_eq!(
            deny_code_for(&resolver, payload).await,
            "auth.missing_credential",
            "a different source header must not satisfy the configured header"
        );
    }

    #[tokio::test]
    async fn a_populated_header_map_without_the_configured_header_does_not_fall_back_to_raw_token()
    {
        let resolver = resolver_on_header("X-User-Token");
        let token = jwt_with_payload(r#"{"iss":"https://nobody.example","sub":"alice"}"#);
        let mut headers = std::collections::HashMap::new();
        headers.insert("authorization".to_owned(), format!("Bearer {token}"));
        let payload = IdentityPayload::new(token, TokenSource::Bearer).with_headers(headers);
        assert_eq!(
            deny_code_for(&resolver, payload).await,
            "auth.missing_credential",
            "with a populated header map the fallback must not fire"
        );
    }

    #[test]
    fn credential_header_name_with_leading_whitespace_rejected() {
        let cfg = cfg_with_config(
            "jwt",
            serde_json::json!({
                "trusted_issuers": [{
                    "issuer": "https://idp.example",
                    "audiences": ["test-aud"],
                    "algorithms": ["HS256"],
                    "decoding_key": { "kind": "secret", "secret": "test-secret" },
                }],
                "credential": { "kind": "header", "name": " Authorization " },
                "claim_mapper": "standard",
            }),
        );
        let err = JwtIdentityResolver::new(cfg).unwrap_err();
        assert!(
            err.to_string().contains("whitespace"),
            "expected whitespace error, got: {err}"
        );
    }

    #[test]
    fn credential_header_name_with_interior_space_rejected() {
        let cfg = cfg_with_config(
            "jwt",
            serde_json::json!({
                "trusted_issuers": [{
                    "issuer": "https://idp.example",
                    "audiences": ["test-aud"],
                    "algorithms": ["HS256"],
                    "decoding_key": { "kind": "secret", "secret": "test-secret" },
                }],
                "credential": { "kind": "header", "name": "X User Token" },
                "claim_mapper": "standard",
            }),
        );
        let err = JwtIdentityResolver::new(cfg).unwrap_err();
        assert!(
            err.to_string().contains("whitespace"),
            "expected whitespace error, got: {err}"
        );
    }

    #[test]
    fn credential_cookie_name_with_whitespace_rejected() {
        let cfg = cfg_with_config(
            "jwt",
            serde_json::json!({
                "trusted_issuers": [{
                    "issuer": "https://idp.example",
                    "audiences": ["test-aud"],
                    "algorithms": ["HS256"],
                    "decoding_key": { "kind": "secret", "secret": "test-secret" },
                }],
                "credential": { "kind": "cookie", "name": " jwt " },
                "claim_mapper": "standard",
            }),
        );
        let err = JwtIdentityResolver::new(cfg).unwrap_err();
        assert!(
            err.to_string().contains("whitespace"),
            "expected whitespace error, got: {err}"
        );
    }

    #[test]
    fn credential_query_param_name_with_whitespace_rejected() {
        let cfg = cfg_with_config(
            "jwt",
            serde_json::json!({
                "trusted_issuers": [{
                    "issuer": "https://idp.example",
                    "audiences": ["test-aud"],
                    "algorithms": ["HS256"],
                    "decoding_key": { "kind": "secret", "secret": "test-secret" },
                }],
                "credential": { "kind": "query_param", "name": " token " },
                "claim_mapper": "standard",
            }),
        );
        let err = JwtIdentityResolver::new(cfg).unwrap_err();
        assert!(
            err.to_string().contains("whitespace"),
            "expected whitespace error, got: {err}"
        );
    }

    #[tokio::test]
    async fn header_lookup_is_case_insensitive() {
        let resolver = resolver_on_header("Authorization");
        let token = jwt_with_payload(r#"{"iss":"https://nobody.example","sub":"alice"}"#);
        let mut headers = std::collections::HashMap::new();
        headers.insert("AUTHORIZATION".to_owned(), format!("Bearer {token}"));
        let payload = IdentityPayload::new("", TokenSource::Bearer).with_headers(headers);
        assert_eq!(
            deny_code_for(&resolver, payload).await,
            "auth.untrusted_issuer",
            "case-insensitive lookup must find the header"
        );
    }

    #[tokio::test]
    async fn multiple_headers_with_different_casing_rejected() {
        let resolver = resolver_on_header("Authorization");
        let token = jwt_with_payload(r#"{"iss":"https://nobody.example","sub":"alice"}"#);
        let mut headers = std::collections::HashMap::new();
        headers.insert("authorization".to_owned(), format!("Bearer {token}"));
        headers.insert("Authorization".to_owned(), format!("Bearer {token}"));
        let payload = IdentityPayload::new("", TokenSource::Bearer).with_headers(headers);
        assert_eq!(
            deny_code_for(&resolver, payload).await,
            "auth.ambiguous_credential",
            "duplicate header keys with different casing must be rejected"
        );
    }

    #[tokio::test]
    async fn cookie_header_lookup_is_case_insensitive() {
        let resolver = resolver_on_cookie("jwt");
        let mut headers = std::collections::HashMap::new();
        headers.insert("Cookie".to_owned(), "jwt=not-a-jwt".to_owned());
        let payload = IdentityPayload::new("", TokenSource::Bearer).with_headers(headers);
        let code = deny_code_for(&resolver, payload).await;
        assert!(
            code != "auth.missing_credential",
            "case-insensitive Cookie lookup must find the header, got: {code}"
        );
    }

    #[tokio::test]
    async fn cookie_header_mixed_case_lookup_works() {
        let resolver = resolver_on_cookie("jwt");
        let mut headers = std::collections::HashMap::new();
        headers.insert("COOKIE".to_owned(), "jwt=not-a-jwt".to_owned());
        let payload = IdentityPayload::new("", TokenSource::Bearer).with_headers(headers);
        let code = deny_code_for(&resolver, payload).await;
        assert!(
            code != "auth.missing_credential",
            "COOKIE (all-caps) must be found, got: {code}"
        );
    }

    #[tokio::test]
    async fn multiple_cookie_headers_with_different_casing_rejected() {
        let resolver = resolver_on_cookie("jwt");
        let mut headers = std::collections::HashMap::new();
        headers.insert("cookie".to_owned(), "jwt=tok1".to_owned());
        headers.insert("Cookie".to_owned(), "jwt=tok2".to_owned());
        let payload = IdentityPayload::new("", TokenSource::Bearer).with_headers(headers);
        assert_eq!(
            deny_code_for(&resolver, payload).await,
            "auth.ambiguous_credential",
            "duplicate Cookie headers with different casing must be rejected"
        );
    }

    fn resolver_on_cookie(name: &str) -> JwtIdentityResolver {
        let cfg = cfg_with_config(
            "jwt",
            serde_json::json!({
                "trusted_issuers": [{
                    "issuer": "https://idp.example",
                    "audiences": ["test-aud"],
                    "algorithms": ["HS256"],
                    "decoding_key": { "kind": "secret", "secret": "test-secret" },
                }],
                "credential": { "kind": "cookie", "name": name },
                "claim_mapper": "standard",
            }),
        );
        JwtIdentityResolver::new(cfg).expect("a valid resolver config")
    }

    fn query_param_resolver_config(name: &str) -> PluginConfig {
        cfg_with_config(
            "jwt",
            serde_json::json!({
                "trusted_issuers": [{
                    "issuer": "https://idp.example",
                    "audiences": ["test-aud"],
                    "algorithms": ["HS256"],
                    "decoding_key": { "kind": "secret", "secret": "test-secret" },
                }],
                "credential": { "kind": "query_param", "name": name },
                "claim_mapper": "standard",
            }),
        )
    }

    fn resolver_on_query_param(name: &str) -> JwtIdentityResolver {
        let mut cfg = query_param_resolver_config(name);
        cfg.capabilities.insert("read_query".to_owned());
        JwtIdentityResolver::new(cfg).expect("a valid resolver config")
    }

    #[test]
    fn query_param_credential_requires_read_query() {
        let error = JwtIdentityResolver::new(query_param_resolver_config("access_token"))
            .expect_err("query credentials need read_query");
        assert!(error.to_string().contains("read_query"), "got: {error}");
    }

    #[tokio::test]
    async fn a_cookie_credential_is_found_and_parsed() {
        let resolver = resolver_on_cookie("__Host-jwt");
        let token = jwt_with_payload(r#"{"iss":"https://nobody.example","sub":"alice"}"#);
        let mut headers = HashMap::new();
        headers.insert("cookie".to_owned(), format!("__Host-jwt={token}"));
        let payload = IdentityPayload::new("", TokenSource::Bearer).with_headers(headers);
        assert_eq!(
            deny_code_for(&resolver, payload).await,
            "auth.untrusted_issuer",
            "the token was found and parsed; only its issuer is untrusted"
        );
    }

    #[tokio::test]
    async fn a_missing_cookie_header_denies() {
        let resolver = resolver_on_cookie("__Host-jwt");
        let payload = IdentityPayload::new("", TokenSource::Bearer);
        assert_eq!(
            deny_code_for(&resolver, payload).await,
            "auth.missing_credential"
        );
    }

    #[tokio::test]
    async fn a_cookie_header_missing_the_configured_name_denies() {
        let resolver = resolver_on_cookie("__Host-jwt");
        let mut headers = HashMap::new();
        headers.insert("cookie".to_owned(), "other=value".to_owned());
        let payload = IdentityPayload::new("", TokenSource::Bearer).with_headers(headers);
        assert_eq!(
            deny_code_for(&resolver, payload).await,
            "auth.missing_credential"
        );
    }

    #[tokio::test]
    async fn an_empty_cookie_value_denies() {
        let resolver = resolver_on_cookie("__Host-jwt");
        let mut headers = HashMap::new();
        headers.insert("cookie".to_owned(), "__Host-jwt=".to_owned());
        let payload = IdentityPayload::new("", TokenSource::Bearer).with_headers(headers);
        assert_eq!(
            deny_code_for(&resolver, payload).await,
            "auth.empty_credential"
        );
    }

    #[tokio::test]
    async fn a_duplicate_cookie_name_denies_as_ambiguous() {
        let resolver = resolver_on_cookie("__Host-jwt");
        let mut headers = HashMap::new();
        headers.insert(
            "cookie".to_owned(),
            "__Host-jwt=one; __Host-jwt=two".to_owned(),
        );
        let payload = IdentityPayload::new("", TokenSource::Bearer).with_headers(headers);
        assert_eq!(
            deny_code_for(&resolver, payload).await,
            "auth.ambiguous_credential"
        );
    }

    #[tokio::test]
    async fn an_oversized_cookie_header_denies_as_malformed() {
        let resolver = resolver_on_cookie("__Host-jwt");
        let mut headers = HashMap::new();
        let oversized = format!("__Host-jwt={}", "x".repeat(17 * 1024));
        assert!(matches!(
            praxis_policy_core::http_credential::parse_cookie_header(&oversized, "__Host-jwt"),
            Err(praxis_policy_core::http_credential::CredentialParseError::TooLong { .. })
        ));
        headers.insert("cookie".to_owned(), oversized);
        let payload = IdentityPayload::new("", TokenSource::Bearer).with_headers(headers);
        assert_eq!(
            deny_code_for(&resolver, payload).await,
            "auth.malformed_credential"
        );
    }

    #[tokio::test]
    async fn a_cookie_header_with_a_control_character_denies_as_malformed() {
        let resolver = resolver_on_cookie("__Host-jwt");
        let mut headers = HashMap::new();
        headers.insert(
            "cookie".to_owned(),
            "__Host-jwt=abc\r\nInjected: header".to_owned(),
        );
        let payload = IdentityPayload::new("", TokenSource::Bearer).with_headers(headers);
        assert_eq!(
            deny_code_for(&resolver, payload).await,
            "auth.malformed_credential"
        );
    }

    #[tokio::test]
    async fn a_query_param_credential_is_found_and_parsed() {
        let resolver = resolver_on_query_param("access_token");
        let token = jwt_with_payload(r#"{"iss":"https://nobody.example","sub":"alice"}"#);
        let payload = IdentityPayload::new("", TokenSource::Bearer);
        let ext = ext_with_query(format!("access_token={token}"));
        assert_eq!(
            deny_code_for_ext(&resolver, payload, ext).await,
            "auth.untrusted_issuer",
            "the token was found and parsed; only its issuer is untrusted"
        );
    }

    #[tokio::test]
    async fn no_query_string_supplied_denies() {
        let resolver = resolver_on_query_param("access_token");
        let payload = IdentityPayload::new("", TokenSource::Bearer);
        assert_eq!(
            deny_code_for(&resolver, payload).await,
            "auth.missing_credential"
        );
    }

    #[tokio::test]
    async fn a_query_string_missing_the_configured_name_denies() {
        let resolver = resolver_on_query_param("access_token");
        let payload = IdentityPayload::new("", TokenSource::Bearer);
        assert_eq!(
            deny_code_for_ext(&resolver, payload, ext_with_query("other=value")).await,
            "auth.missing_credential"
        );
    }

    #[tokio::test]
    async fn an_empty_query_param_value_denies() {
        let resolver = resolver_on_query_param("access_token");
        let payload = IdentityPayload::new("", TokenSource::Bearer);
        assert_eq!(
            deny_code_for_ext(&resolver, payload, ext_with_query("access_token=")).await,
            "auth.empty_credential"
        );
    }

    #[tokio::test]
    async fn a_duplicate_query_param_name_denies_as_ambiguous() {
        let resolver = resolver_on_query_param("access_token");
        let payload = IdentityPayload::new("", TokenSource::Bearer);
        assert_eq!(
            deny_code_for_ext(
                &resolver,
                payload,
                ext_with_query("access_token=one&access_token=two"),
            )
            .await,
            "auth.ambiguous_credential"
        );
    }

    #[tokio::test]
    async fn an_oversized_query_string_denies_as_malformed() {
        let resolver = resolver_on_query_param("access_token");
        let oversized = format!("access_token={}", "x".repeat(17 * 1024));
        assert!(matches!(
            praxis_policy_core::http_credential::parse_query_string(&oversized, "access_token"),
            Err(praxis_policy_core::http_credential::CredentialParseError::TooLong { .. })
        ));
        let payload = IdentityPayload::new("", TokenSource::Bearer);
        assert_eq!(
            deny_code_for_ext(&resolver, payload, ext_with_query(oversized)).await,
            "auth.malformed_credential"
        );
    }

    #[tokio::test]
    async fn a_percent_encoded_query_param_name_denies_as_malformed() {
        let resolver = resolver_on_query_param("access_token");
        let payload = IdentityPayload::new("", TokenSource::Bearer);
        assert_eq!(
            deny_code_for_ext(&resolver, payload, ext_with_query("access%5Ftoken=eyJ.tok"),).await,
            "auth.malformed_credential"
        );
    }

    #[tokio::test]
    async fn a_query_string_with_a_control_character_denies_as_malformed() {
        let resolver = resolver_on_query_param("access_token");
        let payload = IdentityPayload::new("", TokenSource::Bearer);
        assert_eq!(
            deny_code_for_ext(
                &resolver,
                payload,
                ext_with_query("access_token=eyJ\x0Btok"),
            )
            .await,
            "auth.malformed_credential"
        );
    }

    #[tokio::test]
    async fn denial_reasons_never_contain_the_credential_value() {
        let token = jwt_with_payload(r#"{"iss":"https://untrusted.example","sub":"alice"}"#);

        let resolver = resolver_on_cookie("__Host-jwt");
        let mut headers = HashMap::new();
        headers.insert("cookie".to_owned(), format!("__Host-jwt={token}"));
        let payload = IdentityPayload::new("", TokenSource::Bearer).with_headers(headers);
        let r = resolver
            .handle(&payload, &Extensions::default(), &mut PluginContext::new())
            .await;
        let reason = r
            .violation
            .expect("cookie: a deny carries a violation")
            .reason;
        assert!(
            !reason.contains(&token),
            "cookie: token leaked into reason: {reason}"
        );

        let resolver = resolver_on_query_param("access_token");
        let payload = IdentityPayload::new("", TokenSource::Bearer);
        let qp_ext = ext_with_query(format!("access_token={token}"));
        let r = resolver
            .handle(&payload, &qp_ext, &mut PluginContext::new())
            .await;
        let reason = r
            .violation
            .expect("query_param: a deny carries a violation")
            .reason;
        assert!(
            !reason.contains(&token),
            "query_param: token leaked into reason: {reason}"
        );
    }

    #[tokio::test]
    async fn a_token_with_no_issuer_claim_denies() {
        let resolver = resolver_on_header("authorization");
        let payload =
            IdentityPayload::new(jwt_with_payload(r#"{"sub":"alice"}"#), TokenSource::Bearer);
        assert_eq!(
            deny_code_for(&resolver, payload).await,
            "auth.malformed_credential"
        );
    }

    #[tokio::test]
    async fn a_token_that_is_not_a_jwt_denies() {
        let resolver = resolver_on_header("authorization");
        let payload = IdentityPayload::new("not-a-jwt", TokenSource::Bearer);
        assert_eq!(
            deny_code_for(&resolver, payload).await,
            "auth.malformed_credential"
        );
    }

    #[test]
    fn each_malformed_config_is_refused_at_load_with_a_message_naming_the_fault() {
        let cases: [(&str, Value, &str); 11] = [
            (
                "trusted_issuers is not a list",
                json!({ "trusted_issuers": "https://idp.example" }),
                "parse failed",
            ),
            (
                "an issuer entry lists no algorithms",
                json!({
                    "trusted_issuers": [{
                        "issuer": "https://idp.example",
                        "audiences": ["test-aud"],
                        "algorithms": [],
                        "decoding_key": { "kind": "secret", "secret": "x" },
                    }],
                }),
                "at least one algorithm",
            ),
            (
                "an issuer entry lists no audiences",
                json!({
                    "trusted_issuers": [{
                        "issuer": "https://idp.example",
                        "algorithms": ["HS256"],
                        "decoding_key": { "kind": "secret", "secret": "x" },
                    }],
                }),
                "at least one audience",
            ),
            (
                "skip_audience_validation together with a list",
                json!({
                    "trusted_issuers": [{
                        "issuer": "https://idp.example",
                        "audiences": ["test-aud"],
                        "skip_audience_validation": true,
                        "algorithms": ["HS256"],
                        "decoding_key": { "kind": "secret", "secret": "x" },
                    }],
                }),
                "skip_audience_validation",
            ),
            (
                "an issuer's decoding key cannot be built",
                json!({
                    "trusted_issuers": [{
                        "issuer": "https://idp.example",
                        "audiences": ["test-aud"],
                        "algorithms": ["RS256"],
                        "decoding_key": { "kind": "pem", "pem": "not a pem document" },
                    }],
                }),
                "decoding_key build failed",
            ),
            (
                "role names a host-defined slot the framework has no home for",
                json!({
                    "trusted_issuers": [{
                        "issuer": "https://idp.example",
                        "audiences": ["test-aud"],
                        "algorithms": ["HS256"],
                        "decoding_key": { "kind": "secret", "secret": "x" },
                    }],
                    "role": "auditor",
                }),
                "not yet supported",
            ),
            (
                "credential header name is blank",
                json!({
                    "trusted_issuers": [{
                        "issuer": "https://idp.example",
                        "audiences": ["test-aud"],
                        "algorithms": ["HS256"],
                        "decoding_key": { "kind": "secret", "secret": "x" },
                    }],
                    "credential": { "kind": "header", "name": "   " },
                }),
                "name must be non-empty",
            ),
            (
                "credential query_param name is blank",
                json!({
                    "trusted_issuers": [{
                        "issuer": "https://idp.example",
                        "audiences": ["test-aud"],
                        "algorithms": ["HS256"],
                        "decoding_key": { "kind": "secret", "secret": "x" },
                    }],
                    "credential": { "kind": "query_param", "name": "   " },
                }),
                "name must be non-empty",
            ),
            (
                "credential cookie name is blank",
                json!({
                    "trusted_issuers": [{
                        "issuer": "https://idp.example",
                        "audiences": ["test-aud"],
                        "algorithms": ["HS256"],
                        "decoding_key": { "kind": "secret", "secret": "x" },
                    }],
                    "credential": { "kind": "cookie", "name": "   " },
                }),
                "name must be non-empty",
            ),
            (
                "credential cookie name contains a delimiter",
                json!({
                    "trusted_issuers": [{
                        "issuer": "https://idp.example",
                        "audiences": ["test-aud"],
                        "algorithms": ["HS256"],
                        "decoding_key": { "kind": "secret", "secret": "x" },
                    }],
                    "credential": { "kind": "cookie", "name": "a=b" },
                }),
                "must not contain '=' or ';'",
            ),
            (
                "an issuer entry lists an empty audiences array",
                json!({
                    "trusted_issuers": [{
                        "issuer": "https://idp.example",
                        "audiences": [],
                        "algorithms": ["HS256"],
                        "decoding_key": { "kind": "secret", "secret": "x" },
                    }],
                }),
                "at least one audience",
            ),
        ];

        for (label, config, expected) in cases {
            let err = JwtIdentityResolver::new(cfg_with_config("jwt", config))
                .err()
                .map(|e| format!("{e}"))
                .unwrap_or_else(|| panic!("{label}: this config must not load"));
            assert!(
                err.contains(expected),
                "{label}: the message must contain {expected:?}, got: {err}"
            );
            assert!(
                err.contains("jwt"),
                "{label}: and must name the plugin instance, got: {err}"
            );
        }
    }

    /// An unrecognized `role:` string deserializes into `TokenRole::Custom`
    /// rather than failing to parse, because the variant is `untagged`. That is
    /// what makes the construction-time check above the only thing standing
    /// between a typo and a token written nowhere a `subject.*` predicate can
    /// see it. This pins the deserialization half of that pair.
    #[test]
    fn an_unrecognized_role_string_becomes_a_custom_role() {
        let role: TokenRole = serde_json::from_value(json!("auditor"))
            .expect("an untagged variant accepts any string");
        assert_eq!(role, TokenRole::Custom("auditor".to_owned()));
    }

    /// Sign a claim set the way the trusted issuer in these tests expects.
    /// Tokens elsewhere in this file carry a fake signature, which is enough to
    /// test the paths that reject before verification but cannot reach anything
    /// past it.
    fn sign_with(secret: &[u8], claims: &Value) -> String {
        jsonwebtoken::encode(
            &jsonwebtoken::Header::new(jsonwebtoken::Algorithm::HS256),
            claims,
            &jsonwebtoken::EncodingKey::from_secret(secret).expect("nonempty test secret"),
        )
        .expect("signing a test token")
    }

    fn seconds_from_now(offset: i64) -> i64 {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("the clock is after the epoch")
            .as_secs();
        i64::try_from(now).expect("a timestamp that fits in i64") + offset
    }

    /// A well-formed token for the test issuer, plus whatever extra claims the
    /// caller merges in.
    fn valid_claims(extra: Value) -> Value {
        let mut claims = json!({
            "iss": "https://idp.example",
            "aud": "test-aud",
            "sub": "alice",
            "exp": seconds_from_now(3_600),
        });
        let map = claims.as_object_mut().expect("an object");
        for (k, v) in extra.as_object().expect("extra claims must be an object") {
            map.insert(k.clone(), v.clone());
        }
        claims
    }

    /// A resolver for the test issuer under a given token role.
    fn resolver_for_role(role: &str) -> JwtIdentityResolver {
        JwtIdentityResolver::new(cfg_with_config(
            "jwt",
            json!({
                "trusted_issuers": [{
                    "issuer": "https://idp.example",
                    "audiences": ["test-aud"],
                    "algorithms": ["HS256"],
                    "decoding_key": { "kind": "secret", "secret": "test-secret" },
                }],
                "credential": { "kind": "header", "name": "authorization" },
                "role": role,
                "claim_mapper": "standard",
            }),
        ))
        .expect("a valid resolver config")
    }

    /// A `role: user` resolver for the test issuer, with `settings` merged into
    /// its config.
    fn user_resolver(settings: Value) -> JwtIdentityResolver {
        let mut config = json!({
            "trusted_issuers": [{
                "issuer": "https://idp.example",
                "audiences": ["test-aud"],
                "algorithms": ["HS256"],
                "decoding_key": { "kind": "secret", "secret": "test-secret" },
            }],
        });
        let target = config.as_object_mut().expect("an object");
        for (k, v) in settings.as_object().expect("settings must be an object") {
            target.insert(k.clone(), v.clone());
        }
        JwtIdentityResolver::new(cfg_with_config("jwt", config)).expect("a valid resolver config")
    }

    /// The subject a valid token carrying `extra` resolves to.
    async fn subject_for(
        resolver: &JwtIdentityResolver,
        extra: Value,
    ) -> praxis_policy_core::extensions::SubjectExtension {
        let token = sign_with(b"test-secret", &valid_claims(extra));
        let result = result_for(resolver, &token).await;
        assert!(
            result.continue_processing,
            "the token must be accepted: {:?}",
            result.violation
        );
        result
            .modified_payload
            .and_then(|p| p.subject)
            .expect("the subject slot must be filled")
    }

    async fn result_for(
        resolver: &JwtIdentityResolver,
        token: &str,
    ) -> PluginResult<IdentityPayload> {
        let payload = IdentityPayload::new(token, TokenSource::Bearer);
        resolver
            .handle(&payload, &Extensions::default(), &mut PluginContext::new())
            .await
    }

    /// The control for everything below: a correctly signed token is accepted,
    /// the subject is populated, and the raw token is stashed under the
    /// configured role. Without this, a denial in any test below could be
    /// coming from the fixture rather than from the case under test.
    #[tokio::test]
    async fn a_correctly_signed_token_is_accepted_and_populates_the_subject() {
        let resolver = resolver_for_role("user");
        let token = sign_with(b"test-secret", &valid_claims(json!({})));
        let result = result_for(&resolver, &token).await;

        assert!(
            result.continue_processing,
            "a valid token must be accepted: {:?}",
            result.violation
        );
        let updated = result
            .modified_payload
            .expect("an accepted token replaces the payload");
        let subject = updated.subject.expect("the subject slot must be filled");
        assert_eq!(subject.id.as_deref(), Some("alice"));
        assert_eq!(
            updated
                .raw_credentials
                .expect("the raw token is stashed for forwarding plugins")
                .inbound_tokens
                .get(&TokenRole::User)
                .map(|t| t.token.as_str()),
            Some(token.as_str()),
            "the stash is keyed by the configured role"
        );
    }

    #[tokio::test]
    async fn a_claim_map_extends_the_named_preset_field_by_field() {
        let resolver = user_resolver(json!({
            "claim_mapper": "keycloak",
            "claim_map": {"subject": {"roles": {
                "paths": [
                    {"path": "realm_access.roles", "array_only": true},
                    {"path": "resource_access.my-api.roles", "array_only": true},
                ],
                "merge": "union",
            }}},
        }));
        let subject = subject_for(
            &resolver,
            json!({
                "realm_access": {"roles": ["hr"]},
                "resource_access": {"my-api": {"roles": ["payroll"]}},
                "scope": "openid email",
            }),
        )
        .await;
        let mut roles: Vec<&str> = subject.roles.iter().map(String::as_str).collect();
        roles.sort_unstable();
        assert_eq!(
            roles,
            ["hr", "payroll"],
            "the inline field replaces the preset's"
        );
        assert!(
            subject.permissions.contains("email"),
            "a field the inline map does not mention keeps the preset's paths"
        );
        assert_eq!(
            subject.id.as_deref(),
            Some("alice"),
            "the preset's anchor stays"
        );
    }

    #[tokio::test]
    async fn a_null_in_the_claim_map_removes_a_preset_field() {
        let resolver = user_resolver(json!({
            "claim_mapper": "keycloak",
            "claim_map": {"subject": {"permissions": null}},
        }));
        let subject = subject_for(&resolver, json!({"scope": "openid email"})).await;
        assert!(
            subject.permissions.is_empty(),
            "the removed field maps nothing: {:?}",
            subject.permissions
        );
    }

    #[test]
    fn a_claim_map_may_add_a_section_its_preset_lacks() {
        JwtIdentityResolver::new(cfg_with_mapper(json!({
            "claim_mapper": "keycloak",
            "role": "caller_workload",
            "claim_map": {"workload": {"spiffe_id": "sub"}},
        })))
        .expect("the inline map supplies the section the preset omits");
    }

    #[tokio::test]
    async fn every_preset_reads_the_session_id_claim() {
        for name in presets::names() {
            let resolver = user_resolver(json!({"claim_mapper": name}));
            let subject = subject_for(
                &resolver,
                json!({"session_id": "from-token", "sid": "kc-login-1"}),
            )
            .await;
            assert_eq!(
                subject.session_id.as_deref(),
                Some("from-token"),
                "{name}: the default session claim is `session_id`"
            );
        }
    }

    #[tokio::test]
    async fn an_extended_preset_takes_the_session_from_sid() {
        let resolver = user_resolver(json!({
            "claim_mapper": "keycloak",
            "claim_map": {"subject": {"session_id": "sid"}},
        }));
        let subject = subject_for(
            &resolver,
            json!({"sid": "kc-login-1", "session_id": "chosen-elsewhere"}),
        )
        .await;
        assert_eq!(
            subject.session_id.as_deref(),
            Some("kc-login-1"),
            "the mapped claim names the session, not a token `session_id`"
        );
        assert_eq!(
            subject.claim_str("sid").as_deref(),
            Some("kc-login-1"),
            "`sid` stays an ordinary claim"
        );
        assert_eq!(
            subject.claim_str("session_id").as_deref(),
            Some("chosen-elsewhere"),
            "`session_id` stays an ordinary claim"
        );
    }

    #[tokio::test]
    async fn excluding_sid_hides_the_claim_but_keeps_the_session() {
        let resolver = user_resolver(json!({
            "claim_mapper": "keycloak",
            "claim_map": {"subject": {"session_id": "sid"}},
            "claims": {"exclude": ["sid"]},
        }));
        let subject = subject_for(&resolver, json!({"sid": "kc-login-1"})).await;
        assert_eq!(subject.session_id.as_deref(), Some("kc-login-1"));
        assert!(
            !subject.claims.contains_key("sid"),
            "policy no longer sees sid"
        );
    }

    #[tokio::test]
    async fn a_token_without_a_usable_session_claim_still_resolves() {
        let resolver = user_resolver(json!({
            "claim_mapper": "keycloak",
            "claim_map": {"subject": {"session_id": "sid"}},
        }));
        for extra in [json!({}), json!({"sid": ""}), json!({"sid": 42})] {
            let subject = subject_for(&resolver, extra.clone()).await;
            assert_eq!(subject.session_id, None, "{extra}");
        }
    }

    #[test]
    fn a_client_or_workload_section_refuses_a_session_id() {
        for (role, section) in [("client", "client"), ("caller_workload", "workload")] {
            let err = build_err(json!({
                "role": role,
                "claim_map": {section: {"session_id": "sid"}},
            }));
            assert!(err.contains("session_id"), "{role}: {err}");
        }
    }

    /// Omitting `audiences` used to disable `aud` checking, the same
    /// class as an empty algorithm list. `skip_audience_validation` is
    /// the explicit hatch: a token minted for another app is accepted.
    #[tokio::test]
    async fn skip_audience_validation_accepts_a_token_minted_for_another_app() {
        let resolver = JwtIdentityResolver::new(cfg_with_config(
            "jwt",
            json!({
                "trusted_issuers": [{
                    "issuer": "https://idp.example",
                    "skip_audience_validation": true,
                    "algorithms": ["HS256"],
                    "decoding_key": { "kind": "secret", "secret": "test-secret" },
                }],
                "role": "user",
            }),
        ))
        .expect("skip_audience_validation is the hatch for no aud check");
        let token = sign_with(
            b"test-secret",
            &valid_claims(json!({ "aud": "some-other-api" })),
        );
        let result = result_for(&resolver, &token).await;
        assert!(
            result.continue_processing,
            "an explicit skip must accept any aud: {:?}",
            result.violation
        );
    }

    /// jsonwebtoken only checks `aud` when the claim is present. A
    /// configured list used to pass a token that simply omitted it.
    #[tokio::test]
    async fn a_token_with_no_aud_claim_is_refused() {
        let resolver = resolver_on_header("authorization");
        let token = sign_with(
            b"test-secret",
            &json!({
                "iss": "https://idp.example",
                "sub": "alice",
                "exp": seconds_from_now(3_600),
            }),
        );
        let r = result_for(&resolver, &token).await;
        assert!(
            !r.continue_processing,
            "a token with no aud must not pass a configured list: {:?}",
            r.violation
        );
        assert_eq!(
            r.violation.expect("deny carries a violation").code,
            "auth.audience_mismatch"
        );
    }

    /// The hatch's documented meaning is any `aud`, or none. Requiring
    /// the claim on the default path must not leak onto this one.
    #[tokio::test]
    async fn skip_audience_validation_accepts_a_token_with_no_aud_claim() {
        let resolver = JwtIdentityResolver::new(cfg_with_config(
            "jwt",
            json!({
                "trusted_issuers": [{
                    "issuer": "https://idp.example",
                    "skip_audience_validation": true,
                    "algorithms": ["HS256"],
                    "decoding_key": { "kind": "secret", "secret": "test-secret" },
                }],
                "role": "user",
            }),
        ))
        .expect("skip_audience_validation is the hatch for no aud check");
        let token = sign_with(
            b"test-secret",
            &json!({
                "iss": "https://idp.example",
                "sub": "alice",
                "exp": seconds_from_now(3_600),
            }),
        );
        let result = result_for(&resolver, &token).await;
        assert!(
            result.continue_processing,
            "the hatch accepts a token with no aud: {:?}",
            result.violation
        );
    }

    /// Signature, expiry and audience failures each get their own code. They are
    /// separated because an operator reading `auth.audience_mismatch` looks at
    /// the audience config, and one reading `auth.signature_invalid` looks at
    /// keys; collapsing them into one code sends them to the wrong place.
    #[tokio::test]
    async fn each_verification_failure_reports_its_own_code() {
        let resolver = resolver_for_role("user");

        let cases: [(&str, String, &str); 4] = [
            (
                "signed with the wrong key",
                sign_with(b"not-the-secret", &valid_claims(json!({}))),
                "auth.signature_invalid",
            ),
            (
                "already expired",
                sign_with(
                    b"test-secret",
                    &valid_claims(json!({ "exp": seconds_from_now(-3_600) })),
                ),
                "auth.token_expired",
            ),
            (
                "minted for another audience",
                sign_with(
                    b"test-secret",
                    &valid_claims(json!({ "aud": "some-other-api" })),
                ),
                "auth.audience_mismatch",
            ),
            (
                "not valid until later",
                sign_with(
                    b"test-secret",
                    &valid_claims(json!({ "nbf": seconds_from_now(3_600) })),
                ),
                "auth.token_not_yet_valid",
            ),
        ];

        for (label, token, expected) in cases {
            let payload = IdentityPayload::new(&token, TokenSource::Bearer);
            assert_eq!(
                deny_code_for(&resolver, payload).await,
                expected,
                "a token {label} must deny as {expected}"
            );
        }
    }

    #[tokio::test]
    async fn a_token_whose_nbf_is_within_the_leeway_is_accepted() {
        let resolver = resolver_for_role("user");
        let token = sign_with(
            b"test-secret",
            &valid_claims(json!({ "nbf": seconds_from_now(30) })),
        );
        let result = result_for(&resolver, &token).await;
        assert!(
            result.continue_processing,
            "30 seconds of skew is inside the {DEFAULT_LEEWAY_SECONDS}s default \
             leeway and must be tolerated: {:?}",
            result.violation
        );
    }

    /// A token whose `iss` matches no configured issuer is refused before any
    /// key is consulted, since there is no key to consult. The signature here is
    /// valid for the test secret, so only the issuer mismatch can cause this.
    #[tokio::test]
    async fn a_token_from_an_unconfigured_issuer_denies() {
        let resolver = resolver_for_role("user");
        let token = sign_with(
            b"test-secret",
            &valid_claims(json!({ "iss": "https://attacker.example" })),
        );
        assert_eq!(
            deny_code_for(&resolver, IdentityPayload::new(&token, TokenSource::Bearer)).await,
            "auth.untrusted_issuer"
        );
    }

    /// Each role reads a different claim to build its principal, and a token
    /// that verifies but carries the wrong claims cannot fill the slot. Denying
    /// is the only safe answer: continuing would leave `subject.*` unset while
    /// the request looks authenticated, so a rule requiring a subject would pass
    /// a request that has none.
    #[tokio::test]
    async fn a_verified_token_missing_the_claims_its_role_needs_denies() {
        let mut without_sub = valid_claims(json!({}));
        without_sub
            .as_object_mut()
            .expect("an object")
            .remove("sub");

        let cases: [(&str, &str, Value); 3] = [
            ("user", "no `sub` claim", without_sub),
            (
                "client",
                "no `client_id` or `azp` claim",
                valid_claims(json!({})),
            ),
            (
                "caller_workload",
                "a `sub` that is not a SPIFFE id",
                valid_claims(json!({ "sub": "alice" })),
            ),
        ];

        for (role, label, claims) in cases {
            let resolver = resolver_for_role(role);
            let token = sign_with(b"test-secret", &claims);
            assert_eq!(
                deny_code_for(&resolver, IdentityPayload::new(&token, TokenSource::Bearer)).await,
                "auth.mapping_failed",
                "role {role} with {label} must deny as a mapping failure"
            );
        }
    }

    /// The counterpart to the case above: given the claims each role does need,
    /// the matching slot is filled. Without this the test above would pass even
    /// if every role mapped nothing at all.
    #[tokio::test]
    async fn each_role_fills_its_own_slot_when_the_claims_are_present() {
        let client = result_for(
            &resolver_for_role("client"),
            &sign_with(
                b"test-secret",
                &valid_claims(json!({ "client_id": "gateway-app" })),
            ),
        )
        .await
        .modified_payload
        .expect("a verified client token is accepted");
        assert_eq!(
            client.client.map(|c| c.client_id),
            Some("gateway-app".to_owned())
        );

        let workload = result_for(
            &resolver_for_role("caller_workload"),
            &sign_with(
                b"test-secret",
                &valid_claims(json!({ "sub": "spiffe://example.org/ns/default/sa/api" })),
            ),
        )
        .await
        .modified_payload
        .expect("a verified workload token is accepted");
        assert!(
            workload.caller_workload.is_some(),
            "a SPIFFE-shaped sub must fill the caller workload slot"
        );
    }

    /// An issuer whose `KeyStore` is empty is the soft-fail boot state: the
    /// initial JWKS fetch failed and no refresh has yet recovered.
    /// That must report as unavailable keys rather than as a bad token, because
    /// the token is fine and the fault is upstream.
    #[test]
    fn an_issuer_with_no_keys_reports_unavailable_rather_than_blaming_the_token() {
        let issuer = TrustedIssuer {
            issuer: "https://idp.example".into(),
            audiences: vec!["test-aud".into()],
            skip_audience_validation: false,
            keys: std::sync::Arc::new(std::sync::RwLock::new(KeyStore::empty())),
            algorithms: vec![jsonwebtoken::Algorithm::HS256],
            leeway_seconds: 0,
            dpop: crate::plugins::identity_jwt::config::DpopConfig::default(),
            source: crate::plugins::identity_jwt::config::DecodingKeySource::Secret {
                secret: "k".into(),
            },
            refresh: crate::plugins::identity_jwt::trusted_issuer::RefreshGate::default(),
        };
        let token = sign_with(b"test-secret", &valid_claims(json!({})));
        let err = validate_token(&token, &issuer).expect_err("no keys, no verification");
        assert!(
            matches!(err, ValidateError::KeysUnavailable),
            "an empty KeyStore must surface as KeysUnavailable, got {}",
            variant_of(&err)
        );
    }

    /// With a kid-indexed store, a token whose `kid` matches nothing is a
    /// distinct failure from a bad signature: it usually means the issuer
    /// rotated and the refresh has not landed. Conflating it with
    /// `signature_invalid` would point an operator at the wrong thing.
    #[test]
    fn a_token_whose_kid_matches_no_key_is_reported_as_an_unknown_kid() {
        let issuer = TrustedIssuer {
            issuer: "https://idp.example".into(),
            audiences: vec!["test-aud".into()],
            skip_audience_validation: false,
            keys: std::sync::Arc::new(std::sync::RwLock::new(KeyStore::from_jwks_entries([(
                "key-1".to_owned(),
                jsonwebtoken::DecodingKey::from_secret(b"test-secret")
                    .expect("nonempty test secret"),
            )]))),
            algorithms: vec![jsonwebtoken::Algorithm::HS256],
            leeway_seconds: 0,
            dpop: crate::plugins::identity_jwt::config::DpopConfig::default(),
            source: crate::plugins::identity_jwt::config::DecodingKeySource::Secret {
                secret: "k".into(),
            },
            refresh: crate::plugins::identity_jwt::trusted_issuer::RefreshGate::default(),
        };

        let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::HS256);
        header.kid = Some("key-2".to_owned());
        let token = jsonwebtoken::encode(
            &header,
            &valid_claims(json!({})),
            &jsonwebtoken::EncodingKey::from_secret(b"test-secret").expect("nonempty test secret"),
        )
        .expect("signing a test token");

        let err = validate_token(&token, &issuer).expect_err("kid key-2 is not in the store");
        assert!(
            matches!(err, ValidateError::UnknownKid(Some(ref k)) if k == "key-2"),
            "the unknown kid must be named so an operator can compare it against \
             the issuer's JWKS, got {}",
            variant_of(&err)
        );

        let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::HS256);
        header.kid = Some("key-1".to_owned());
        let good = jsonwebtoken::encode(
            &header,
            &valid_claims(json!({})),
            &jsonwebtoken::EncodingKey::from_secret(b"test-secret").expect("nonempty test secret"),
        )
        .expect("signing a test token");
        assert!(
            validate_token(&good, &issuer).is_ok(),
            "the kid present in the store must verify"
        );
    }

    /// A provider failure while verifying denies with `policy.crypto_failed`
    /// and logs a throttled alarm. Runs in a child process: it installs a
    /// failing `jsonwebtoken` provider, which is process-wide.
    #[cfg(feature = "crypto-rustcrypto")]
    #[tokio::test]
    async fn a_provider_failure_denies_with_crypto_failed_and_throttles_its_alarm() {
        const CHILD: &str = "PPE_JWT_PROVIDER_FAILURE_CHILD";
        let name = "plugins::identity_jwt::resolver::tests::\
                    a_provider_failure_denies_with_crypto_failed_and_throttles_its_alarm";
        if std::env::var_os(CHILD).is_none() {
            let output = std::process::Command::new(std::env::current_exe().expect("test binary"))
                .args([name, "--exact", "--nocapture", "--color=never"])
                .env(CHILD, "1")
                .output()
                .expect("run the child test");
            let stdout = String::from_utf8_lossy(&output.stdout);
            assert!(
                output.status.success() && stdout.contains("test result: ok. 1 passed;"),
                "the child must run and pass: {stdout}\n{}",
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }

        static FAILING: jsonwebtoken::crypto::CryptoProvider =
            jsonwebtoken::crypto::CryptoProvider {
                signer_factory: |_, _| {
                    Err(jsonwebtoken::errors::ErrorKind::Provider("signing disabled".into()).into())
                },
                verifier_factory: |_, _| {
                    Err(
                        jsonwebtoken::errors::ErrorKind::Provider("backend unavailable".into())
                            .into(),
                    )
                },
                key_utils: jsonwebtoken::crypto::KeyUtils::new_unimplemented(),
            };
        let token = hs256_without_jsonwebtoken(b"test-secret", &valid_claims(json!({})));
        assert!(
            FAILING.install_default().is_ok(),
            "nothing used jsonwebtoken first"
        );
        let alarms = alarm_capture();
        let resolver = resolver_for_role("user");

        for _ in 0..3 {
            let result = result_for(&resolver, &token).await;
            let violation = result.violation.expect("a provider failure denies");
            assert_eq!(violation.code, praxis_policy_core::CRYPTO_FAILED_CODE);
            assert!(
                !violation.reason.contains("backend unavailable"),
                "the denial must not carry backend detail: {}",
                violation.reason
            );
        }
        let logged = alarms.lock().expect("alarm log").clone();
        assert_eq!(
            logged.len(),
            1,
            "three failures log once per interval: {logged:?}"
        );
        assert!(logged[0].contains("op=jwt_verify"), "{logged:?}");
    }

    /// Sign HS256 without `jsonwebtoken`, so its process-wide provider is
    /// still unset.
    #[cfg(feature = "crypto-rustcrypto")]
    fn hs256_without_jsonwebtoken(secret: &[u8], claims: &Value) -> String {
        let input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(br#"{"alg":"HS256","typ":"JWT"}"#),
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims).expect("claims"))
        );
        let mac = praxis_policy_core::crypto::hmac_sha256(secret, input.as_bytes())
            .expect("HMAC under RustCrypto");
        format!("{input}.{}", URL_SAFE_NO_PAD.encode(mac))
    }

    /// Record `policy_crypto_failure` events. For a child process only: it
    /// installs the global subscriber.
    #[cfg(feature = "crypto-rustcrypto")]
    fn alarm_capture() -> std::sync::Arc<std::sync::Mutex<Vec<String>>> {
        struct Capture(std::sync::Arc<std::sync::Mutex<Vec<String>>>);
        struct Fields(String);
        impl tracing::field::Visit for Fields {
            fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
                use std::fmt::Write as _;
                let _ = write!(self.0, "{}={value:?} ", field.name());
            }
            fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
                use std::fmt::Write as _;
                let _ = write!(self.0, "{}={value} ", field.name());
            }
        }
        impl tracing::Subscriber for Capture {
            fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
                true
            }
            fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
                tracing::span::Id::from_u64(1)
            }
            fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
            fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
            fn event(&self, event: &tracing::Event<'_>) {
                let mut fields = Fields(String::new());
                event.record(&mut fields);
                if fields.0.contains("policy_crypto_failure") {
                    self.0.lock().expect("alarm log").push(fields.0);
                }
            }
            fn enter(&self, _: &tracing::span::Id) {}
            fn exit(&self, _: &tracing::span::Id) {}
        }
        let log = std::sync::Arc::default();
        tracing::subscriber::set_global_default(Capture(std::sync::Arc::clone(&log)))
            .expect("the child installs the only subscriber");
        log
    }

    #[test]
    fn a_minimal_discovery_issuer_loads_without_algorithms() {
        let resolver = JwtIdentityResolver::new(discovery_cfg(json!({}), true))
            .expect("issuer, audiences and kind: oidc_discovery are enough");
        let issuers = resolver.trusted_issuers.read().unwrap();
        assert_eq!(issuers.len(), 1, "registered at construction");
        assert!(
            issuers[0].keys.read().unwrap().is_empty(),
            "no keys before discovery"
        );
        assert!(
            resolver.pending_jwks.is_empty(),
            "not deferred like jwks_url"
        );
    }

    #[test]
    fn a_discovery_issuer_without_perform_http_is_refused_at_load() {
        let err = JwtIdentityResolver::new(discovery_cfg(json!({}), false))
            .expect_err("discovery cannot work without egress");
        assert!(err.to_string().contains("perform_http"), "{err}");
    }

    #[test]
    fn discovery_settings_are_validated_at_load() {
        let cases = [
            (json!({ "refresh_sec": 60 }), "refresh_sec"),
            (
                json!({ "discovery_issuer": "https://x.example" }),
                "discovery_url",
            ),
            (
                json!({ "min_refresh_interval_secs": 0 }),
                "min_refresh_interval_secs",
            ),
        ];
        for (settings, needle) in cases {
            let err = JwtIdentityResolver::new(discovery_cfg(settings.clone(), true))
                .expect_err("a bad setting must not load");
            assert!(err.to_string().contains(needle), "{settings}: {err}");
        }
        let mut cfg = discovery_cfg(json!({}), true);
        cfg.config.as_mut().unwrap()["trusted_issuers"][0]["algorithms"] = json!(["HS256"]);
        let err = JwtIdentityResolver::new(cfg).expect_err("HS256 cannot come from a JWKS");
        assert!(err.to_string().contains("shared-secret"), "{err}");
        let mut cfg = discovery_cfg(json!({}), true);
        cfg.config.as_mut().unwrap()["trusted_issuers"][0]["issuer"] = json!("http://idp.example");
        let err = JwtIdentityResolver::new(cfg).expect_err("plaintext needs opting into");
        assert!(err.to_string().contains("insecure_http"), "{err}");
        assert!(
            err.to_string()
                .contains("plugin 'jwt' (identity/jwt): trusted_issuer 'http://idp.example'"),
            "the message carries the usual prefix: {err}"
        );
    }

    #[test]
    fn other_sources_still_require_algorithms() {
        for algorithms in [json!(null), json!([])] {
            let mut issuer = json!({
                "issuer": "https://idp.example",
                "audiences": ["test-aud"],
                "decoding_key": { "kind": "jwks_url", "url": "https://idp.example/jwks" },
            });
            if !algorithms.is_null() {
                issuer["algorithms"] = algorithms;
            }
            let err = JwtIdentityResolver::new(cfg_with_config(
                "jwt",
                json!({ "trusted_issuers": [issuer] }),
            ))
            .expect_err("jwks_url keeps requiring algorithms");
            assert!(
                err.to_string().contains("must list at least one algorithm"),
                "{err}"
            );
        }
    }

    #[tokio::test]
    async fn an_uninitialized_instance_discovers_on_its_first_token() {
        let http = discovery_idp();
        let resolver = JwtIdentityResolver::new(discovery_cfg(json!({}), true)).unwrap();

        let result = resolver
            .handle(&ec_payload(), &ext_with(&http), &mut PluginContext::new())
            .await;

        assert!(result.continue_processing, "{:?}", result.violation);
        assert_eq!(
            http.call_count(),
            2,
            "discovery then JWKS, on the request path"
        );
    }

    #[tokio::test]
    async fn initializing_twice_neither_duplicates_nor_refetches() {
        let http = discovery_idp();
        let resolver = JwtIdentityResolver::new(discovery_cfg(json!({}), true)).unwrap();
        let init = praxis_policy_core::http_testing::granting(Arc::clone(&http));

        resolver.initialize_with(&init).await.unwrap();
        resolver.initialize_with(&init).await.unwrap();

        assert_eq!(
            resolver.trusted_issuers.read().unwrap().len(),
            1,
            "no duplicate issuer"
        );
        assert_eq!(
            http.call_count(),
            2,
            "the second call finds an accepted discovery state and fetches nothing"
        );
        let result = resolver
            .handle(&ec_payload(), &ext_with(&http), &mut PluginContext::new())
            .await;
        assert!(result.continue_processing, "{:?}", result.violation);
        assert_eq!(http.call_count(), 2, "a fresh token costs no request");
    }

    #[tokio::test]
    async fn a_discovery_failure_denies_as_jwks_unavailable_naming_discovery() {
        let http = Arc::new(praxis_policy_core::http_testing::FakeTransport::new());
        let resolver = JwtIdentityResolver::new(discovery_cfg(json!({}), true)).unwrap();
        resolver
            .initialize_with(&praxis_policy_core::http_testing::granting(Arc::clone(
                &http,
            )))
            .await
            .expect("an unreachable IdP soft-fails");

        let result = resolver
            .handle(&ec_payload(), &ext_with(&http), &mut PluginContext::new())
            .await;

        let violation = result.violation.expect("no keys, no identity");
        assert_eq!(violation.code, "auth.jwks_unavailable");
        assert!(
            violation.reason.contains("OIDC discovery"),
            "{}",
            violation.reason
        );
    }

    #[tokio::test]
    async fn the_first_token_after_a_failed_boot_retries_at_once() {
        let down = Arc::new(praxis_policy_core::http_testing::FakeTransport::new());
        let resolver = JwtIdentityResolver::new(discovery_cfg(json!({}), true)).unwrap();
        resolver
            .initialize_with(&praxis_policy_core::http_testing::granting(Arc::clone(
                &down,
            )))
            .await
            .expect("an unreachable IdP soft-fails");
        assert!(down.call_count() > 0, "boot tried the discovery document");

        // The IdP is back, well inside the 30 s floor.
        let up = discovery_idp();
        let first = resolver
            .handle(&ec_payload(), &ext_with(&up), &mut PluginContext::new())
            .await;

        assert!(
            first.continue_processing,
            "boot does not claim the floor, so the first token rediscovers: {:?}",
            first.violation
        );
        assert_eq!(
            up.call_count(),
            2,
            "discovery then JWKS, on the request path"
        );
    }

    #[tokio::test]
    async fn the_first_token_after_a_failed_boot_claims_the_floor() {
        let down = Arc::new(praxis_policy_core::http_testing::FakeTransport::new());
        let resolver = JwtIdentityResolver::new(discovery_cfg(json!({}), true)).unwrap();
        resolver
            .initialize_with(&praxis_policy_core::http_testing::granting(Arc::clone(
                &down,
            )))
            .await
            .expect("an unreachable IdP soft-fails");
        let boot_calls = down.call_count();

        for _ in 0..3 {
            let result = resolver
                .handle(&ec_payload(), &ext_with(&down), &mut PluginContext::new())
                .await;
            assert_eq!(
                result.violation.map(|v| v.code).as_deref(),
                Some("auth.jwks_unavailable")
            );
        }

        assert_eq!(
            down.call_count() - boot_calls,
            1,
            "one request-path attempt, single-shot, per floor window"
        );
    }

    #[tokio::test]
    async fn a_missing_transport_fails_initialization() {
        let resolver = JwtIdentityResolver::new(discovery_cfg(json!({}), true)).unwrap();
        let err = resolver
            .initialize_with(&praxis_policy_core::host::InitExtensions::new())
            .await
            .expect_err("no transport is a configuration fault");
        assert!(err.to_string().contains(DISCOVERY_ISSUER), "{err}");
    }

    #[tokio::test]
    async fn dropping_the_resolver_frees_the_issuer_and_stops_all_traffic() {
        let http = discovery_idp();
        let resolver = JwtIdentityResolver::new(discovery_cfg(json!({}), true)).unwrap();
        resolver
            .initialize_with(&praxis_policy_core::http_testing::granting(Arc::clone(
                &http,
            )))
            .await
            .unwrap();
        let issuer = Arc::downgrade(&resolver.trusted_issuers.read().unwrap()[0]);
        let calls = http.call_count();

        drop(resolver);
        tokio::task::yield_now().await;

        assert!(
            issuer.upgrade().is_none(),
            "nothing outlives the plugin instance"
        );
        assert_eq!(
            http.call_count(),
            calls,
            "nothing keeps fetching after the drop"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_cold_tokens_share_one_discovery() {
        let http = Arc::new(
            praxis_policy_core::http_testing::FakeTransport::new()
                .json(WELL_KNOWN_PATH, 200, &discovery_doc())
                .json(DISCOVERY_CERTS, 200, &ec_jwks())
                .with_latency(std::time::Duration::from_millis(100)),
        );
        // Never initialized, so every token arrives to an empty store.
        let resolver = Arc::new(JwtIdentityResolver::new(discovery_cfg(json!({}), true)).unwrap());

        let outcomes = futures::future::join_all(
            std::iter::repeat_with(|| {
                let resolver = Arc::clone(&resolver);
                let http = Arc::clone(&http);
                tokio::spawn(async move {
                    resolver
                        .handle(&ec_payload(), &ext_with(&http), &mut PluginContext::new())
                        .await
                        .violation
                        .map(|v| v.code)
                })
            })
            .take(100),
        )
        .await;

        let denied: Vec<_> = outcomes
            .into_iter()
            .map(|joined| joined.expect("no task panics"))
            .filter(Option::is_some)
            .collect();
        assert!(
            denied.is_empty(),
            "every waiter shares the leader's result: {denied:?}"
        );
        assert_eq!(
            http.call_count_for(WELL_KNOWN_PATH),
            1,
            "one discovery fetch for 100 concurrent cold tokens"
        );
        assert_eq!(
            http.call_count_for(DISCOVERY_CERTS),
            1,
            "one JWKS fetch for 100 concurrent cold tokens"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn invented_kids_are_bounded_by_the_floor() {
        let http = Arc::new(
            praxis_policy_core::http_testing::FakeTransport::new()
                .json(WELL_KNOWN_PATH, 200, &discovery_doc())
                .json(DISCOVERY_CERTS, 200, &ec_jwks())
                .with_latency(std::time::Duration::from_millis(50)),
        );
        let resolver = Arc::new(JwtIdentityResolver::new(discovery_cfg(json!({}), true)).unwrap());
        resolver
            .initialize_with(&praxis_policy_core::http_testing::granting(Arc::clone(
                &http,
            )))
            .await
            .unwrap();
        let before = http.call_count();

        let storm = |offset: usize| {
            futures::future::join_all((0..100).map(|i| {
                let resolver = Arc::clone(&resolver);
                let http = Arc::clone(&http);
                async move {
                    let token = ec_token(&format!("invented-{}", offset + i));
                    resolver
                        .handle(
                            &IdentityPayload::new(token, TokenSource::Bearer),
                            &ext_with(&http),
                            &mut PluginContext::new(),
                        )
                        .await
                        .violation
                        .map(|v| v.code)
                }
            }))
        };
        let denials = [storm(0).await, storm(100).await].concat();

        assert!(
            denials
                .iter()
                .all(|c| c.as_deref() == Some("auth.unknown_kid")),
            "{denials:?}"
        );
        assert_eq!(
            http.call_count_for(WELL_KNOWN_PATH),
            1,
            "the document is fresh, so the storm never re-reads it"
        );
        assert!(
            http.call_count() - before <= 1,
            "200 invented kids inside one floor window cost at most one JWKS fetch, got {}",
            http.call_count() - before
        );
    }

    fn discovery_cfg(discovery: Value, perform_http: bool) -> PluginConfig {
        let mut decoding_key = json!({ "kind": "oidc_discovery" });
        for (k, v) in discovery.as_object().unwrap() {
            decoding_key[k] = v.clone();
        }
        PluginConfig {
            name: "jwt".into(),
            capabilities: if perform_http {
                ["perform_http".to_owned()].into()
            } else {
                Default::default()
            },
            config: Some(json!({
                "trusted_issuers": [{
                    "issuer": DISCOVERY_ISSUER,
                    "audiences": ["test-aud"],
                    "decoding_key": decoding_key,
                }],
            })),
            ..Default::default()
        }
    }

    const DISCOVERY_ISSUER: &str = "https://idp.example/realms/a";
    const WELL_KNOWN_PATH: &str = "/.well-known/openid-configuration";
    const DISCOVERY_CERTS: &str = "/realms/a/certs";

    fn discovery_doc() -> String {
        json!({
            "issuer": DISCOVERY_ISSUER,
            "jwks_uri": format!("{DISCOVERY_ISSUER}/certs"),
            "id_token_signing_alg_values_supported": ["ES256"],
        })
        .to_string()
    }

    fn discovery_idp() -> Arc<praxis_policy_core::http_testing::FakeTransport> {
        Arc::new(
            praxis_policy_core::http_testing::FakeTransport::new()
                .json(WELL_KNOWN_PATH, 200, &discovery_doc())
                .json(DISCOVERY_CERTS, 200, &ec_jwks()),
        )
    }

    fn ext_with(http: &Arc<praxis_policy_core::http_testing::FakeTransport>) -> Extensions {
        let transport: Arc<dyn praxis_policy_core::http::HttpTransport> = http.clone();
        Extensions {
            http_transport: praxis_policy_core::host::HttpTransportSlot::installed(transport),
            ..Default::default()
        }
    }

    fn ec_signing_key() -> p256::ecdsa::SigningKey {
        p256::ecdsa::SigningKey::from_slice(&[0x42; 32]).expect("a valid P-256 scalar")
    }

    fn ec_jwks() -> String {
        let point = ec_signing_key().verifying_key().to_sec1_point(false);
        let bytes = point.as_bytes();
        json!({ "keys": [{
            "kty": "EC", "crv": "P-256", "use": "sig", "kid": "ec-1",
            "x": URL_SAFE_NO_PAD.encode(&bytes[1..33]),
            "y": URL_SAFE_NO_PAD.encode(&bytes[33..65]),
        }]})
        .to_string()
    }

    fn ec_token(kid: &str) -> String {
        use p256::pkcs8::EncodePrivateKey as _;
        let pem = ec_signing_key()
            .to_pkcs8_pem(p256::pkcs8::LineEnding::LF)
            .expect("PEM");
        let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::ES256);
        header.kid = Some(kid.to_owned());
        jsonwebtoken::encode(
            &header,
            &valid_claims(json!({ "iss": DISCOVERY_ISSUER })),
            &jsonwebtoken::EncodingKey::from_ec_pem(pem.as_bytes()).expect("EC key"),
        )
        .expect("signing a test token")
    }

    fn ec_payload() -> IdentityPayload {
        IdentityPayload::new(ec_token("ec-1"), TokenSource::Bearer)
    }
}
