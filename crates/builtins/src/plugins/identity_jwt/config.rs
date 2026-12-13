// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

// Typed configuration for `JwtIdentityResolver`. Deserializes from
// the plugin's `PluginConfig.config: Option<JsonValue>` field; the
// resolver's constructor reads this and builds the runtime state
// (DecodingKey instances, claim mapper selection).
//
// Serializable intermediate representations (`DecodingKeySource`)
// stand in for non-serializable runtime types (`DecodingKey`). The
// build step on each type turns the config representation into the
// runtime form.

use std::path::PathBuf;

use jsonwebtoken::{Algorithm, DecodingKey};
use praxis_policy_core::extensions::raw_credentials::{Credential, TokenRole};
use serde::{Deserialize, Serialize};

use praxis_policy_core::host::{HostServices, HttpRequestError};
use praxis_policy_core::http::{HttpRequest, HttpResponse, HttpTransportError};
use praxis_policy_core::http_retry::RetryPolicy;

use crate::plugins::identity_jwt::discovery::{OidcDiscoveryConfig, clip, redact_query};
use crate::plugins::identity_jwt::trusted_issuer::{KeyStore, RefreshGate, TrustedIssuer};
use praxis_policy_core::identity::mapping::ClaimMapConfig;

/// Top-level plugin config — what operators write under
/// `plugins[<name>].config:` in unified-config YAML.
///
/// Each instance resolves one credential and one role. Configure multiple
/// instances when a request carries separate user, client, or workload tokens.
///
/// Unknown keys are rejected. Every field here is optional or defaulted, so a
/// misspelling would otherwise deserialize to the default and take effect
/// silently: `claim_maps` would leave the resolver on the standard preset while
/// the operator believed their map was live.
///
/// The legacy `header` field remains accepted for existing configurations.
/// New configurations should use `credential`; setting both is an error.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JwtIdentityResolverConfig {
    /// One or more trusted issuers. At least one required.
    pub trusted_issuers: Vec<TrustedIssuerConfig>,

    /// Which identity slot this resolver fills. Determines:
    ///
    ///   * Which `TokenRole` key the raw token gets stashed under in
    ///     `RawCredentialsExtension.inbound_tokens`.
    ///   * Which `SecurityExtension` slot the mapped identity writes
    ///     into — `User` → `security.subject`, `Client` →
    ///     `security.client`, `Workload` → `security.caller_workload`.
    ///
    /// Default `User` keeps single-resolver deployments backwards-
    /// compatible. Custom roles aren't supported yet — the resolver
    /// errors at construction.
    #[serde(default = "default_role")]
    pub role: TokenRole,

    /// Where this resolver reads its token: a header, cookie, or query
    /// parameter. Header values may use the `Bearer` scheme.
    ///
    /// `None` uses the legacy `header` field when present, or the
    /// `Authorization` header otherwise.
    #[serde(default)]
    pub credential: Option<Credential>,

    /// Deprecated header name. Construction logs a migration warning; use
    /// `credential: { kind: header, name: ... }` for new configurations.
    /// Cannot be set alongside `credential`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub header: Option<String>,

    /// Which shipped preset to map claims with: `standard`, `keycloak`,
    /// `auth0` or `cognito`. Omitted resolves to `standard`, which reproduces
    /// the OIDC shape this plugin has always mapped. An unknown name fails at
    /// construction and lists the valid ones.
    ///
    /// Each preset's `description` in `src/presets/` records what it covers and
    /// what it deliberately omits, which matters: two of the three providers
    /// namespace or parameterize their roles claim per deployment, so no preset
    /// can carry it. Reach those with [`claim_map`].
    ///
    /// Mutually exclusive with [`claim_map`].
    ///
    /// [`claim_map`]: Self::claim_map
    #[serde(default)]
    pub claim_mapper: Option<String>,

    /// An inline claim map, for a shape no preset covers.
    ///
    /// Mutually exclusive with [`claim_mapper`]; setting both is a config error
    /// rather than a precedence rule.
    ///
    /// See [`ClaimMapConfig`] for the surface and its escaping rules.
    ///
    /// [`claim_mapper`]: Self::claim_mapper
    #[serde(default)]
    pub claim_map: Option<ClaimMapConfig>,

    /// Which claims stay visible to a policy, overriding what the map's declared
    /// paths imply.
    ///
    /// A sibling of [`claim_mapper`] and [`claim_map`] rather than part of either,
    /// so it applies whichever way the map was chosen. `include` accepts any claim
    /// name, registered ones included: `claims: {include: [iss]}` is what makes
    /// gating on the issuing `IdP` expressible, since the subject claims bag is
    /// the only route from a claim to a policy.
    ///
    /// Both lists take top-level claim names rather than paths, because the bag
    /// is keyed by name. A dotted entry is refused at load, and a claim whose own
    /// name holds a dot is written with `\.`. A `caller_workload` resolver has no
    /// claims bag, so the setting is inert there and says so at load.
    ///
    /// Read as a raw value so a malformed one names the field.
    ///
    /// [`claim_mapper`]: Self::claim_mapper
    /// [`claim_map`]: Self::claim_map
    #[serde(default)]
    pub claims: Option<serde_json::Value>,
}

fn default_role() -> TokenRole {
    TokenRole::User
}

/// Default JWKS refresh interval — 10 minutes. High enough that a
/// fleet of gateways isn't constantly hammering the `IdP`; low enough
/// that a routine key rotation propagates within a normal change
/// window. Operators with stricter or laxer needs override per
/// `JwksUrl` via the `refresh_secs` field.
/// Floor between JWKS refresh attempts for one issuer.
///
/// Thirty seconds bounds two things at once: how much load invented
/// `kid`s can drive at an `IdP`, and how long a transient boot failure
/// denies an issuer before the next verify retries.
pub(super) const fn default_min_refresh_interval_secs() -> u64 {
    30
}

pub(super) const fn default_refresh_secs() -> u64 {
    600
}

/// One issuer's config — issuer URL, audiences, decoding key
/// source, accepted algorithms.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustedIssuerConfig {
    /// Expected `iss` claim value.
    pub issuer: String,

    /// Expected audience(s). Tokens must carry at least one matching
    /// `aud` value. An empty list disables `aud` validation only when
    /// [`skip_audience_validation`](Self::skip_audience_validation) is
    /// set; omitting both is refused at load, the same class as an
    /// empty algorithm list.
    #[serde(default)]
    pub audiences: Vec<String>,

    /// Opt out of `aud` checking. Default is to require
    /// [`audiences`](Self::audiences). Setting this together with a
    /// non-empty audience list is refused: the two readings conflict.
    #[serde(default)]
    pub skip_audience_validation: bool,

    /// Algorithms accepted for signature verification (e.g.,
    /// `RS256`, `ES256`). At least one required, except for an
    /// [`OidcDiscovery`] source, where the provider's advertised algorithms
    /// apply and a non-empty list narrows them.
    ///
    /// [`OidcDiscovery`]: DecodingKeySource::OidcDiscovery
    #[serde(default)]
    pub algorithms: Vec<Algorithm>,

    /// Source of the decoding key. See [`DecodingKeySource`].
    pub decoding_key: DecodingKeySource,

    /// Clock-skew tolerance for `exp` / `nbf` validation, in
    /// seconds. `0` (default) means "use resolver default" — the
    /// constructor applies a sensible value (currently 60s).
    #[serde(default)]
    pub leeway_seconds: u64,

    /// Whether tokens from this issuer must be bound to the presenter's key
    /// with `DPoP` ([RFC 9449]). Off by default. See [`DpopConfig`].
    ///
    /// [RFC 9449]: https://datatracker.ietf.org/doc/html/rfc9449
    #[serde(default)]
    pub dpop: DpopConfig,
}

/// How an issuer's tokens are checked for a `DPoP` binding.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DpopMode {
    /// Bearer tokens only. A token presented with the `DPoP` scheme is denied,
    /// since its proof would go unchecked.
    #[default]
    Off,
    /// A token carrying `cnf.jkt` must come with a valid proof; a token without
    /// one is accepted as a bearer token. For a gradual rollout.
    Optional,
    /// Every token must carry `cnf.jkt` and come with a valid proof.
    Required,
}

/// `DPoP` settings for one trusted issuer.
///
/// A token the issuer bound to a key records the key's thumbprint in
/// `cnf.jkt`. The presenter then sends, with every request, a short proof JWT in
/// a `DPoP` header, signed with that key and naming the request's method and
/// URL, a timestamp, a unique id and a hash of the access token. A copied token
/// is useless without the key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DpopConfig {
    /// Whether proofs are checked, and whether an unbound token is accepted.
    #[serde(default)]
    pub mode: DpopMode,

    /// Signature algorithms accepted for the proof. Asymmetric only: a proof
    /// signed with a shared secret proves nothing about who holds it.
    #[serde(default = "default_dpop_algorithms")]
    pub algorithms: Vec<Algorithm>,

    /// How far a proof's `iat` may be from now, in seconds, in either
    /// direction. Also how long its `jti` is remembered for replay detection.
    #[serde(default = "default_dpop_iat_window_seconds")]
    pub iat_window_seconds: u64,

    /// The URL clients address, such as `https://api.example.com`, when PPE
    /// runs behind a proxy that changes the scheme, host or port. A proof's
    /// `htu` is compared against this plus the request path. Without it the
    /// URL is rebuilt from the request's scheme, host and path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_base_url: Option<String>,
}

impl Default for DpopConfig {
    fn default() -> Self {
        Self {
            mode: DpopMode::Off,
            algorithms: default_dpop_algorithms(),
            iat_window_seconds: default_dpop_iat_window_seconds(),
            external_base_url: None,
        }
    }
}

fn default_dpop_algorithms() -> Vec<Algorithm> {
    vec![Algorithm::ES256]
}

const fn default_dpop_iat_window_seconds() -> u64 {
    60
}

/// Upper bound on `iat_window_seconds`. A wider window keeps a captured proof
/// replayable for longer and its `jti` in memory for longer.
const MAX_DPOP_IAT_WINDOW_SECONDS: u64 = 300;

impl DpopConfig {
    /// Reject a configuration that would weaken or disable the check.
    ///
    /// # Errors
    ///
    /// A message naming the issuer and the offending setting.
    pub fn validate(&self, issuer: &str) -> Result<(), String> {
        if self.mode == DpopMode::Off {
            return Ok(());
        }
        if self.algorithms.is_empty() {
            return Err(format!(
                "trusted_issuer '{issuer}': dpop.algorithms must list at least one algorithm"
            ));
        }
        if let Some(alg) = self
            .algorithms
            .iter()
            .find(|a| !crate::plugins::identity_jwt::dpop::is_asymmetric(**a))
        {
            return Err(format!(
                "trusted_issuer '{issuer}': dpop.algorithms lists {alg:?}, a shared-secret \
                 algorithm; a DPoP proof must be signed with the presenter's private key"
            ));
        }
        if self.iat_window_seconds == 0 || self.iat_window_seconds > MAX_DPOP_IAT_WINDOW_SECONDS {
            return Err(format!(
                "trusted_issuer '{issuer}': dpop.iat_window_seconds must be between 1 and \
                 {MAX_DPOP_IAT_WINDOW_SECONDS}"
            ));
        }
        if let Some(base) = &self.external_base_url {
            // The same normalization the request URL goes through, so a base
            // that loads is one a proof's `htu` can match.
            let well_formed = !base.contains(['?', '#'])
                && crate::plugins::identity_jwt::dpop::normalize_htu(base).is_some();
            if !well_formed {
                return Err(format!(
                    "trusted_issuer '{issuer}': dpop.external_base_url must be an absolute \
                     http(s) URL without a query or fragment, got '{base}'"
                ));
            }
        }
        Ok(())
    }
}

/// Where the JWT signing key material comes from. Serializable
/// intermediate; the resolver builds a runtime `DecodingKey` from
/// it at construction time.
#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DecodingKeySource {
    /// Inline PEM-encoded public key (RSA / EC). Useful for tests
    /// and dev configs; production deployments usually prefer
    /// `pem_file` so keys don't appear in checked-in configs.
    Pem {
        /// The PEM-encoded key.
        pem: String,
    },

    /// Path to a PEM file. Read at construction time. Path is
    /// resolved relative to the host's working directory unless
    /// absolute.
    PemFile {
        /// Path to a PEM file on disk.
        path: PathBuf,
    },

    /// Inline JWK (JSON Web Key) — full JWK structure as JSON.
    ///
    /// Verifies tokens whose header carries no `kid`. When the JWK declares a
    /// `kid`, tokens naming that `kid` verify too; any other `kid` is refused
    /// as `auth.unknown_kid`.
    Jwk {
        /// The key as an inline JWK.
        jwk: serde_json::Value,
    },

    /// OIDC JWKS endpoint — the standard way to wire to a real `IdP`
    /// (Keycloak / Auth0 / Cognito / Okta / Authentik …). Fetched
    /// at plugin `initialize_with()` and re-fetched from the verify
    /// path once the key set goes `refresh_secs` stale, so `IdP` key
    /// rolls don't require a gateway restart. Each fetched
    /// signature-use key is indexed by its `kid` so the verify path
    /// can select the right one per token (overlapping rotation
    /// windows work).
    ///
    /// **`insecure_http`** defaults to `false` — `build_async`
    /// rejects `http://` URLs, and that rejection is
    /// [`Fatal`](KeySourceError::Fatal), so a plaintext URL stops the
    /// gateway from starting rather than leaving it running with no
    /// keys. With JWKS over plaintext, anyone on the network path can
    /// swap the key material and forge JWTs the gateway accepts. Set to
    /// `true` only for `http://localhost` docker-compose development;
    /// production must always use https.
    ///
    /// **`refresh_secs`** is how stale the key set may get before a
    /// verify refreshes it proactively. Default 600 (10 minutes) — high
    /// enough that a fleet of gateways doesn't hammer the `IdP`, low
    /// enough that a routine key roll propagates within the same
    /// business hour. A failed refresh keeps the previous `KeyStore`, so
    /// verification continues to work as long as one of the
    /// previously-fetched keys matches the inbound token's `kid`.
    ///
    /// Refresh happens on the verify path, not on a timer. A timer needs
    /// a background task, and a background task binds to whichever
    /// runtime spawned it — for a host that initializes on a short-lived
    /// runtime, that task is cancelled before it ever ticks. Refreshing
    /// from a request needs no runtime of its own, and recovers on the
    /// first token that needs the new key rather than at the next tick.
    ///
    /// **`min_refresh_interval_secs`** is the floor between attempts,
    /// default 30. An unknown `kid` triggers a refresh and is reachable
    /// with an unauthenticated request, so without a floor a stream of
    /// invented `kid`s would be an amplification attack pointed at your
    /// own `IdP`. It is deliberately separate from `refresh_secs`:
    /// reusing that as the floor would make a four-second `IdP` blip at
    /// boot cost ten minutes of denial.
    JwksUrl {
        /// The JWKS endpoint.
        url: String,
        #[serde(default)]
        /// Permits plaintext HTTP, for local development only.
        insecure_http: bool,
        #[serde(default = "default_refresh_secs")]
        /// How stale the key set may get before a verify refreshes it.
        refresh_secs: u64,
        #[serde(default = "default_min_refresh_interval_secs")]
        /// Floor between refresh attempts for this issuer.
        min_refresh_interval_secs: u64,
    },

    /// [OpenID Connect Discovery 1.0]: the issuer's provider configuration
    /// document names its JWKS and the algorithms it signs with, so only the
    /// issuer URL needs configuring. See [`OidcDiscoveryConfig`].
    ///
    /// Refreshes on the verify path like `jwks_url`, re-reading the document
    /// once it is `refresh_secs` old, so a moved JWKS or a changed algorithm
    /// set is picked up without a restart.
    ///
    /// [OpenID Connect Discovery 1.0]: https://openid.net/specs/openid-connect-discovery-1_0.html
    OidcDiscovery(OidcDiscoveryConfig),

    /// Symmetric HMAC secret (HS256 / HS384 / HS512 only). Not
    /// recommended for production; signature verifiers need the
    /// same secret, which makes key distribution painful.
    Secret {
        /// The shared secret, for HMAC algorithms.
        secret: String,
    },
}

// `Debug` is manual because `Pem`, `Jwk`, and `Secret` hold key material and
// the derived form prints it verbatim. Anything that carries this enum inherits
// that leak, so it is elided here rather than at each holder. A path or URL is
// a locator rather than a key, so those stay: they are what makes a log line
// about the wrong key source actionable.
impl std::fmt::Debug for DecodingKeySource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Pem { .. } => f.debug_struct("Pem").field("pem", &"<redacted>").finish(),
            Self::PemFile { path } => f.debug_struct("PemFile").field("path", path).finish(),
            Self::Jwk { .. } => f.debug_struct("Jwk").field("jwk", &"<redacted>").finish(),
            Self::JwksUrl {
                url,
                insecure_http,
                refresh_secs,
                min_refresh_interval_secs,
            } => f
                .debug_struct("JwksUrl")
                .field("url", &redact_query(url))
                .field("insecure_http", insecure_http)
                .field("refresh_secs", refresh_secs)
                .field("min_refresh_interval_secs", min_refresh_interval_secs)
                .finish(),
            Self::OidcDiscovery(discovery) => {
                f.debug_tuple("OidcDiscovery").field(discovery).finish()
            },
            Self::Secret { .. } => f
                .debug_struct("Secret")
                .field("secret", &"<redacted>")
                .finish(),
        }
    }
}

impl DecodingKeySource {
    /// Whether this source needs network I/O to resolve. Used by
    /// `JwtIdentityResolver` to decide between eager (sync) build at
    /// `new()` and deferred (async) build at `Plugin::initialize()`.
    pub fn needs_async(&self) -> bool {
        matches!(self, Self::JwksUrl { .. } | Self::OidcDiscovery(_))
    }

    /// How long this source's keys stay fresh before a verify should
    /// re-fetch them. `Some(_)` for `JwksUrl` and `OidcDiscovery` (the
    /// refreshable variants), `None` for inline sources whose key material is
    /// static for the resolver's lifetime — and `None` is also what
    /// tells the verify path not to attempt a refresh at all.
    pub fn refresh_interval(&self) -> Option<std::time::Duration> {
        match self {
            Self::JwksUrl { refresh_secs, .. }
            | Self::OidcDiscovery(OidcDiscoveryConfig { refresh_secs, .. }) => {
                Some(std::time::Duration::from_secs(*refresh_secs))
            },
            _ => None,
        }
    }

    /// Floor between refresh attempts, for sources that can refresh.
    pub fn min_refresh_interval(&self) -> std::time::Duration {
        match self {
            Self::JwksUrl {
                min_refresh_interval_secs,
                ..
            }
            | Self::OidcDiscovery(OidcDiscoveryConfig {
                min_refresh_interval_secs,
                ..
            }) => std::time::Duration::from_secs(*min_refresh_interval_secs),
            _ => std::time::Duration::MAX,
        }
    }

    /// Synchronously turn the source into a [`KeyStore`]. Works for
    /// inline / on-disk sources; **errors for `JwksUrl`** — use
    /// [`build_async`] for those. Returns a string error so callers
    /// can wrap into `PluginError::Config` with context.
    ///
    /// Inline sources have no JWKS context, so the resulting store
    /// has a single `fallback` entry usable for any token whose
    /// header omits `kid`. An inline JWK that declares its own `kid`
    /// also serves tokens carrying that `kid`. Any other `kid`
    /// resolves to `auth.unknown_kid` at verify time.
    ///
    /// [`build_async`]: Self::build_async
    /// # Errors
    ///
    /// Returns a message when the key material does not parse, when a PEM file
    /// cannot be read, when a shared secret is rejected (for example, if it
    /// is empty), when the source is `jwks_url`, which needs [`build_async`],
    /// or when it is `oidc_discovery`, which the resolver resolves.
    ///
    /// [`build_async`]: Self::build_async
    pub fn build(&self) -> Result<KeyStore, String> {
        let (key, kid) = match self {
            Self::Pem { pem } => (build_from_pem_bytes(pem.as_bytes(), "inline PEM")?, None),
            Self::PemFile { path } => {
                let bytes = std::fs::read(path).map_err(|e| {
                    format!("decoding-key file '{}' unreadable: {e}", path.display())
                })?;
                let key = build_from_pem_bytes(&bytes, &format!("file '{}'", path.display()))?;
                (key, None)
            },
            Self::Jwk { jwk } => build_from_jwk_value(jwk)?,
            Self::JwksUrl { url, .. } => {
                return Err(format!(
                    "JwksUrl source '{url}' requires async resolution — call build_async()"
                ));
            },
            Self::OidcDiscovery(_) => return Err(OIDC_DISCOVERY_NEEDS_ISSUER.to_owned()),
            Self::Secret { secret } => {
                let key = DecodingKey::from_secret(secret.as_bytes())
                    .map_err(|e| format!("shared secret not usable: {e}"))?;
                (key, None)
            },
        };
        check_key(&key)?;
        let store = KeyStore::single_fallback(key);
        Ok(match kid {
            Some(kid) => store.with_fallback_kid(kid),
            None => store,
        })
    }

    /// Asynchronously resolve the source into a [`KeyStore`] —
    /// handles every variant except `OidcDiscovery`: `jwks_url` does an
    /// async HTTP GET against the `IdP`'s JWKS endpoint and indexes
    /// every signature-use key by its `kid`.
    ///
    /// An `oidc_discovery` source is refused with a [`Fatal`] error,
    /// because its document must be checked against the trusted issuer it
    /// belongs to, which this enum does not know. Callers resolving a
    /// discovery issuer go through [`JwtIdentityResolver`], which drives the
    /// document and key set together; the standalone async builder remains
    /// the path for a `jwks_url` issuer resolved outside the resolver.
    ///
    /// Called from `JwtIdentityResolver::initialize_with()` so the
    /// host's `PolicyEngine` can drive multiple resolvers' JWKS fetches
    /// concurrently via `futures::join_all`, and again from the verify
    /// path when a rotation makes the held keys stale.
    ///
    /// `budget` bounds the fetch, and which one to pass follows from
    /// what is waiting: [`Startup`] at boot, [`RequestPath`] when a
    /// request is blocked on the answer. A timed-out fetch is
    /// [`Recoverable`], so the caller can soft-fail on it.
    ///
    /// [`Startup`]: JwksFetchBudget::Startup
    /// [`RequestPath`]: JwksFetchBudget::RequestPath
    /// [`JwtIdentityResolver`]: crate::plugins::identity_jwt::resolver::JwtIdentityResolver
    ///
    /// # Errors
    ///
    /// [`Fatal`] when the URL is one the config forbids, when no transport
    /// is installed, when the plugin lacks `perform_http`, or when the
    /// source is `oidc_discovery` — none of which
    /// a later attempt resolves. [`Recoverable`] when the endpoint is
    /// unreachable, answers with a non-success status, or returns a document
    /// with no usable signature key.
    ///
    /// [`Fatal`]: KeySourceError::Fatal
    /// [`Recoverable`]: KeySourceError::Recoverable
    pub async fn build_async(
        &self,
        svc: &dyn HostServices,
        budget: JwksFetchBudget,
    ) -> Result<KeyStore, KeySourceError> {
        match self.fetch_async(svc, budget, None).await? {
            JwksFetch::Fetched { keys, .. } => Ok(keys),
            // Unconditional request, so there was no validator for the
            // peer to match against and `304` is not an answer to
            // anything we asked. Recoverable rather than fatal: it is a
            // misbehaving endpoint, not a misconfigured deployment.
            JwksFetch::NotModified => Err(KeySourceError::Recoverable(
                "JWKS endpoint answered 304 to a request carrying no \
                 If-None-Match; there is nothing it could be unmodified from"
                    .to_owned(),
            )),
        }
    }

    /// Resolve the source, optionally as a conditional request.
    ///
    /// `if_none_match` is the validator of the document the caller
    /// already holds. Sending it turns an unchanged JWKS into a `304`
    /// with no body, which is what makes refreshing on a request path
    /// affordable: the common refresh — keys stale, `IdP` has not
    /// rotated — costs a round trip instead of a document parse.
    ///
    /// `None` requests unconditionally, which is what a boot fetch does
    /// since it holds nothing to compare against.
    ///
    /// # Errors
    ///
    /// [`Fatal`] when the URL is one the config forbids, when no transport
    /// is installed, when the plugin lacks `perform_http`, or when the source
    /// is `oidc_discovery`, which needs the issuer it belongs to — none of
    /// which a later attempt resolves. [`Recoverable`] when the endpoint is
    /// unreachable, answers with an unusable status, or returns a document
    /// with no usable signature key.
    ///
    /// [`Fatal`]: KeySourceError::Fatal
    /// [`Recoverable`]: KeySourceError::Recoverable
    pub async fn fetch_async(
        &self,
        svc: &dyn HostServices,
        budget: JwksFetchBudget,
        if_none_match: Option<&str>,
    ) -> Result<JwksFetch, KeySourceError> {
        match self {
            Self::JwksUrl {
                url, insecure_http, ..
            } => {
                fetch_jwks(
                    url,
                    *insecure_http,
                    false,
                    svc,
                    budget.bounds(),
                    if_none_match,
                )
                .await
            },
            // The document's `issuer` is checked against the trusted issuer's,
            // which this enum does not know; the resolver drives this source.
            Self::OidcDiscovery(_) => Err(KeySourceError::Fatal(
                OIDC_DISCOVERY_NEEDS_ISSUER.to_owned(),
            )),
            // Non-network variants delegate to the sync path; they
            // don't await anything, so the cost is zero vs. a direct
            // sync call. Every way they fail is a key that does not
            // parse or a file that cannot be read, which no retry fixes.
            // No validator either: an inline key has no document behind
            // it to revalidate.
            other => other
                .build()
                .map(|keys| JwksFetch::Fetched { keys, etag: None })
                .map_err(KeySourceError::Fatal),
        }
    }
}

/// Why an `oidc_discovery` source cannot be resolved on its own.
const OIDC_DISCOVERY_NEEDS_ISSUER: &str = "an oidc_discovery source is resolved by the JWT \
                                           identity resolver, which checks the discovery \
                                           document against the trusted issuer";

/// Fetch a JWKS document and index its signature keys by `kid`.
///
/// Shared by `jwks_url` and by the JWKS hop of `oidc_discovery`.
/// `drop_symmetric` skips `oct` keys, for a discovered issuer whose keys must
/// come from a public key set: a shared secret published there would let
/// anyone who read it mint tokens.
pub(super) async fn fetch_jwks(
    url: &str,
    insecure_http: bool,
    drop_symmetric: bool,
    svc: &dyn HostServices,
    bounds: FetchBounds,
    if_none_match: Option<&str>,
) -> Result<JwksFetch, KeySourceError> {
    // Reject http:// by default. Fetching JWKS over plaintext lets anyone on
    // the network path swap the signing keys and forge JWTs the gateway
    // accepts.
    //
    // Fatal, and decided without touching the network: the URL either
    // satisfies the config or it does not, and an `IdP` that genuinely serves
    // plaintext is reached by setting `insecure_http`, not by retrying.
    require_https("JWKS URL", url, insecure_http).map_err(KeySourceError::Fatal)?;

    // Messages below name the URL, so they carry the redacted one: a query
    // can hold a credential, and these errors reach the logs.
    let logged_url = redact_query(url);

    // A ceiling reqwest never gave us. The document is a few kilobytes;
    // anything approaching this is a hostile or broken endpoint, and
    // buffering it would be the whole point of the limit.
    let resp = conditional_get("JWKS", url, svc, bounds, JWKS_MAX_BYTES, if_none_match).await?;

    // Before the 2xx check, not after: `304` sits outside the 2xx range, so
    // the reflexive `!is_success()` below would turn every successful
    // revalidation into a fetch failure — and for this plugin that failure
    // is fail-closed.
    if resp.is_not_modified() {
        return Ok(JwksFetch::NotModified);
    }

    if !resp.is_success() {
        return Err(KeySourceError::Recoverable(format!(
            "JWKS GET {logged_url} returned non-2xx: {}",
            resp.status
        )));
    }

    // Read before the body is consumed below.
    let etag = resp.etag().map(ToOwned::to_owned);

    // An `IdP` mid-rotation can transiently serve a document we cannot read,
    // so a body we cannot parse is the `IdP` being unhelpful now rather than
    // a settled fault.
    let body = std::str::from_utf8(&resp.body).map_err(|e| {
        KeySourceError::Recoverable(format!("JWKS GET {logged_url} body is not UTF-8: {e}"))
    })?;

    // The serde message is not echoed: an "invalid type" or "unknown variant"
    // error quotes the offending value, which is body content.
    let jwks: jsonwebtoken::jwk::JwkSet = serde_json::from_str(body).map_err(|e| {
        KeySourceError::Recoverable(format!(
            "JWKS {logged_url} body is not a JWKSet ({:?} error at line {}, column {})",
            e.classify(),
            e.line(),
            e.column()
        ))
    })?;

    // Iterate every signature-use key (or every key, if none declared
    // `use: sig`) and index by `kid`. A `kid` is optional on a JWK —
    // RFC 7517 Section 4.5 — but PPE requires one, since the store is
    // indexed by it and a token without a `kid` selects only a
    // fallback the JWKS path never installs. That is a PPE limitation,
    // not a JWKS requirement: entries missing a `kid` are dropped and
    // counted, though the count reaches the error string only when no
    // usable key remains at all — including when the provider
    // publishes a sole signing key without one. If NO usable keys
    // remain, treat that as a config error.
    let mut entries: Vec<(String, DecodingKey)> = Vec::new();
    let mut skipped_no_kid: usize = 0;
    let mut skipped_symmetric: usize = 0;
    // Only the first few are named, each clipped: a `kid` is body content,
    // and a hostile document can carry thousands of long ones.
    let mut skipped_unusable: Vec<String> = Vec::new();
    let mut unusable: usize = 0;
    for k in &jwks.keys {
        // Filter to sig-use when the IdP labels it; if no key declares
        // `use`, accept everything (some older IdPs publish JWKS without the
        // field).
        let use_field = k.common.public_key_use.as_ref();
        if use_field
            .map(|u| *u != jsonwebtoken::jwk::PublicKeyUse::Signature)
            .unwrap_or(false)
        {
            continue;
        }
        if drop_symmetric
            && matches!(
                k.algorithm,
                jsonwebtoken::jwk::AlgorithmParameters::OctetKey(_)
            )
        {
            skipped_symmetric += 1;
            continue;
        }
        let kid = match k.common.key_id.as_deref() {
            Some(kid) if !kid.is_empty() => kid.to_owned(),
            _ => {
                skipped_no_kid += 1;
                continue;
            },
        };
        match DecodingKey::from_jwk(k)
            .map_err(|e| e.to_string())
            .and_then(|key| check_key(&key).map(|()| key))
        {
            Ok(key) => entries.push((kid, key)),
            Err(e) => {
                unusable += 1;
                if skipped_unusable.len() < MAX_NAMED_UNUSABLE_KEYS {
                    skipped_unusable.push(format!("{}: {}", clip(&kid), clip(&e)));
                }
            },
        }
    }
    if entries.is_empty() {
        // Recoverable, though it reads like a config fault: an `IdP`
        // mid-rotation can briefly publish a document we cannot index, and
        // that fixes itself.
        return Err(KeySourceError::Recoverable(format!(
            "JWKS at {logged_url} contained no usable signature keys \
             (skipped {skipped_no_kid} entries with no kid and \
             {skipped_symmetric} symmetric entries; \
             {unusable} entries failed to parse: [{}{}])",
            skipped_unusable.join(", "),
            if unusable > skipped_unusable.len() {
                format!(", and {} more", unusable - skipped_unusable.len())
            } else {
                String::new()
            },
        )));
    }
    Ok(JwksFetch::Fetched {
        keys: KeyStore::from_jwks_entries(entries),
        etag,
    })
}

/// `GET` a trust document, conditional on `if_none_match` when given.
///
/// `what` names the document in error messages. The status is the caller's
/// to interpret.
///
/// Bounds travel on the request rather than on a client we own: PPE performs
/// no HTTP itself, so the host's transport does the work and only the caller
/// knows what this particular call can afford. Without them a slow or
/// half-open endpoint hangs `initialize()` indefinitely.
///
/// # Errors
///
/// [`Fatal`] when no transport is installed or the plugin lacks
/// `perform_http`. [`Recoverable`] when the transport ran and the call
/// failed, including a body over `max_response_bytes`.
///
/// [`Fatal`]: KeySourceError::Fatal
/// [`Recoverable`]: KeySourceError::Recoverable
pub(super) async fn conditional_get(
    what: &str,
    url: &str,
    svc: &dyn HostServices,
    bounds: FetchBounds,
    max_response_bytes: usize,
    if_none_match: Option<&str>,
) -> Result<HttpResponse, KeySourceError> {
    // Messages below name the URL, so they carry the redacted one: a query
    // can hold a credential, and these errors reach the logs.
    let logged_url = redact_query(url);
    let req = HttpRequest::get(url)
        .timeout(bounds.timeout)
        .connect_timeout(JWKS_CONNECT_TIMEOUT)
        .max_response_bytes(max_response_bytes);

    // An unusable validator is dropped rather than failing the fetch. The
    // worst that costs is a full document, whereas refusing to refresh over a
    // header the peer itself gave us would be the more expensive mistake.
    let req = match if_none_match {
        None => req,
        Some(validator) => match req.clone().header("if-none-match", validator) {
            Ok(conditional) => conditional,
            Err(e) => {
                tracing::debug!(
                    url = %logged_url,
                    error = %e,
                    "dropping an unusable ETag; refetching in full"
                );
                req
            },
        },
    };

    let resp = svc.http_request(req, bounds.retry).await.map_err(|e| {
        // Host diagnostics can quote full URLs or extracted query credentials.
        let reason = match &e {
            HttpRequestError::Unavailable(error) => error.to_string(),
            HttpRequestError::Transport(error)
            | HttpRequestError::TransportWithAttempts { error, .. } => match error {
                HttpTransportError::Connect(_) => "connection failed".to_owned(),
                HttpTransportError::Io(_) => "transport error".to_owned(),
                HttpTransportError::InvalidRequest(_) => "malformed request".to_owned(),
                HttpTransportError::Rejected(_) => "request refused by the host".to_owned(),
                HttpTransportError::Timeout | HttpTransportError::ResponseTooLarge { .. } => {
                    error.to_string()
                },
                _ => "transport failed".to_owned(),
            },
        };
        let msg = format!("{what} GET {logged_url} failed: {reason}");
        match e {
            // No transport wired, or `perform_http` not granted. The call
            // never left the process and never will until someone changes
            // config or host wiring, so this must not look like an `IdP`
            // that might come back.
            HttpRequestError::Unavailable(_) => KeySourceError::Fatal(msg),
            // The transport ran and the call failed.
            HttpRequestError::Transport(_) | HttpRequestError::TransportWithAttempts { .. } => {
                KeySourceError::Recoverable(msg)
            },
        }
    })?;

    // The ceiling is the transport's to enforce, but a host transport that
    // ignores it must not hand an unbounded document to the parser.
    if resp.body.len() > max_response_bytes {
        return Err(KeySourceError::Recoverable(format!(
            "{what} GET {logged_url} returned {} bytes, over the {max_response_bytes}-byte ceiling",
            resp.body.len()
        )));
    }
    Ok(resp)
}

/// Ceiling on a JWKS response body.
///
/// A JWKS document runs to single-digit kilobytes even for an `IdP`
/// mid-rotation with several overlapping keys. `256 KiB` is far above any
/// legitimate set and far below what would trouble the process, so a
/// hostile or broken endpoint streaming without end is refused rather
/// than buffered. `reqwest` applied no limit here at all.
const JWKS_MAX_BYTES: usize = 256 * 1024;

/// How many unusable JWKS entries an error message names. The rest are
/// counted.
const MAX_NAMED_UNUSABLE_KEYS: usize = 16;

/// Overall request timeout on the JWKS HTTP GET (includes connect +
/// TLS + response body). 5s is a forgiving upper bound for a healthy
/// `IdP`; anything slower than that is operationally indistinguishable
/// from "JWKS is down."
const JWKS_FETCH_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// TCP-connect timeout for the JWKS HTTP GET. Separate from the
/// overall timeout so a hostile JWKS endpoint that accepts the
/// connection and then stalls on the response still fails fast.
const JWKS_CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);

/// Overall request timeout for a JWKS fetch a request is waiting on.
///
/// Tighter than [`JWKS_FETCH_TIMEOUT`] because the thing waiting is
/// different. At startup a slow `IdP` delays a boot, which is visible in
/// a deploy and recovers by itself. On the verify path it *is* the
/// request's latency, paid by a caller who asked to authenticate, not to
/// wait on an `IdP` handshake.
const JWKS_REQUEST_FETCH_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);

/// How much wall clock a JWKS fetch may spend, and how hard it may retry.
///
/// Not a tuning preference: the two callers have genuinely different
/// things waiting on them, so they get different bounds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JwksFetchBudget {
    /// The boot fetch. Three attempts at five seconds each, with no
    /// ceiling on the loop, because nothing is waiting on it except
    /// startup and a failure here soft-fails anyway.
    Startup,

    /// A refresh driven by a request already in flight. One attempt at
    /// two seconds, so the worst case a request can inherit is that one
    /// number.
    ///
    /// Retrying within the call is deliberately not done. The retry loop
    /// that matters here is the next request: a refresh that fails leaves
    /// the previous keys in place, and the following verify tries again
    /// once the `min_refresh_interval_secs` floor has passed. Retrying
    /// in-call would multiply one request's latency to buy a retry that
    /// arrives anyway.
    ///
    /// [`RetryPolicy::with_total_budget`] alone would not achieve this.
    /// It stops the loop *starting* another attempt; it never shortens
    /// the attempt already running, so the per-attempt timeout is what
    /// actually bounds a single fetch.
    RequestPath,
}

impl JwksFetchBudget {
    /// The overall deadline for one attempt.
    const fn timeout(self) -> std::time::Duration {
        match self {
            Self::Startup => JWKS_FETCH_TIMEOUT,
            Self::RequestPath => JWKS_REQUEST_FETCH_TIMEOUT,
        }
    }

    /// How the fetch retries.
    ///
    /// A JWKS fetch is a `GET` with no side effect, so it is safe to
    /// repeat — including after a timeout, where a non-idempotent call
    /// would have to stop and treat the outcome as unknown.
    const fn retry(self) -> RetryPolicy {
        match self {
            Self::Startup => RetryPolicy::idempotent(),
            Self::RequestPath => RetryPolicy::idempotent()
                .with_max_attempts(1)
                .with_total_budget(JWKS_REQUEST_FETCH_TIMEOUT),
        }
    }

    /// The bounds for a `jwks_url` fetch.
    pub(super) const fn bounds(self) -> FetchBounds {
        FetchBounds {
            timeout: self.timeout(),
            retry: self.retry(),
        }
    }

    /// The bounds for each of the two fetches an `oidc_discovery` refresh
    /// makes, the document and then its JWKS.
    ///
    /// At startup the retry loop, the attempt in flight included, is capped
    /// at [`STARTUP_HOP_BUDGET`], so both fetches together fit inside a
    /// host's initialization deadline (Praxis allows 30 seconds by default)
    /// even against a stalled `IdP`. On the request path one attempt each,
    /// as for `jwks_url`.
    pub(super) const fn hop_bounds(self) -> FetchBounds {
        match self {
            Self::Startup => FetchBounds {
                timeout: JWKS_FETCH_TIMEOUT,
                retry: RetryPolicy::idempotent().with_total_budget(STARTUP_HOP_BUDGET),
            },
            Self::RequestPath => self.bounds(),
        }
    }
}

/// How long one boot fetch of an `oidc_discovery` issuer may take, retries
/// included, so the document plus its JWKS take at most ten seconds.
const STARTUP_HOP_BUDGET: std::time::Duration = std::time::Duration::from_secs(5);

/// The deadline and retry policy for one trust-document fetch.
#[derive(Debug, Clone, Copy)]
pub(super) struct FetchBounds {
    timeout: std::time::Duration,
    retry: RetryPolicy,
}

/// PEM helper used by both `Pem` and `PemFile`. Tries RSA, then EC, then
/// `EdDSA` except under `jwt-openssl-fips`, which has no Ed25519.
fn build_from_pem_bytes(bytes: &[u8], origin: &str) -> Result<DecodingKey, String> {
    let key = DecodingKey::from_rsa_pem(bytes).or_else(|_| DecodingKey::from_ec_pem(bytes));
    #[cfg(not(feature = "jwt-openssl-fips"))]
    let key = key.or_else(|_| DecodingKey::from_ed_pem(bytes));
    key.map_err(|e| format!("{origin} PEM key failed to parse: {e}"))
}

/// Refuse a key the selected backend will not verify with.
#[allow(
    clippy::unnecessary_wraps,
    reason = "only jwt-openssl-fips refuses keys at load"
)]
fn check_key(key: &DecodingKey) -> Result<(), String> {
    #[cfg(feature = "jwt-openssl-fips")]
    crate::plugins::identity_jwt::openssl_fips::check_key(key)?;
    let _ = key;
    Ok(())
}

/// The key an inline JWK describes, and the `kid` it declares for itself.
///
/// An empty `kid` is treated as absent, as the JWKS path treats it: no token
/// should select a key by naming the empty string.
fn build_from_jwk_value(jwk: &serde_json::Value) -> Result<(DecodingKey, Option<String>), String> {
    let parsed: jsonwebtoken::jwk::Jwk =
        serde_json::from_value(jwk.clone()).map_err(|e| format!("JWK is not well-formed: {e}"))?;
    let key = DecodingKey::from_jwk(&parsed).map_err(|e| format!("JWK not usable: {e}"))?;
    let kid = parsed.common.key_id.filter(|kid| !kid.is_empty());
    Ok((key, kid))
}

/// What a JWKS fetch came back with.
///
/// The `304` case is the reason this is not just a `KeyStore`. A
/// conditional refresh against an `IdP` that has not rotated returns no
/// document at all, and that is a success — the keys already held are
/// confirmed current. Collapsing it into an error would make the cheap,
/// common refresh look like a failed one.
#[derive(Debug)]
pub enum JwksFetch {
    /// The peer sent a document.
    Fetched {
        /// Keys indexed by `kid`.
        keys: KeyStore,
        /// The document's `ETag`, when the peer sent one. Feed it back
        /// as `If-None-Match` to make the next refresh a round trip.
        etag: Option<String>,
    },
    /// The peer answered `304`: what the caller holds is current.
    NotModified,
}

/// Why resolving a key source failed.
///
/// The split is not "our fault vs. theirs" but **whether waiting can fix
/// it**, because that is what decides whether booting anyway is safe.
///
/// [`Fatal`] is settled before any request leaves the process and stays
/// settled until a human edits something: a `jwks_url` the config
/// forbids, a host that wired no transport, a `perform_http` that was
/// never granted. Soft-failing one of these boots a gateway that denies
/// every token from the issuer for the life of the process, and the
/// `auth.jwks_unavailable` it denies with sends the operator to an `IdP`
/// that was never contacted.
///
/// [`Recoverable`] is the `IdP` being unreachable or unhelpful right
/// now. That is what the soft-fail design exists for: the gateway boots,
/// and the first verify that needs a key tries again.
///
/// [`Fatal`]: KeySourceError::Fatal
/// [`Recoverable`]: KeySourceError::Recoverable
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeySourceError {
    /// A misconfiguration or missing host wiring. No retry resolves it.
    Fatal(String),
    /// The fetch ran and did not yield usable keys. A later one may.
    Recoverable(String),
}

impl KeySourceError {
    /// Whether initialization must fail rather than soft-fail.
    #[must_use]
    pub fn is_fatal(&self) -> bool {
        matches!(self, Self::Fatal(_))
    }

    /// Prefix the message, keeping the variant.
    ///
    /// The variant is the part callers act on, so it has to survive
    /// having context added — the reason this is not `map_err` onto a
    /// `String` the way it used to be.
    #[must_use]
    fn context(self, prefix: &str) -> Self {
        match self {
            Self::Fatal(m) => Self::Fatal(format!("{prefix}: {m}")),
            Self::Recoverable(m) => Self::Recoverable(format!("{prefix}: {m}")),
        }
    }
}

impl std::fmt::Display for KeySourceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Fatal(m) | Self::Recoverable(m) => write!(f, "{m}"),
        }
    }
}

impl std::error::Error for KeySourceError {}

impl TrustedIssuerConfig {
    /// Validate shape (non-empty issuer, at least one algorithm,
    /// audiences configured or explicitly skipped)
    /// without resolving the key. Used at construction time as a
    /// fast-fail gate so misshapen YAML is rejected before any
    /// network I/O is attempted.
    /// # Errors
    ///
    /// Returns a message when `issuer` is empty, `algorithms` is empty for a
    /// source other than `oidc_discovery`, audience checking is neither
    /// configured nor explicitly skipped, or an `oidc_discovery` source fails
    /// [`OidcDiscoveryConfig::validate`]. An issuer with no accepted
    /// algorithm can verify nothing; an issuer with no audiences and no skip
    /// flag accepts a token minted for any app.
    pub fn validate(&self) -> Result<(), String> {
        if self.issuer.trim().is_empty() {
            return Err("trusted_issuer.issuer must be non-empty".into());
        }
        let discovery = match &self.decoding_key {
            DecodingKeySource::OidcDiscovery(discovery) => Some(discovery),
            _ => None,
        };
        if self.algorithms.is_empty() && discovery.is_none() {
            return Err(format!(
                "trusted_issuer '{}' must list at least one algorithm",
                self.issuer
            ));
        }
        if !self.skip_audience_validation && self.audiences.is_empty() {
            return Err(format!(
                "trusted_issuer '{}' must list at least one audience \
                 (or set skip_audience_validation: true)",
                self.issuer
            ));
        }
        if self.skip_audience_validation && !self.audiences.is_empty() {
            return Err(format!(
                "trusted_issuer '{}' sets skip_audience_validation together \
                 with audiences; pick one",
                self.issuer
            ));
        }
        if let Some(discovery) = discovery {
            discovery.validate(&self.issuer, &self.algorithms)?;
        }
        #[cfg(feature = "jwt-openssl-fips")]
        self.validate_fips()?;
        self.dpop.validate(&self.issuer)
    }

    /// Refuse algorithms and key kinds outside the FIPS profile. `DPoP`
    /// algorithms are checked even when `DPoP` is off, so enabling it later
    /// cannot bring in an unapproved default.
    #[cfg(feature = "jwt-openssl-fips")]
    fn validate_fips(&self) -> Result<(), String> {
        use crate::plugins::identity_jwt::openssl_fips::check_algorithms;
        if matches!(self.decoding_key, DecodingKeySource::Secret { .. }) {
            return Err(format!(
                "trusted_issuer '{}': decoding_key kind `secret` (HMAC) is not supported with \
                 jwt-openssl-fips",
                self.issuer
            ));
        }
        check_algorithms(&self.issuer, "algorithms", &self.algorithms)?;
        check_algorithms(&self.issuer, "dpop.algorithms", &self.dpop.algorithms)
    }

    /// The algorithms to probe at load for this issuer: the configured list
    /// or, for a discovery issuer that takes its algorithms from the
    /// provider's document, every algorithm the document can select
    /// (`selectable`, the backend's supported set).
    ///
    /// Present for `jwt-openssl-fips`, which probes at load, and for tests,
    /// which pin the selection without the backend.
    #[cfg(any(feature = "jwt-openssl-fips", test))]
    pub(super) fn probed_algorithms<'a>(&'a self, selectable: &'a [Algorithm]) -> &'a [Algorithm] {
        if self.algorithms.is_empty()
            && matches!(self.decoding_key, DecodingKeySource::OidcDiscovery(_))
        {
            selectable
        } else {
            &self.algorithms
        }
    }

    /// Synchronously build a runtime `TrustedIssuer`. Works for
    /// inline / on-disk `decoding_key` sources; **errors when
    /// `decoding_key.kind == jwks_url`** — use [`build_async`] for
    /// those.
    ///
    /// [`build_async`]: Self::build_async
    /// # Errors
    ///
    /// Returns a message when [`Self::validate`] rejects the shape, or when the
    /// decoding key cannot be built. A `jwks_url` source needs
    /// [`build_async`] instead.
    ///
    /// [`build_async`]: Self::build_async
    pub fn build(self) -> Result<TrustedIssuer, String> {
        self.validate()?;
        let keys = self.decoding_key.build().map_err(|e| {
            format!(
                "trusted_issuer '{}' decoding_key build failed: {e}",
                self.issuer
            )
        })?;
        Ok(self.into_trusted_issuer(keys))
    }

    /// Asynchronously build a `TrustedIssuer`, handling every
    /// `decoding_key` variant except `OidcDiscovery`, which it refuses
    /// with a fatal error: the discovery document has to be checked
    /// against the issuer this config belongs to, which only
    /// [`JwtIdentityResolver`]'s initialization does. Called from
    /// `JwtIdentityResolver::initialize_with()` for sources that
    /// deferred resolution past construction, `jwks_url` among them.
    ///
    /// [`JwtIdentityResolver`]: crate::plugins::identity_jwt::resolver::JwtIdentityResolver
    ///
    /// # Errors
    ///
    /// [`Fatal`] when [`Self::validate`] rejects the shape, since a
    /// misshapen issuer verifies nothing no matter how often it is retried.
    /// Otherwise whatever [`DecodingKeySource::build_async`] classified it as.
    ///
    /// [`Fatal`]: KeySourceError::Fatal
    pub async fn build_async(
        self,
        svc: &dyn HostServices,
        budget: JwksFetchBudget,
    ) -> Result<TrustedIssuer, KeySourceError> {
        self.validate().map_err(KeySourceError::Fatal)?;
        // Unconditional: a boot fetch holds no document to revalidate
        // against. The validator it comes back with is kept, so the
        // *first* refresh after boot can already be conditional.
        let fetched = self
            .decoding_key
            .fetch_async(svc, budget, None)
            .await
            .map_err(|e| e.context(&format!("trusted_issuer '{}'", self.issuer)))?;
        let (keys, etag) = match fetched {
            JwksFetch::Fetched { keys, etag } => (keys, etag),
            JwksFetch::NotModified => {
                return Err(KeySourceError::Recoverable(format!(
                    "trusted_issuer '{}': JWKS endpoint answered 304 to a \
                     request carrying no If-None-Match",
                    self.issuer
                )));
            },
        };
        let issuer = self.into_trusted_issuer(keys);
        issuer.refresh.set_etag(etag);
        Ok(issuer)
    }

    /// The runtime issuer for this config, holding `keys`, with a fresh
    /// refresh gate. Validation is the caller's.
    pub(super) fn into_trusted_issuer(self, keys: KeyStore) -> TrustedIssuer {
        TrustedIssuer {
            issuer: self.issuer,
            audiences: self.audiences,
            skip_audience_validation: self.skip_audience_validation,
            keys: std::sync::Arc::new(std::sync::RwLock::new(keys)),
            algorithms: self.algorithms,
            leeway_seconds: self.leeway_seconds,
            dpop: self.dpop,
            source: self.decoding_key,
            refresh: RefreshGate::default(),
        }
    }
}

/// Reject `http://` URLs for endpoints that carry trust-establishing
/// material. `https://` is always allowed; `http://` is allowed only
/// when `insecure_http` is `true`. Anything else (missing scheme,
/// data URLs, ...) returns Ok and lets the underlying parser surface
/// its own error. `what` names the URL in the message.
pub(super) fn require_https(what: &str, url: &str, insecure_http: bool) -> Result<(), String> {
    let lowered = url.trim_start().to_ascii_lowercase();
    if lowered.starts_with("https://") {
        return Ok(());
    }
    if lowered.starts_with("http://") {
        if insecure_http {
            return Ok(());
        }
        // The URL is redacted because these messages reach the logs, and a
        // query can carry a credential an operator or an `IdP` put there.
        return Err(format!(
            "{what} must use https:// (got '{}'). Set `insecure_http: true` \
             to allow plaintext for localhost/dev only — never production.",
            redact_query(url)
        ));
    }
    Ok(())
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
    use praxis_policy_core::http_testing::{FakeTransport, granting};
    use serde_json::json;
    use std::sync::Arc;

    #[test]
    fn jwks_https_accepted() {
        require_https("JWKS URL", "https://idp.example/realms/x/jwks", false).unwrap();
    }

    #[test]
    fn jwks_http_rejected_by_default() {
        let err = require_https("JWKS URL", "http://localhost:8081/jwks", false).unwrap_err();
        assert!(err.contains("https"), "{}", err);
        assert!(err.contains("insecure_http"), "{}", err);
    }

    #[test]
    fn jwks_http_with_explicit_opt_in_allowed() {
        require_https("JWKS URL", "http://localhost:8081/jwks", true).unwrap();
    }

    #[tokio::test]
    async fn jwks_http_url_rejected_at_build_async() {
        let src = DecodingKeySource::JwksUrl {
            url: "http://idp.example/jwks".into(),
            insecure_http: false,
            refresh_secs: 3600,
            min_refresh_interval_secs: 30,
        };
        // The scheme guard runs before any request is issued, so the
        // transport is never asked for anything — asserting that is the
        // point: a plaintext JWKS URL must not reach the network at all.
        let http = Arc::new(FakeTransport::new());
        match src
            .build_async(&granting(Arc::clone(&http)), JwksFetchBudget::Startup)
            .await
        {
            // Fatal, not recoverable: retrying a URL the config forbids
            // gets the same answer forever, so a deployment must not boot
            // on it and deny every token from the issuer instead.
            Err(e) => {
                assert!(e.is_fatal(), "a forbidden scheme is not recoverable: {e}");
                assert!(e.to_string().contains("https"), "{e}");
            },
            Ok(_) => panic!("http:// JWKS URL must not build by default"),
        }
        assert_eq!(
            http.call_count(),
            0,
            "a rejected scheme must not produce a request"
        );
    }

    #[test]
    fn decoding_key_source_secret_builds() {
        let src = DecodingKeySource::Secret {
            secret: "test-secret".into(),
        };
        src.build().unwrap();
    }

    #[test]
    fn decoding_key_source_rejects_empty_secret() {
        let source = DecodingKeySource::Secret {
            secret: String::new(),
        };
        assert!(matches!(
            source.build(),
            Err(message) if message.starts_with("shared secret not usable:")
        ));
    }

    #[test]
    fn decoding_key_source_pem_rejects_garbage() {
        // `DecodingKey` doesn't implement Debug (it carries key
        // material), so `expect_err` won't compile here — match
        // the Err arm directly instead.
        let src = DecodingKeySource::Pem {
            pem: "not actually pem".into(),
        };
        match src.build() {
            Err(msg) => assert!(msg.contains("failed to parse")),
            Ok(_) => panic!("garbage PEM should have failed"),
        }
    }

    #[test]
    fn config_deserializes_from_json() {
        // The shape operators write in unified-config YAML, just
        // serialized as JSON for the test.
        let raw = json!({
            "trusted_issuers": [{
                "issuer": "https://idp.example.com",
                "audiences": ["my-api"],
                "algorithms": ["HS256"],
                "decoding_key": {
                    "kind": "secret",
                    "secret": "test-secret",
                },
                "leeway_seconds": 30,
            }],
            "claim_mapper": "standard",
        });
        let cfg: JwtIdentityResolverConfig = serde_json::from_value(raw).unwrap();
        assert_eq!(cfg.trusted_issuers.len(), 1);
        assert_eq!(cfg.trusted_issuers[0].issuer, "https://idp.example.com");
        assert_eq!(cfg.claim_mapper.as_deref(), Some("standard"));
    }

    #[test]
    fn credential_block_alone_deserializes() {
        let raw = json!({
            "trusted_issuers": [minimal_issuer()],
            "credential": { "kind": "cookie", "name": "__Host-jwt" },
        });
        let cfg: JwtIdentityResolverConfig = serde_json::from_value(raw).unwrap();
        assert_eq!(
            cfg.credential,
            Some(Credential::Cookie {
                name: "__Host-jwt".into()
            })
        );
    }

    #[test]
    fn credential_omitted_leaves_selection_to_resolver() {
        let raw = json!({ "trusted_issuers": [minimal_issuer()] });
        let cfg: JwtIdentityResolverConfig = serde_json::from_value(raw).unwrap();
        assert_eq!(
            cfg.credential, None,
            "deserialization leaves it unspecified"
        );
    }

    #[test]
    fn misspelled_key_is_rejected() {
        let raw = json!({
            "trusted_issuers": [minimal_issuer()],
            "credentials": { "kind": "header", "name": "Authorization" },
        });
        let err = serde_json::from_value::<JwtIdentityResolverConfig>(raw).unwrap_err();
        assert!(
            err.to_string().contains("credentials"),
            "error should name the unknown field: {err}"
        );
    }

    #[test]
    fn legacy_header_field_deserializes() {
        let raw = json!({
            "trusted_issuers": [minimal_issuer()],
            "header": "X-User-Token",
        });
        let cfg: JwtIdentityResolverConfig = serde_json::from_value(raw).unwrap();
        assert_eq!(cfg.header.as_deref(), Some("X-User-Token"));
        assert_eq!(cfg.credential, None);
    }

    #[test]
    fn config_round_trips_through_serialize_deserialize() {
        let raw = json!({
            "trusted_issuers": [minimal_issuer()],
            "credential": { "kind": "query_param", "name": "access_token" },
        });
        let cfg: JwtIdentityResolverConfig = serde_json::from_value(raw).unwrap();
        let serialized = serde_json::to_value(&cfg).unwrap();
        let round_tripped: JwtIdentityResolverConfig = serde_json::from_value(serialized).unwrap();
        assert_eq!(round_tripped.credential, cfg.credential);
    }

    #[test]
    fn credential_header_kind_deserializes() {
        let raw = json!({
            "trusted_issuers": [minimal_issuer()],
            "credential": { "kind": "header", "name": "Authorization" },
        });
        let cfg: JwtIdentityResolverConfig = serde_json::from_value(raw).unwrap();
        assert_eq!(
            cfg.credential,
            Some(Credential::Header {
                name: "Authorization".into()
            })
        );
    }

    // ---- JWKS documents the IdP might actually serve -----------------------
    //
    // The e2e tests all serve a well-formed JWKS with a valid `kid`, so every
    // rejection path was dark. These are the ones that decide whether a
    // misconfigured or hostile endpoint fails loudly at startup or leaves the
    // resolver holding no usable key, and the message has to say which it was.

    /// The rejection message, having first asserted the rejection is
    /// [`KeySourceError::Recoverable`].
    ///
    /// Every caller below feeds a bad answer from a reachable endpoint,
    /// which is the `IdP` being unhelpful now rather than a settled
    /// fault. Classifying one of them `Fatal` would refuse to boot the
    /// gateway over an `IdP` hiccup, so the classification is checked
    /// here rather than left to whichever test remembers to.
    async fn jwks_err(body: &str, status: u16) -> String {
        let http = Arc::new(FakeTransport::new().json("/jwks", status, body));
        let src = DecodingKeySource::JwksUrl {
            url: "https://idp.example/jwks".into(),
            insecure_http: false,
            refresh_secs: 3600,
            min_refresh_interval_secs: 30,
        };
        match src
            .build_async(&granting(Arc::clone(&http)), JwksFetchBudget::Startup)
            .await
        {
            Ok(_) => panic!("this JWKS document must be rejected"),
            Err(e @ KeySourceError::Fatal(_)) => {
                panic!("a reachable endpoint answering badly is recoverable, got fatal: {e}")
            },
            Err(e) => e.to_string(),
        }
    }

    /// One well-formed RSA signature key. Built as a `Value` so the tests below
    /// can vary a single field structurally; a string replace on serialized JSON
    /// is too easy to get silently wrong, and a replace that misses turns a
    /// rejection test into a no-op that still passes.
    fn rsa_jwk() -> serde_json::Value {
        json!({
            "kty": "RSA", "use": "sig", "alg": "RS256", "kid": "k1",
            "n": "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw",
            "e": "AQAB",
        })
    }

    fn jwks_of(keys: Vec<serde_json::Value>) -> String {
        json!({ "keys": keys }).to_string()
    }

    #[tokio::test]
    async fn a_well_formed_jwks_is_accepted() {
        // Positive control: without it, every negative test below could be
        // passing for the wrong reason.
        let http = Arc::new(FakeTransport::new().json("/jwks", 200, &jwks_of(vec![rsa_jwk()])));
        let src = DecodingKeySource::JwksUrl {
            url: "https://idp.example/jwks".into(),
            insecure_http: false,
            refresh_secs: 3600,
            min_refresh_interval_secs: 30,
        };
        assert!(
            src.build_async(&granting(Arc::clone(&http)), JwksFetchBudget::Startup)
                .await
                .is_ok(),
            "a valid JWKS must build"
        );

        // The bounds are the caller's to choose, and a regression that
        // dropped them would be invisible against a healthy endpoint.
        let req = http.last_request().expect("one request was issued");
        assert_eq!(req.timeout, JWKS_FETCH_TIMEOUT);
        assert_eq!(req.connect_timeout, Some(JWKS_CONNECT_TIMEOUT));
        assert_eq!(req.max_response_bytes, JWKS_MAX_BYTES);
    }

    #[tokio::test]
    async fn a_non_2xx_jwks_response_is_rejected() {
        let e = jwks_err(r#"{"keys":[]}"#, 500).await;
        assert!(e.contains("non-2xx"), "{e}");
    }

    #[tokio::test]
    async fn transport_errors_keep_categories_without_query_credentials() {
        let url = "https://idp.example/jwks?sig=QUERY-CREDENTIAL-MARKER";
        let cases = [
            (
                HttpTransportError::Connect(format!("request to {url}")),
                "connection failed",
            ),
            (
                HttpTransportError::Io("QUERY-CREDENTIAL-MARKER".to_owned()),
                "transport error",
            ),
            (
                HttpTransportError::InvalidRequest(format!("url '{url}'")),
                "malformed request",
            ),
            (
                HttpTransportError::Rejected(format!("denied {url}")),
                "request refused by the host",
            ),
            (HttpTransportError::Timeout, "request timed out"),
            (
                HttpTransportError::ResponseTooLarge {
                    actual: 16,
                    limit: 8,
                },
                "8-byte ceiling (saw at least 16 bytes)",
            ),
        ];
        for (failure, category) in cases {
            let http = Arc::new(FakeTransport::new().fail("/jwks", failure));
            let source = DecodingKeySource::JwksUrl {
                url: url.to_owned(),
                insecure_http: false,
                refresh_secs: 600,
                min_refresh_interval_secs: 30,
            };
            let error = source
                .build_async(&granting(Arc::clone(&http)), JwksFetchBudget::RequestPath)
                .await
                .expect_err("the transport failed");

            assert!(
                matches!(error, KeySourceError::Recoverable(_)),
                "transport failures remain recoverable: {error}"
            );

            let display = error.to_string();
            assert!(
                display.contains(category),
                "the category remains actionable: {display}"
            );
            assert!(
                display.contains("https://idp.example/jwks?[REDACTED]"),
                "the endpoint remains identifiable: {display}"
            );
            assert!(
                !display.contains("QUERY-CREDENTIAL-MARKER"),
                "Display leaked a credential: {display}"
            );
            assert!(
                !format!("{error:?}").contains("QUERY-CREDENTIAL-MARKER"),
                "Debug must redact the same credential"
            );
            assert_eq!(
                http.last_request().expect("one fetch").url,
                url,
                "the transport receives the original URL"
            );
        }
    }

    #[tokio::test]
    async fn a_jwks_body_that_is_not_a_jwkset_is_rejected() {
        let e = jwks_err("not json at all", 200).await;
        assert!(e.contains("not a JWKSet"), "{e}");
    }

    /// An empty key set is the case most likely to slip past: the document
    /// parses, the fetch succeeds, and the resolver would hold nothing.
    #[tokio::test]
    async fn an_empty_jwks_is_rejected_rather_than_accepted_empty() {
        let e = jwks_err(r#"{"keys":[]}"#, 200).await;
        assert!(e.contains("no usable signature keys"), "{e}");
    }

    /// Encryption keys are filtered out, so a JWKS carrying only `use: enc`
    /// leaves nothing to verify with. The count in the message is what tells an
    /// operator the keys were present but skipped.
    #[tokio::test]
    async fn a_jwks_with_only_encryption_keys_is_rejected() {
        let mut k = rsa_jwk();
        k["use"] = json!("enc");
        let e = jwks_err(&jwks_of(vec![k]), 200).await;
        assert!(e.contains("no usable signature keys"), "{e}");
    }

    /// OIDC requires a `kid`. An entry without one is dropped, and the tally has
    /// to appear in the error or the operator cannot tell this case from an
    /// empty document.
    #[tokio::test]
    async fn a_key_with_no_kid_is_skipped_and_counted() {
        let mut k = rsa_jwk();
        k.as_object_mut().unwrap().remove("kid");
        let e = jwks_err(&jwks_of(vec![k]), 200).await;
        assert!(
            e.contains("skipped 1 entries with no kid"),
            "the message must count the dropped entries: {e}"
        );
    }

    /// A key that has a `kid` but unusable material is reported by `kid`, which
    /// is the only handle an operator has to find it in their `IdP`.
    #[tokio::test]
    async fn an_unusable_key_is_reported_by_its_kid() {
        let mut k = rsa_jwk();
        k["kid"] = json!("broken-key");
        k["n"] = json!("!!!not-base64!!!");
        let e = jwks_err(&jwks_of(vec![k]), 200).await;
        assert!(
            e.contains("broken-key"),
            "the message must name the offending kid: {e}"
        );
    }

    #[tokio::test]
    async fn a_jwks_over_the_ceiling_is_refused_even_when_the_transport_ignores_it() {
        let mut big = json!({ "keys": [rsa_jwk()] });
        big["padding"] = json!("p".repeat(JWKS_MAX_BYTES));

        let e = jwks_err(&big.to_string(), 200).await;

        assert!(e.contains("ceiling"), "the refusal names the ceiling: {e}");
        assert!(e.contains(&JWKS_MAX_BYTES.to_string()), "and its size: {e}");
    }

    // ---- the other key sources --------------------------------------------

    /// `JwksUrl` cannot be resolved synchronously, and the error says which call
    /// to use instead. Anything else would be a confusing failure at startup.
    #[test]
    fn a_jwks_url_rejects_the_synchronous_build_and_points_at_build_async() {
        let src = DecodingKeySource::JwksUrl {
            url: "https://idp.example/jwks".into(),
            insecure_http: false,
            refresh_secs: 3600,
            min_refresh_interval_secs: 30,
        };
        let Err(e) = src.build() else {
            panic!("JwksUrl must not resolve synchronously")
        };
        assert!(e.contains("build_async()"), "{e}");
    }

    #[test]
    fn an_unreadable_pem_file_names_the_path() {
        let src = DecodingKeySource::PemFile {
            path: std::path::PathBuf::from("/nonexistent/ppe-test/key.pem"),
        };
        let Err(e) = src.build() else {
            panic!("a missing file must not build")
        };
        assert!(e.contains("unreadable"), "{e}");
        assert!(e.contains("key.pem"), "the message must name the file: {e}");
    }

    #[test]
    fn a_malformed_jwk_value_is_rejected() {
        let src = DecodingKeySource::Jwk {
            jwk: json!({ "kty": "RSA", "n": "!!!", "e": "AQAB" }),
        };
        assert!(src.build().is_err(), "a malformed JWK must not build");
    }

    #[test]
    fn an_inline_jwk_serves_its_own_kid_and_tokens_without_one() {
        let store = DecodingKeySource::Jwk { jwk: rsa_jwk() }.build().unwrap();

        assert!(
            store.select(Some("k1")).is_some(),
            "a token naming the JWK's own kid must select it"
        );
        assert!(
            store.select(None).is_some(),
            "a token without a kid keeps selecting the inline key"
        );
        assert!(
            store.select(Some("k2")).is_none(),
            "any other kid must miss rather than fall back"
        );
        assert_eq!(store.len(), 1, "one inline key is still one key");
    }

    #[test]
    fn an_inline_jwk_without_a_usable_kid_serves_only_tokens_without_one() {
        let mut without = rsa_jwk();
        without.as_object_mut().unwrap().remove("kid");
        let mut empty = rsa_jwk();
        empty["kid"] = json!("");

        for jwk in [without, empty] {
            let store = DecodingKeySource::Jwk { jwk }.build().unwrap();
            assert!(
                store.select(None).is_some(),
                "a token without a kid selects the inline key"
            );
            assert!(
                store.select(Some("k1")).is_none(),
                "a key that names no kid serves no kid"
            );
            assert!(
                store.select(Some("")).is_none(),
                "an empty kid names no key"
            );
        }
    }

    /// Only `JwksUrl` refreshes. A non-zero interval on any other source would
    /// start a refresh loop with nothing to re-fetch.
    #[test]
    fn only_a_jwks_url_declares_a_refresh_interval() {
        let jwks = DecodingKeySource::JwksUrl {
            url: "https://idp.example/jwks".into(),
            insecure_http: false,
            refresh_secs: 900,
            min_refresh_interval_secs: 30,
        };
        assert_eq!(
            jwks.refresh_interval(),
            Some(std::time::Duration::from_secs(900))
        );
        for src in [
            DecodingKeySource::Secret { secret: "s".into() },
            DecodingKeySource::Pem { pem: "x".into() },
            DecodingKeySource::Jwk { jwk: json!({}) },
        ] {
            assert!(
                src.refresh_interval().is_none(),
                "{src:?} must not declare a refresh interval"
            );
        }
    }

    /// An issuer with no `issuer` string cannot be matched against a token's
    /// `iss`, so it is refused at config time rather than never matching.
    #[test]
    fn an_empty_issuer_is_rejected() {
        let cfg = TrustedIssuerConfig {
            issuer: String::new(),
            audiences: vec!["a".to_owned()],
            skip_audience_validation: false,
            algorithms: vec![Algorithm::HS256],
            decoding_key: DecodingKeySource::Secret { secret: "s".into() },
            leeway_seconds: 0,
            dpop: DpopConfig::default(),
        };
        let Err(e) = cfg.validate() else {
            panic!("an empty issuer must not validate")
        };
        assert!(e.contains("issuer"), "{e}");
    }

    /// Omitted and explicitly empty `audiences` are the same fault when skip
    /// is off: the issuer would accept a token minted for any app.
    #[test]
    fn omitted_and_empty_audiences_share_the_same_load_error() {
        let omitted = issuer_for_audience_checks(Vec::new(), false);
        let explicit = issuer_for_audience_checks(vec![], false);
        let omitted_err = omitted.validate().expect_err("omitted audiences must fail");
        let explicit_err = explicit.validate().expect_err("empty audiences must fail");
        assert!(
            omitted_err.contains("at least one audience"),
            "{omitted_err}"
        );
        assert_eq!(
            omitted_err, explicit_err,
            "omitted and `audiences: []` must not produce different messages"
        );
    }

    #[test]
    fn skip_with_a_list_is_still_a_conflict() {
        let err = issuer_for_audience_checks(vec!["app".into()], true)
            .validate()
            .expect_err("skip plus a list must fail");
        assert!(err.contains("skip_audience_validation"), "{err}");
        assert!(err.contains("pick one"), "{err}");
    }

    /// A discovery issuer with no configured algorithms takes them from its
    /// document, so at load every algorithm the document can select is
    /// probed; a configured list can only narrow the document, so probing
    /// it is enough.
    #[test]
    fn a_discovery_issuer_with_no_algorithms_probes_the_selectable_set() {
        let discovery = TrustedIssuerConfig {
            issuer: "https://idp.example".into(),
            audiences: vec!["api".into()],
            skip_audience_validation: false,
            algorithms: Vec::new(),
            decoding_key: DecodingKeySource::OidcDiscovery(OidcDiscoveryConfig::default()),
            leeway_seconds: 0,
            dpop: DpopConfig::default(),
        };
        let selectable = [Algorithm::RS256, Algorithm::ES256];
        assert_eq!(
            discovery.probed_algorithms(&selectable),
            selectable,
            "an empty configured list probes everything the document can select"
        );
        let narrowed = TrustedIssuerConfig {
            algorithms: vec![Algorithm::RS256],
            ..discovery.clone()
        };
        assert_eq!(
            narrowed.probed_algorithms(&selectable),
            &[Algorithm::RS256],
            "a configured list probes only itself"
        );
        let inline = TrustedIssuerConfig {
            algorithms: vec![Algorithm::ES256],
            decoding_key: DecodingKeySource::Secret { secret: "s".into() },
            ..discovery
        };
        assert_eq!(
            inline.probed_algorithms(&selectable),
            &[Algorithm::ES256],
            "a non-discovery issuer probes its configured list"
        );
    }

    // -----------------------------------------------------------------------------
    // Test Utilities
    // -----------------------------------------------------------------------------

    fn minimal_issuer() -> serde_json::Value {
        json!({
            "issuer": "https://idp.example.com",
            "audiences": ["my-api"],
            "algorithms": ["HS256"],
            "decoding_key": {
                "kind": "secret",
                "secret": "test-secret",
            },
        })
    }

    fn issuer_for_audience_checks(audiences: Vec<String>, skip: bool) -> TrustedIssuerConfig {
        TrustedIssuerConfig {
            issuer: "https://idp.example".into(),
            audiences,
            skip_audience_validation: skip,
            algorithms: vec![Algorithm::HS256],
            decoding_key: DecodingKeySource::Secret { secret: "s".into() },
            leeway_seconds: 0,
            dpop: DpopConfig::default(),
        }
    }
}
