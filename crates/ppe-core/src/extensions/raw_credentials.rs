// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

// `RawCredentialsExtension` — Layer 3 of the three-layer credential
// storage model.
// Carries the *raw* token material — bearer JWTs, opaque session
// strings, SPIFFE-JWT-SVIDs, UCAN tokens, transaction tokens — that
// IdentityResolve and TokenDelegate handlers need to do their jobs.
//
// # Why this is its own extension
//
// `SubjectExtension` / `ClientExtension` / `WorkloadIdentity` carry
// *validated* identity — claims already extracted, signature already
// checked, scopes already enumerated. Most plugins want that and
// nothing more. A small set of plugins (identity resolvers, token
// exchangers, forwarding proxies) genuinely need the raw material to
// re-attach it to outbound calls or hand it to an introspection
// endpoint. Separating raw from validated lets us gate the raw layer
// behind narrowly-scoped capabilities (`read_inbound_credentials`,
// `read_delegated_tokens`) so a buggy or malicious plugin without
// those caps can't get at credential strings.
//
// # Serialization safety
//
// `RawInboundToken.token` and `RawDelegatedToken.token` are
// `#[serde(skip)]`. Any normal serialization of an `Extensions` —
// debug dumps, audit logs, trace snapshots, hot-reload bundles —
// produces JSON / YAML where the token field is absent. A deserialize
// then yields a struct with `Zeroizing::new(String::new())` as the
// token, which is explicitly safe (empty bearer authenticates
// nowhere) but a deliberate foot-gun: a plugin that deserializes an
// extension snapshot and expects to find a working token will fail
// loudly, not silently leak credentials by accident.
//
// # Where the process boundary actually is
//
// The `#[serde(skip)]` guard is a guard on *these types*, not a
// guarantee about the host process. It means no generic path that
// serializes an `Extensions` — the `extensions` wire channel to an
// out-of-process host, audit dumps, trace snapshots, hot-reload
// bundles — can carry token bytes. That much is absolute: a plugin
// reading `extensions.raw_credentials` out-of-process sees structure
// and metadata with empty token strings.
//
// It is **not** true that raw material never leaves the host process.
// A host may read the in-memory `Zeroizing` field directly and put
// the plaintext on a purpose-built side channel. An out-of-process host
// bridge does exactly that: it builds a dedicated `credential` DTO carrying
// the token as a plain string, so an identity resolver or token delegator can
// run in a separate worker process. The reversal is deliberate — without it
// those two handler kinds cannot work out-of-process at all — and it
// is narrow by construction, not by policy: the DTO is a distinct
// type with a hand-written redacting `Debug`, and it is the only
// serialize site anywhere that emits token bytes.
//
// ## What gates the crossing
//
// Raw material may cross a process boundary only when all of these
// hold. They are conditions on the host's dispatch path, not
// properties of this module:
//
// - **The plugin declared the matching capability** —
//   `read_inbound_credentials` for inbound tokens,
//   `read_delegated_tokens` for delegated ones. The two are
//   independently scoped; neither unlocks the other.
// - **The hook is one of the two that model a raw token** —
//   `identity.resolve` (`IdentityPayload.raw_token`) and
//   `token.delegate` (`DelegationPayload.bearer_token`). Every other
//   hook gets nothing, even for a plugin holding both capabilities.
// - **Fail closed on both sides of the gate.** No declared capability
//   means no DTO and no token bytes — silently, not as an error.
//   A declared capability that cannot be honored (no extension, no
//   matching token, an empty or whitespace-only token) is an error
//   rather than a no-token dispatch, because a resolver handed an
//   empty bearer may read it as "no authentication required".
//
// ## Residual exposure
//
// The gate decides *which plugin* receives a token. It does not
// constrain what happens after: once the plaintext is resident in a
// worker process, every transitively-installed dependency in that
// worker's environment can read it. That is a materially larger and
// less audited trust boundary than this process, and neither the
// capability gate nor the transport closes it — sending raw
// credentials out-of-process means accepting that dependency tree
// into the credential trust boundary.
//
// The mitigations are real but modest, and should not be read as
// closing that gap. The transport is a private pipe inherited only by
// the child (no listening socket, so no other local process can read
// it), the DTO redacts in `Debug`, and the capability gate narrows the
// blast radius to plugins that asked. None of that helps once a
// malicious or compromised dependency shares the worker's address
// space. Keeping the audit story simple is a reason to prefer
// in-process handlers, not an invariant the framework enforces.
//
// # Memory hygiene
//
// `Zeroizing<String>` wipes the underlying bytes when the struct is
// dropped. The protection is real but not absolute — bytes can still
// leak via String::clone, format!, or temporaries created on the way
// to the wrapper. Treat tokens as best-effort cleared, not
// guaranteed.

use std::collections::HashMap;
use std::fmt;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

/// Internal framework authority to add entries to
/// `raw_credentials.delegated_tokens`.
///
/// Honored only for a handler registered through
/// `PolicyEngine::annotate_route`, and granted to the APL route handler only
/// for a route half with `delegate(...)` steps. Naming it in a plugin's
/// configuration grants nothing. Any other plugin that returns a delegated
/// token key not already present has its extension changes rejected.
#[doc(hidden)]
pub const CAP_FRAMEWORK_WRITE_DELEGATED_TOKENS: &str = "__framework_write_delegated_tokens";

/// The request location from which an identity plugin read a credential.
/// Consumers can use it to preserve or report the credential's origin.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Credential {
    /// An HTTP header, e.g. `Authorization: Bearer <jwt>`.
    Header {
        /// The header name.
        name: String,
    },
    /// A cookie carried in the `Cookie` request header.
    Cookie {
        /// The cookie name.
        name: String,
    },
    /// A URL query parameter.
    QueryParam {
        /// The query parameter name.
        name: String,
    },
}

impl fmt::Display for Credential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Header { name } => write!(f, "header '{name}'"),
            Self::Cookie { name } => write!(f, "cookie '{name}'"),
            Self::QueryParam { name } => write!(f, "query_param '{name}'"),
        }
    }
}

/// Which principal a raw inbound token represents. Lookups in
/// `RawCredentialsExtension.inbound_tokens` are by this key.
///
/// `Custom(String)` is the escape hatch for host-defined roles —
/// `HashMap` equality is by value, so callers must construct the same
/// `Custom("foo".into())` for both insert and lookup.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TokenRole {
    /// The user / subject token (e.g. `id_token`, `X-User-Token`).
    User,
    /// The OAuth client / gateway-access token (e.g. `Authorization:
    /// Bearer ...` from a session JWT).
    Client,
    /// A JWT-SVID presented by the *calling* workload, when SPIFFE
    /// attestation is JWT-based instead of mTLS-based. Maps to
    /// `SecurityExtension.caller_workload`.
    ///
    /// Named for the caller specifically: the gateway's own workload
    /// identity (`this_workload`) is a different principal and never
    /// appears here, because this map holds *inbound* credentials and
    /// the gateway's own credential does not arrive on the wire.
    ///
    /// `alias = "workload"` keeps configs written before the rename
    /// working.
    #[serde(rename = "caller_workload", alias = "workload")]
    CallerWorkload,
    /// Host-defined role.
    #[serde(untagged)]
    Custom(String),
}

/// The wire-format family of a raw token. Lets handlers pick the
/// right validation path without parsing the token first.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TokenKind {
    /// Standard JWT — three base64url segments joined by dots.
    Jwt,
    /// Opaque bearer — handler must introspect (RFC 7662) to validate.
    Opaque,
    /// SPIFFE JWT-SVID — JWT-shaped but with SPIFFE-specific claims.
    SpiffeJwt,
    /// UCAN capability token.
    Ucan,
    /// Transaction token — short-lived, single-request scope.
    TxnToken,
}

/// Which principal a delegated outbound token speaks for. Affects
/// scope-narrowing rules, audit-log attribution, and how
/// `DelegationKey` partitions the delegated-token cache.
///
/// The four variants track the four identity slots on
/// `SecurityExtension` — `subject`, `client`, `caller_workload`, and
/// `this_workload`. Keeping these principals distinct matters: they
/// present different credentials, and a token minted for one must never
/// be handed to another. Only `OnBehalfOfUser` is a genuine
/// *act-on-behalf-of-another* (delegation); `AsClient`,
/// `AsCallerWorkload`, and `AsThisWorkload` are *act-as-self* — the
/// named principal is the one being scoped.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DelegationMode {
    /// Outbound token represents the original user (RFC 8693
    /// on-behalf-of / actor-token flows, UCAN delegation).
    /// Corresponds to `SecurityExtension.subject`.
    OnBehalfOfUser,

    /// Outbound token represents the *calling client / application*
    /// acting as itself (`SecurityExtension.client`) — an OAuth client
    /// scoping its own credential to a downstream audience, with no user
    /// being delegated. The credential exchanged is the client's own
    /// token, arriving as `inbound_tokens[TokenRole::Client]`.
    ///
    /// Like `AsCallerWorkload`, this mode does *not* identify a single
    /// principal on its own — many different clients call through one
    /// enforcement point, so `DelegationKey.client_id` carries the
    /// specific client. Without it, two clients requesting the same
    /// audience and scopes would collide on one cache entry.
    AsClient,

    /// Outbound token represents the *calling* workload — the attested
    /// agent on the inbound network peer
    /// (`SecurityExtension.caller_workload`), acting autonomously with
    /// no user in the loop. The credential exchanged is the caller's
    /// own JWT-SVID, arriving as `inbound_tokens[TokenRole::CallerWorkload]`.
    ///
    /// Distinct from `AsThisWorkload`: many different agents call through
    /// one enforcement point, so this mode does *not* identify a single
    /// principal on its own — `DelegationKey.workload_id` carries the
    /// specific caller.
    AsCallerWorkload,

    /// Outbound token represents *this* PPE instance's own attested
    /// identity (`SecurityExtension.this_workload`) — used when the
    /// enforcement point calls infrastructure it owns, or a downstream
    /// that trusts only this instance with user context conveyed
    /// separately.
    ///
    /// This instance's SVID is not an inbound credential: it comes from
    /// the SPIFFE Workload API, not off the wire. Until a source that
    /// populates `this_workload` exists, no handler produces this
    /// mode — do not reach for it as a stand-in for
    /// `AsCallerWorkload`.
    ///
    /// `alias = "as_gateway"`: this variant was renamed from `AsGateway`;
    /// the alias keeps persisted / serialized `as_gateway` values
    /// deserializing.
    #[serde(alias = "as_gateway")]
    AsThisWorkload,
}

/// An inbound credential captured by an identity resolver.
///
/// Serialization and `Debug` omit the token bytes. Deserialization yields
/// an empty token, so an out-of-process handler that needs the plaintext
/// must receive it through a separate channel.
///
/// `source`, `kind` and `issuer` remain available after serialization.
#[derive(Clone, Serialize, Deserialize)]
pub struct RawInboundToken {
    /// The raw credential bytes. Cleared on drop via `Zeroizing`.
    /// **Never serialized** — `#[serde(skip)]` strips this field.
    #[serde(skip)]
    pub token: Zeroizing<String>,

    /// The wire location, available for forwarding and audit records.
    pub source: Credential,

    /// Wire-format family of the token. Lets handlers route to the
    /// right validator without re-parsing the token contents.
    pub kind: TokenKind,

    /// The issuer that vouched for this token, recorded by the resolver
    /// that authenticated it. `None` when the resolver did not say.
    ///
    /// An opaque token carries no readable issuer, so this is the only way a
    /// later plugin can tell whose token it is, and which issuer it may be
    /// sent to: a revocation checker sends a token only to its own issuer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
}

impl fmt::Debug for RawInboundToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RawInboundToken")
            .field("source", &self.source)
            .field("kind", &self.kind)
            .field("issuer", &self.issuer)
            .field("token", &"[REDACTED]")
            .finish()
    }
}

impl RawInboundToken {
    /// Build a token from raw material + metadata. The most common
    /// constructor; identity-resolver plugins call this once per
    /// recognized credential.
    pub fn new(token: impl Into<String>, source: Credential, kind: TokenKind) -> Self {
        Self {
            token: Zeroizing::new(token.into()),
            source,
            kind,
            issuer: None,
        }
    }

    /// Record `issuer` as the issuer that vouched for this token.
    #[must_use]
    pub fn with_issuer(mut self, issuer: impl Into<String>) -> Self {
        self.issuer = Some(issuer.into());
        self
    }
}

/// Composite key for request-scoped delegated tokens. Lookups hit on
/// `(subject, workload, delegator, target, audience, scopes, mode)` so
/// different delegator instances, targets, audiences, or scope sets for the
/// same subject remain independent.
///
/// # Every distinguishing principal must appear here
///
/// A cache key has to carry *everything that makes two token requests
/// different*, or a lookup returns a credential minted for somebody
/// else. `subject_id` alone is not enough: a workload-subject exchange
/// has no user, so `subject_id` is empty for every caller, and two
/// different agents requesting the same audience and scopes would
/// otherwise collide on one key — and be served each other's tokens.
/// `workload_id` is what keeps them apart.
///
/// `scopes` is a `Vec<String>` (not a `HashSet`) because Cedar / OPA
/// policies frequently care about scope *order* — `["read", "write"]`
/// and `["write", "read"]` may carry different semantics in some `IdPs`.
/// Callers that want set semantics should sort before constructing.
/// `#[non_exhaustive]`: construct via [`DelegationKey::new`] + the `with_*`
/// setters so adding a future principal slot doesn't break downstream callers.
#[non_exhaustive]
#[derive(Debug, Hash, Eq, PartialEq, Clone, Serialize, Deserialize)]
pub struct DelegationKey {
    /// The user the token speaks for. Empty when no user took part
    /// (a workload or client acting as itself).
    pub subject_id: String,

    /// SPIFFE-ID of the calling workload, when one participated in
    /// the exchange — as the subject (`AsCallerWorkload`) or as the
    /// RFC 8693 actor alongside a user. `None` when the exchange
    /// involved no workload credential, which keeps ordinary
    /// user-only delegations sharing one cache entry instead of
    /// being needlessly partitioned per caller.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workload_id: Option<String>,

    /// Client-id of the calling OAuth client, when one participated
    /// in the exchange — as the subject (`AsClient`) or as the RFC 8693
    /// actor alongside a user. The exact mirror of `workload_id`: without
    /// it, two different clients requesting the same audience and scopes
    /// (each with an empty `subject_id`) would collide on one key and be
    /// served each other's tokens. `None` when no client credential took
    /// part.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,

    /// Plugin instance that produced the credential. Two delegators may serve
    /// the same target and audience from different secret sources.
    #[serde(default)]
    pub delegator_name: String,

    /// Logical delegation target. This defaults to the delegator plugin name
    /// when a `delegate(...)` step omits `target`, and distinguishes separate
    /// downstream targets served by one plugin instance.
    #[serde(default)]
    pub target_name: String,

    /// The audience the token is for.
    pub audience: String,
    /// The scopes it carries.
    pub scopes: Vec<String>,
    /// How it was obtained.
    pub mode: DelegationMode,
}

impl DelegationKey {
    /// A key for `mode` + `audience` + `scopes`, with no principal ids set.
    /// Attach whichever principals participated via the `with_*` setters;
    /// this is the construction path `#[non_exhaustive]` requires.
    pub fn new(mode: DelegationMode, audience: impl Into<String>, scopes: Vec<String>) -> Self {
        Self {
            subject_id: String::new(),
            workload_id: None,
            client_id: None,
            delegator_name: String::new(),
            target_name: String::new(),
            audience: audience.into(),
            scopes,
            mode,
        }
    }

    /// Set the user principal (`OnBehalfOfUser`).
    #[must_use]
    pub fn with_subject_id(mut self, subject_id: impl Into<String>) -> Self {
        self.subject_id = subject_id.into();
        self
    }

    /// Set the calling-workload principal (`AsCallerWorkload`, or a workload actor).
    #[must_use]
    pub fn with_workload_id(mut self, workload_id: Option<String>) -> Self {
        self.workload_id = workload_id;
        self
    }

    /// Set the calling-client principal (`AsClient`, or a client actor).
    #[must_use]
    pub fn with_client_id(mut self, client_id: Option<String>) -> Self {
        self.client_id = client_id;
        self
    }

    /// Set the logical delegation target.
    #[must_use]
    pub fn with_target_name(mut self, target_name: impl Into<String>) -> Self {
        self.target_name = target_name.into();
        self
    }

    /// Set the plugin instance that produced the credential.
    #[must_use]
    pub fn with_delegator_name(mut self, delegator_name: impl Into<String>) -> Self {
        self.delegator_name = delegator_name.into();
        self
    }
}

/// One minted outbound credential, produced by a `TokenDelegate`
/// handler and cached for re-use until expiry. The `token` field is
/// serde-skipped under the same rules as `RawInboundToken.token`.
#[derive(Clone, Serialize, Deserialize)]
pub struct RawDelegatedToken {
    /// The minted outbound credential. Cleared on drop.
    #[serde(skip)]
    pub token: Zeroizing<String>,

    /// Where the consuming plugin should attach the token on the
    /// upstream request. Often `"Authorization"`, sometimes
    /// audience-specific.
    pub outbound_header: String,

    /// Prefix the consuming host prepends to `token` when constructing the
    /// outbound header value. Defaults to `"Bearer "` for compatibility with
    /// OAuth delegates; an API key uses an empty prefix and schemes such as
    /// GitHub's use `"token "`.
    #[serde(default = "default_delegated_outbound_prefix")]
    pub outbound_prefix: String,

    /// The audience the token was minted for. Cache keys include
    /// this; the field here is for audit / debugging.
    pub audience: String,

    /// Effective scopes on the minted token. May be narrower than
    /// the inbound credential's scopes — monotonic narrowing is a
    /// framework-level invariant enforced by `TokenDelegate`.
    pub scopes: Vec<String>,

    /// Cache eviction trigger. Handlers re-mint when `now >=
    /// expires_at - safety_margin`.
    pub expires_at: DateTime<Utc>,
}

impl std::fmt::Debug for RawDelegatedToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RawDelegatedToken")
            .field("token", &"[REDACTED]")
            .field("outbound_header", &self.outbound_header)
            .field("outbound_prefix", &self.outbound_prefix)
            .field("audience", &self.audience)
            .field("scopes", &self.scopes)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

impl RawDelegatedToken {
    /// A token with its audience, scopes, outbound header, and expiry.
    pub fn new(
        token: impl Into<String>,
        outbound_header: impl Into<String>,
        audience: impl Into<String>,
        scopes: Vec<String>,
        expires_at: DateTime<Utc>,
    ) -> Self {
        Self {
            token: Zeroizing::new(token.into()),
            outbound_header: outbound_header.into(),
            outbound_prefix: default_delegated_outbound_prefix(),
            audience: audience.into(),
            scopes,
            expires_at,
        }
    }

    /// Set the exact prefix the consuming host prepends to the token.
    #[must_use]
    pub fn with_outbound_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.outbound_prefix = prefix.into();
        self
    }
}

fn default_delegated_outbound_prefix() -> String {
    "Bearer ".to_owned()
}

/// The Layer-3 raw-credentials extension.
///
/// Lives on `Extensions.raw_credentials`. Two maps:
///
/// - `inbound_tokens` — what the wire layer handed us, keyed by
///   `TokenRole`. Populated by identity-resolver plugins.
/// - `delegated_tokens` — what we minted for outbound calls, keyed
///   by `DelegationKey`. Populated by `TokenDelegate` handlers and
///   read by forwarding / proxy plugins.
///
/// `plugin_credentials` is intentionally absent until
/// a plugin-credential consumer exists.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RawCredentialsExtension {
    /// Raw inbound tokens, captured at request entry by identity
    /// resolvers. Read with `read_inbound_credentials`; write with
    /// `write_inbound_credentials` (resolvers only).
    #[serde(default)]
    pub inbound_tokens: HashMap<TokenRole, RawInboundToken>,

    /// Outbound delegated tokens, minted on demand by `TokenDelegate`
    /// handlers and cached for re-use. Read with
    /// `read_delegated_tokens`. Only the framework's delegation path adds
    /// entries; see [`CAP_FRAMEWORK_WRITE_DELEGATED_TOKENS`].
    ///
    /// Serialized as `[key, value]` pairs because JSON object keys must be
    /// strings. Token bytes remain excluded by `#[serde(skip)]`.
    #[serde(default, with = "delegated_tokens_as_pairs")]
    pub delegated_tokens: HashMap<DelegationKey, RawDelegatedToken>,

    /// Whether a `delegate(...)` step ran for this request and minted no
    /// credential: the delegator denied or failed, or a lenient `on_error`
    /// stepped over its failure. Set by the delegation invoker and never
    /// cleared within a request.
    ///
    /// Any plugin may set it too, without a capability: it only makes a host
    /// withhold a credential, and no plugin can clear it.
    ///
    /// A host that finds this set and `delegated_tokens` empty must not
    /// forward the caller's inbound credential in the delegated one's place:
    /// strip it or refuse the request.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub delegation_unmet: bool,
}

/// Serialize `delegated_tokens` as pairs so its structured keys work in JSON.
///
/// Deserialization also accepts the legacy map form; older code could emit an
/// empty map even though non-empty structured-key maps failed to serialize.
mod delegated_tokens_as_pairs {
    use super::{DelegationKey, RawDelegatedToken};
    use serde::de::{MapAccess, SeqAccess, Visitor};
    use serde::{Deserializer, Serialize as _, Serializer};
    use std::collections::HashMap;

    pub(super) fn serialize<S: Serializer>(
        map: &HashMap<DelegationKey, RawDelegatedToken>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        let pairs: Vec<(&DelegationKey, &RawDelegatedToken)> = map.iter().collect();
        pairs.serialize(serializer)
    }

    struct MapOrPairs;

    impl<'de> Visitor<'de> for MapOrPairs {
        type Value = HashMap<DelegationKey, RawDelegatedToken>;

        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("a sequence of [key, value] pairs or a map")
        }

        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
            let mut map = HashMap::with_capacity(seq.size_hint().unwrap_or(0));
            while let Some((k, v)) = seq.next_element::<(DelegationKey, RawDelegatedToken)>()? {
                map.insert(k, v);
            }
            Ok(map)
        }

        fn visit_map<A: MapAccess<'de>>(self, mut access: A) -> Result<Self::Value, A::Error> {
            // Accept legacy JSON objects, normally `{}`.
            let mut map = HashMap::with_capacity(access.size_hint().unwrap_or(0));
            while let Some((k, v)) = access.next_entry::<DelegationKey, RawDelegatedToken>()? {
                map.insert(k, v);
            }
            Ok(map)
        }
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<HashMap<DelegationKey, RawDelegatedToken>, D::Error> {
        deserializer.deserialize_any(MapOrPairs)
    }
}

#[cfg(test)]
#[allow(
    clippy::expect_used,
    clippy::get_unwrap,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::print_stderr,
    clippy::print_stdout,
    clippy::unwrap_used,
    reason = "tests"
)]
mod tests {
    use super::*;

    #[test]
    fn delegation_unmet_serializes_only_when_set() {
        let raw = RawCredentialsExtension::default();
        let json = serde_json::to_string(&raw).unwrap();
        assert!(!json.contains("delegation_unmet"), "{json}");

        let raw = RawCredentialsExtension {
            delegation_unmet: true,
            ..Default::default()
        };
        let json = serde_json::to_string(&raw).unwrap();
        let back: RawCredentialsExtension = serde_json::from_str(&json).unwrap();
        assert!(back.delegation_unmet, "{json}");
    }

    #[test]
    fn raw_inbound_token_serializes_without_secret() {
        let tok = RawInboundToken::new(
            "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJhbGljZSJ9.sig",
            Credential::Header {
                name: "Authorization".into(),
            },
            TokenKind::Jwt,
        );
        let json = serde_json::to_string(&tok).unwrap();
        // The secret string must not appear in the serialized form —
        // this is the load-bearing invariant of the whole extension.
        assert!(
            !json.contains("eyJhbGciOiJSUzI1NiJ9"),
            "raw token leaked into serialized form: {json}"
        );
        assert!(json.contains("Authorization"));
        assert!(json.contains("jwt"));
    }

    #[test]
    fn raw_inbound_token_deserializes_with_empty_token() {
        let json = r#"{"source":{"kind":"header","name":"Authorization"},"kind":"jwt"}"#;
        let tok: RawInboundToken = serde_json::from_str(json).unwrap();
        assert_eq!(&*tok.token, "");
        assert_eq!(
            tok.source,
            Credential::Header {
                name: "Authorization".into()
            }
        );
        assert!(matches!(tok.kind, TokenKind::Jwt));
        assert_eq!(tok.issuer, None, "an older record has no issuer");
    }

    #[test]
    fn a_recorded_issuer_round_trips_and_the_token_does_not() {
        let tok = RawInboundToken::new(
            "opaque-8xLq",
            Credential::Header {
                name: "Authorization".into(),
            },
            TokenKind::Opaque,
        )
        .with_issuer("https://idp.example/realms/demo");

        let json = serde_json::to_string(&tok).unwrap();
        let back: RawInboundToken = serde_json::from_str(&json).unwrap();

        assert!(!json.contains("opaque-8xLq"), "{json}");
        assert!(!format!("{tok:?}").contains("opaque-8xLq"), "{tok:?}");
        assert_eq!(
            back.issuer.as_deref(),
            Some("https://idp.example/realms/demo")
        );
    }

    #[test]
    fn raw_inbound_token_rejects_legacy_source_header_string() {
        let json = r#"{"source_header":"Authorization","kind":"jwt"}"#;
        let err = serde_json::from_str::<RawInboundToken>(json).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("missing field") || msg.contains("source"),
            "legacy source_header string should fail with a clear error: {msg}"
        );
    }

    #[test]
    fn credential_display_formats() {
        assert_eq!(
            Credential::Header {
                name: "Authorization".into()
            }
            .to_string(),
            "header 'Authorization'"
        );
        assert_eq!(
            Credential::Cookie {
                name: "__Host-jwt".into()
            }
            .to_string(),
            "cookie '__Host-jwt'"
        );
        assert_eq!(
            Credential::QueryParam {
                name: "access_token".into()
            }
            .to_string(),
            "query_param 'access_token'"
        );
    }

    #[test]
    fn credential_serde_round_trips_all_variants() {
        for cred in [
            Credential::Header {
                name: "Authorization".into(),
            },
            Credential::Cookie {
                name: "__Host-jwt".into(),
            },
            Credential::QueryParam {
                name: "access_token".into(),
            },
        ] {
            let json = serde_json::to_string(&cred).unwrap();
            let back: Credential = serde_json::from_str(&json).unwrap();
            assert_eq!(cred, back);
        }
    }

    #[test]
    fn raw_inbound_token_debug_does_not_leak_token() {
        let tok = RawInboundToken::new(
            "eyJhbGciOiJSUzI1NiJ9.super-secret-payload.sig",
            Credential::Cookie {
                name: "__Host-jwt".into(),
            },
            TokenKind::Jwt,
        );
        let debug = format!("{tok:?}");
        assert!(
            !debug.contains("super-secret-payload"),
            "token leaked into Debug output: {debug}"
        );
        assert!(debug.contains("__Host-jwt"));
        assert!(debug.contains("[REDACTED]"));
    }

    #[test]
    fn raw_delegated_token_serializes_without_secret() {
        let tok = RawDelegatedToken::new(
            "minted-secret-bytes",
            "Authorization",
            "https://downstream.example.com",
            vec!["read".into()],
            Utc::now(),
        );
        assert_eq!(tok.outbound_prefix, "Bearer ");
        let json = serde_json::to_string(&tok).unwrap();
        assert!(
            !json.contains("minted-secret-bytes"),
            "delegated token leaked: {json}"
        );
        assert!(json.contains("downstream.example.com"));
    }

    #[test]
    fn delegated_token_outbound_prefix_is_explicit() {
        let token = RawDelegatedToken::new(
            "ghp_example",
            "Authorization",
            "https://api.github.com",
            Vec::new(),
            Utc::now(),
        )
        .with_outbound_prefix("token ");
        assert_eq!(token.outbound_prefix, "token ");
        assert_eq!(&*token.token, "ghp_example");
    }

    #[test]
    fn token_role_custom_is_hashmap_compatible() {
        // Documents the lookup pattern — equal Custom values produce
        // equal hashes so they collide in a HashMap as expected.
        let mut map: HashMap<TokenRole, &str> = HashMap::new();
        map.insert(TokenRole::Custom("partner".into()), "p");
        assert_eq!(map.get(&TokenRole::Custom("partner".into())), Some(&"p"));
        assert_eq!(map.get(&TokenRole::Custom("other".into())), None);
    }

    #[test]
    fn delegation_key_hash_eq_consistency() {
        let k1 = DelegationKey {
            subject_id: "alice".into(),
            workload_id: None,
            client_id: None,
            delegator_name: "workday-oauth".into(),
            target_name: "workday".into(),
            audience: "https://api.example.com".into(),
            scopes: vec!["read".into(), "write".into()],
            mode: DelegationMode::OnBehalfOfUser,
        };
        let k2 = DelegationKey {
            subject_id: "alice".into(),
            workload_id: None,
            client_id: None,
            delegator_name: "workday-oauth".into(),
            target_name: "workday".into(),
            audience: "https://api.example.com".into(),
            scopes: vec!["read".into(), "write".into()],
            mode: DelegationMode::OnBehalfOfUser,
        };
        assert_eq!(k1, k2);

        // Scope order matters (Vec, not HashSet) — different order is
        // intentionally a different key.
        let k3 = DelegationKey {
            scopes: vec!["write".into(), "read".into()],
            ..k1.clone()
        };
        assert_ne!(k1, k3);
    }

    /// The collision `workload_id` exists to prevent: two different
    /// calling agents doing a workload-subject exchange for the same
    /// audience and scopes. There is no user, so `subject_id` is empty
    /// for both — without the workload in the key they'd collapse to one
    /// entry. (Asserts key distinctness only; cross-request serving isn't
    /// exercised — nothing reads `delegated_tokens` across requests yet.)
    #[test]
    fn workload_subject_keys_are_distinct_per_calling_agent() {
        let payroll = DelegationKey {
            subject_id: String::new(),
            workload_id: Some("spiffe://corp/payroll".into()),
            client_id: None,
            delegator_name: "hr-oauth".into(),
            target_name: "hr-vault".into(),
            audience: "https://hr.example.com".into(),
            scopes: vec!["read".into()],
            mode: DelegationMode::AsCallerWorkload,
        };
        let recruiting = DelegationKey {
            workload_id: Some("spiffe://corp/recruiting".into()),
            ..payroll.clone()
        };
        assert_ne!(
            payroll, recruiting,
            "two agents with no user must not share a cache entry",
        );

        // Sanity: everything else being equal, the same agent does
        // reuse its own entry — the key isn't accidentally unique.
        let payroll_again = payroll.clone();
        assert_eq!(payroll, payroll_again);

        // And a user-only delegation (no workload involved) stays
        // distinct from a workload one rather than colliding on the
        // empty-subject fallback.
        let user_only = DelegationKey {
            subject_id: "alice".into(),
            workload_id: None,
            client_id: None,
            delegator_name: "hr-oauth".into(),
            target_name: "hr-vault".into(),
            audience: "https://hr.example.com".into(),
            scopes: vec!["read".into()],
            mode: DelegationMode::OnBehalfOfUser,
        };
        assert_ne!(payroll, user_only);
    }

    #[test]
    fn as_gateway_is_a_back_compat_alias_for_this_workload() {
        // Persisted `as_gateway` (the pre-rename spelling) must still
        // deserialize to AsThisWorkload; the canonical spelling also works.
        assert_eq!(
            serde_json::from_str::<DelegationMode>("\"as_gateway\"").unwrap(),
            DelegationMode::AsThisWorkload,
        );
        assert_eq!(
            serde_json::from_str::<DelegationMode>("\"as_this_workload\"").unwrap(),
            DelegationMode::AsThisWorkload,
        );
    }

    #[test]
    fn workload_alias_is_a_back_compat_alias_for_caller_workload() {
        assert_eq!(
            serde_json::from_str::<TokenRole>("\"workload\"").unwrap(),
            TokenRole::CallerWorkload,
        );
        assert_eq!(
            serde_json::from_str::<TokenRole>("\"caller_workload\"").unwrap(),
            TokenRole::CallerWorkload,
        );
    }

    #[test]
    fn token_role_canonical_variants_round_trip() {
        for (json_str, expected) in [
            ("\"user\"", TokenRole::User),
            ("\"client\"", TokenRole::Client),
            ("\"caller_workload\"", TokenRole::CallerWorkload),
        ] {
            let deserialized: TokenRole = serde_json::from_str(json_str).unwrap();
            assert_eq!(deserialized, expected, "deserialize {json_str}");
            let serialized = serde_json::to_string(&expected).unwrap();
            let round_tripped: TokenRole = serde_json::from_str(&serialized).unwrap();
            assert_eq!(round_tripped, expected, "round-trip {json_str}");
        }
    }

    #[test]
    fn extension_round_trip_drops_tokens() {
        let mut ext = RawCredentialsExtension::default();
        ext.inbound_tokens.insert(
            TokenRole::User,
            RawInboundToken::new(
                "user-jwt",
                Credential::Header {
                    name: "X-User-Token".into(),
                },
                TokenKind::Jwt,
            ),
        );

        let json = serde_json::to_string(&ext).unwrap();
        assert!(!json.contains("user-jwt"));

        let restored: RawCredentialsExtension = serde_json::from_str(&json).unwrap();
        // Round-trip preserves the structure but strips secret material.
        let restored_tok = restored.inbound_tokens.get(&TokenRole::User).unwrap();
        assert_eq!(&*restored_tok.token, "");
        assert_eq!(
            restored_tok.source,
            Credential::Header {
                name: "X-User-Token".into()
            }
        );
    }

    #[test]
    fn delegated_tokens_serialize_without_error_and_round_trip() {
        let mut ext = RawCredentialsExtension::default();
        let key = DelegationKey::new(
            DelegationMode::OnBehalfOfUser,
            "workday-api",
            vec!["read:comp".to_owned()],
        )
        .with_subject_id("user-1");
        ext.delegated_tokens.insert(
            key.clone(),
            RawDelegatedToken::new(
                "minted-secret",
                "Authorization",
                "workday-api",
                vec!["read:comp".to_owned()],
                chrono::Utc::now(),
            ),
        );

        let json = serde_json::to_string(&ext).expect("delegated_tokens must serialize");
        assert!(
            !json.contains("minted-secret"),
            "token bytes must be dropped"
        );

        let restored: RawCredentialsExtension = serde_json::from_str(&json).unwrap();
        let restored_tok = restored
            .delegated_tokens
            .get(&key)
            .expect("the key must round-trip");
        assert_eq!(&*restored_tok.token, "", "token stays skipped");
        assert_eq!(restored_tok.audience, "workday-api");
        assert_eq!(restored_tok.outbound_prefix, "Bearer ");
    }

    #[test]
    fn legacy_empty_map_delegated_tokens_still_deserializes() {
        let legacy = r#"{"inbound_tokens":{},"delegated_tokens":{}}"#;
        let restored: RawCredentialsExtension = serde_json::from_str(legacy).unwrap();
        assert!(restored.delegated_tokens.is_empty());

        let modern = r#"{"inbound_tokens":{},"delegated_tokens":[]}"#;
        let restored: RawCredentialsExtension = serde_json::from_str(modern).unwrap();
        assert!(restored.delegated_tokens.is_empty());
    }

    #[test]
    fn debug_redacts_delegated_token() {
        let tok = RawDelegatedToken::new(
            "ghp_SENSITIVE_credential",
            "Authorization",
            "https://api.github.com",
            vec!["read".into()],
            Utc::now(),
        );
        let debug = format!("{tok:?}");
        assert!(
            !debug.contains("SENSITIVE"),
            "Debug must not expose minted token: {debug}"
        );
        assert!(debug.contains("[REDACTED]"));
        assert!(debug.contains("api.github.com"));
    }

    #[test]
    fn debug_redacts_inbound_token() {
        let tok = RawInboundToken::new(
            "eyJ.SENSITIVE.jwt",
            Credential::Header {
                name: "Authorization".into(),
            },
            TokenKind::Jwt,
        );
        let debug = format!("{tok:?}");
        assert!(
            !debug.contains("SENSITIVE"),
            "Debug must not expose inbound token: {debug}"
        );
    }
}
