// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! The ported demo policies, one per PDP, and the fixtures that extend them.
//!
//! Documents live in `tests/integration/fixtures/` and are embedded at build
//! time. Each one's header records how it departs from the demo. Every
//! document here is hermetic: endpoints name the fake hosts in
//! [`crate::idp`] and sessions use the memory store. Live mode rewrites
//! only endpoints, the session store and the Vault provider, through
//! [`Fixture::live`] and [`Targets::rewrite`], rather than keeping a second
//! set of documents.

use praxis_policy_core::assertions::CredentialReference;
use praxis_policy_core::credential_plan::{CredentialSelector, CredentialStrategy};
use praxis_policy_core::http::HeaderMap;
use praxis_policy_core::http_testing::FakeTransport;

use crate::idp::Persona;
use crate::live::Targets;
use crate::secrets::Planted;

/// One demo policy, named by the PDP its `search_repos` route consults.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fixture {
    /// `policy.yaml`: a `cedar-direct` PDP.
    Cedar,
    /// `policy-cel.yaml`: an inline CEL expression.
    Cel,
    /// `policy-opa.yaml`: a Rego module evaluated in-process.
    Opa,
}

impl Fixture {
    /// Every variant, for a scenario that runs against all three.
    pub const ALL: [Self; 3] = [Self::Cedar, Self::Cel, Self::Opa];

    /// The PDP name, for labeling a failure.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Cedar => "cedar",
            Self::Cel => "cel",
            Self::Opa => "opa",
        }
    }

    /// The violation code the PDP step denies with.
    #[must_use]
    pub fn deny_violation(self) -> &'static str {
        match self {
            Self::Cedar => "cedar.default_deny",
            Self::Cel => "cel.policy_denied",
            Self::Opa => "opa.policy_denied",
        }
    }

    /// The document, pointed at the fake hosts.
    #[must_use]
    pub fn hermetic(self) -> &'static str {
        match self {
            Self::Cedar => include_str!("../../integration/fixtures/policy-cedar.yaml"),
            Self::Cel => include_str!("../../integration/fixtures/policy-cel.yaml"),
            Self::Opa => include_str!("../../integration/fixtures/policy-opa.yaml"),
        }
    }

    /// The document, pointed at the live `targets`.
    #[must_use]
    pub fn live(self, targets: Targets<'_>) -> String {
        targets.rewrite(self.hermetic())
    }
}

/// The `praxis-gateway` client secret every demo delegator and the CIBA
/// approver authenticate with.
pub const CLIENT_SECRET: &str = "praxis-gateway-secret";

/// A policy asserting `x-api-key` from the Vault secret [`SECRET_NAME`], with
/// a header-probe plugin on `get_directory` in both phases.
pub const SECRET_HEADER: &str = include_str!("../../integration/fixtures/secret-header.yaml");

/// The `secrets.values` name [`SECRET_HEADER`] asserts.
pub const SECRET_NAME: &str = "hr_api_key";

/// Script the Vault behind [`SECRET_HEADER`] to answer an `AppRole` login
/// and serve `api_key` as the secret's value.
#[must_use]
pub fn vault(transport: FakeTransport, api_key: &str) -> FakeTransport {
    let kv = serde_json::json!({ "data": { "data": { "api_key": api_key } } });
    transport
        .json(
            "https://vault.test/v1/auth/approle/login",
            200,
            r#"{"auth":{"client_token":"hvs.ppe-tests","lease_duration":3600,"renewable":true}}"#,
        )
        .json(
            "https://vault.test/v1/secret/data/hr-mcp",
            200,
            &kv.to_string(),
        )
}

/// A policy binding a routed provider credential from Vault. `get_directory`
/// narrows it to the caller's fetched subscription.
pub const ROUTED_CREDENTIAL: &str =
    include_str!("../../integration/fixtures/routed-credential.yaml");

/// The provider keys behind [`ROUTED_CREDENTIAL`], and the subscriptions that
/// name them.
#[derive(Debug, Clone)]
pub struct ProviderKeys {
    /// The `anthropic` secret.
    pub anthropic: &'static str,
    /// The `openai_team_a` secret.
    pub team_a: &'static str,
    /// The `openai_team_b` secret.
    pub team_b: &'static str,
}

impl ProviderKeys {
    /// Distinct keys, recognizable wherever they turn up.
    pub const PLANTED: Self = Self {
        anthropic: "sk-ant-5d41402abc4b",
        team_a: "sk-team-a-7b52009b64fd",
        team_b: "sk-team-b-0a2a0b52e9c1",
    };

    /// Every key, planted.
    #[must_use]
    pub fn planted(&self) -> Planted {
        let mut planted = Planted::new();
        planted.plant("anthropic key", self.anthropic);
        planted.plant("team A key", self.team_a);
        planted.plant("team B key", self.team_b);
        planted
    }

    /// Script the Vault that holds these keys, and a subscription service that
    /// answers each caller in `subscriptions` with the secrets beside them.
    ///
    /// # Panics
    ///
    /// Never: the scripted header is valid.
    #[must_use]
    pub fn install(
        &self,
        transport: FakeTransport,
        subscriptions: &[(Persona, &[&str])],
    ) -> FakeTransport {
        let kv = |field: &str, key: &str| {
            serde_json::json!({ "data": { "data": { field: key } } }).to_string()
        };
        let transport = transport
            .json(
                "https://vault.test/v1/auth/approle/login",
                200,
                r#"{"auth":{"client_token":"hvs.ppe-tests","lease_duration":3600,"renewable":true}}"#,
            )
            .json("/team-a/openai-provider", 200, &kv("token", self.team_a))
            .json("/team-b/openai-provider", 200, &kv("token", self.team_b))
            .json("/anthropic-provider", 200, &kv("api-key", self.anthropic));
        let mut headers = HeaderMap::new();
        headers.insert(
            "content-type",
            "application/json".parse().expect("a header value"),
        );
        subscriptions
            .iter()
            .fold(transport, |transport, (caller, secrets)| {
                transport.respond(
                    &format!("/v1/subscribers/{}", caller.sub()),
                    200,
                    &serde_json::json!({ "credentials": secrets }).to_string(),
                    headers.clone(),
                )
            })
    }
}

/// A router's choice of the OpenAI candidate in [`ROUTED_CREDENTIAL`].
///
/// # Panics
///
/// Never: the reference is valid.
#[must_use]
pub fn routed_to_openai() -> CredentialSelector {
    let reference = CredentialReference::kubernetes_secret("openai-provider", "grid", "token")
        .expect("a valid reference");
    CredentialSelector::credential(reference, CredentialStrategy::Bearer, "openai")
}

/// A router's choice of the Anthropic candidate in [`ROUTED_CREDENTIAL`].
///
/// # Panics
///
/// Never: the reference is valid.
#[must_use]
pub fn routed_to_anthropic() -> CredentialSelector {
    let reference = CredentialReference::kubernetes_secret("anthropic-provider", "grid", "api-key")
        .expect("a valid reference");
    CredentialSelector::credential(reference, CredentialStrategy::ApiKey, "anthropic")
}

/// The `timeout_ms` of the introspection checker in [`revocation`].
///
/// [`revocation`]: revocation
pub const INTROSPECTION_TIMEOUT_MS: u64 = 500;

/// The demo identity plugins under a global `oauth/introspection` revocation
/// checker that reuses answers for `cache_ttl_seconds`.
///
/// The one route, `get_directory`, requires `role.hr` and delegates nothing,
/// so a caller the policy permits is refused only by the checker. It asks
/// [`crate::idp::INTROSPECTION_URL`] as the `praxis-gateway` client about
/// both the user's and the agent's token.
#[must_use]
pub fn revocation(cache_ttl_seconds: u64) -> String {
    format!(
        r#"
engine_settings:
  dispatch: policy

plugins:
  - name: jwt-user
    capabilities: [perform_http]
    kind: identity/jwt
    hooks: [identity.resolve]
    mode: sequential
    on_error: fail
    config:
      role: user
      credential:
        kind: header
        name: X-User-Token
      trusted_issuers:
        - issuer: "{issuer}"
          audiences: ["{audience}"]
          algorithms: ["RS256"]
          decoding_key:
            kind: jwks_url
            url: "{jwks}"
          leeway_seconds: 60
      claim_mapper: standard

  - name: jwt-client
    capabilities: [perform_http]
    kind: identity/jwt
    hooks: [identity.resolve]
    mode: sequential
    on_error: fail
    config:
      role: client
      credential:
        kind: header
        name: Authorization
      trusted_issuers:
        - issuer: "{issuer}"
          audiences: ["{audience}", "account"]
          algorithms: ["RS256"]
          decoding_key:
            kind: jwks_url
            url: "{jwks}"
          leeway_seconds: 60
      claim_mapper: standard

  - name: kc-introspect
    kind: oauth/introspection
    hooks: [revocation.check]
    capabilities: [perform_http, read_inbound_credentials]
    mode: sequential
    on_error: fail
    config:
      issuer: "{issuer}"
      introspection_endpoint: "{introspection}"
      client_id: praxis-gateway
      client_secret_source: {{ kind: literal, secret: "{CLIENT_SECRET}" }}
      timeout_ms: {INTROSPECTION_TIMEOUT_MS}
      cache_ttl_seconds: {cache_ttl_seconds}

global:
  authentication:
    - jwt-user
    - jwt-client
  revocation:
    - kc-introspect

routes:
  - tool: get_directory
    authorization:
      pre_invocation:
        - "require(role.hr)"
"#,
        issuer = crate::idp::ISSUER,
        audience = crate::idp::GATEWAY_AUDIENCE,
        jwks = crate::idp::JWKS_URL,
        introspection = crate::idp::INTROSPECTION_URL,
    )
}

/// Calls one client address may make through the edge limiter of
/// [`rate_limit`], with or without a valid token.
///
/// [`rate_limit`]: rate_limit
#[cfg(feature = "experimental-ratelimit")]
pub const EDGE_LIMIT: u64 = 5; // requests per client address per minute

/// Calls one subject may make through the per-user limiter of
/// [`rate_limit`].
///
/// [`rate_limit`]: rate_limit
#[cfg(feature = "experimental-ratelimit")]
pub const USER_LIMIT: u64 = 3; // requests per subject per minute

/// Calls one subject may make to `get_directory`, whose route stacks its own
/// limiter on the global ones in [`rate_limit`].
///
/// [`rate_limit`]: rate_limit
#[cfg(feature = "experimental-ratelimit")]
pub const DIRECTORY_LIMIT: u64 = 1; // requests per subject per minute

/// The demo identity plugins under a global `rate_limits:` list, at the
/// default limits.
#[cfg(feature = "experimental-ratelimit")]
#[must_use]
pub fn rate_limit() -> String {
    rate_limit_with(EDGE_LIMIT, USER_LIMIT)
}

/// [`rate_limit`] with its edge and per-user limits replaced.
///
/// `edge-limits` runs at `ratelimit.pre_identity` and counts per
/// `http.client_address`; `user-limits` runs at `ratelimit.post_identity` and
/// counts per `subject.id`. A `tool: get_directory` route adds
/// `directory-limits` at [`DIRECTORY_LIMIT`]. Every other tool matches no
/// route and runs on global policy, which allows it.
///
/// [`rate_limit`]: rate_limit
/// [`DIRECTORY_LIMIT`]: DIRECTORY_LIMIT
#[cfg(feature = "experimental-ratelimit")]
#[must_use]
pub fn rate_limit_with(edge_limit: u64, user_limit: u64) -> String {
    format!(
        r#"
engine_settings:
  dispatch: policy

plugins:
  - name: jwt-user
    capabilities: [perform_http]
    kind: identity/jwt
    hooks: [identity.resolve]
    mode: sequential
    on_error: fail
    config:
      role: user
      credential:
        kind: header
        name: X-User-Token
      trusted_issuers:
        - issuer: "{issuer}"
          audiences: ["{audience}"]
          algorithms: ["RS256"]
          decoding_key:
            kind: jwks_url
            url: "{jwks}"
          leeway_seconds: 60
      claim_mapper: standard

  - name: jwt-client
    capabilities: [perform_http]
    kind: identity/jwt
    hooks: [identity.resolve]
    mode: sequential
    on_error: fail
    config:
      role: client
      credential:
        kind: header
        name: Authorization
      trusted_issuers:
        - issuer: "{issuer}"
          audiences: ["{audience}"]
          algorithms: ["RS256"]
          decoding_key:
            kind: jwks_url
            url: "{jwks}"
          leeway_seconds: 60
      claim_mapper: standard

  - name: edge-limits
    kind: ratelimit/limitador
    hooks: [ratelimit.pre_identity]
    capabilities: [read_headers]
    config:
      namespace: edge-namespace
      bindings:
        client: http.client_address
      limits:
        - max: {edge_limit}
          seconds: 60
          variables: [client]

  - name: user-limits
    kind: ratelimit/limitador
    hooks: [ratelimit.post_identity]
    capabilities: [read_subject]
    config:
      namespace: user-namespace
      bindings:
        subject_id: subject.id
      limits:
        - max: {user_limit}
          seconds: 60
          variables: [subject_id]

  - name: directory-limits
    kind: ratelimit/limitador
    hooks: [ratelimit.post_identity]
    capabilities: [read_subject]
    config:
      namespace: directory-namespace
      bindings:
        subject_id: subject.id
      limits:
        - max: {DIRECTORY_LIMIT}
          seconds: 60
          variables: [subject_id]

global:
  authentication:
    - jwt-user
    - jwt-client
  rate_limits:
    - edge-limits
    - user-limits

routes:
  - tool: get_directory
    rate_limits: [directory-limits]
"#,
        issuer = crate::idp::ISSUER,
        audience = crate::idp::GATEWAY_AUDIENCE,
        jwks = crate::idp::JWKS_URL,
    )
}
