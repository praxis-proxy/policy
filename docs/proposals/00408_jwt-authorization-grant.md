---
issue: https://github.com/praxis-proxy/policy/issues/408
discussion: >-
  Add RFC 7523 JWT Authorization Grant support to delegator/oauth as an
  independent OAuth grant.
repos:
  - policy
status: proposed
authors:
  - vbelouso
graduation_criteria:
  - RFC 7523 Section 2.1 can issue the final delegated token without requiring
    RFC 8693.
  - Existing RFC 8693, Client Credentials, and workload delegation behavior
    remains unchanged when the new grant configuration is omitted.
  - The direct grant validates the selected JWT, requested scope, RFC 6749
    response, cache eligibility, and effect metadata without changing shared
    Praxis extension, APL, credential, transport, or forwarding contracts.
  - The proposal states which authorization-server trust assumptions remain
    necessary and does not claim guarantees that PPE does not enforce.
stakeholders:
  - araujof
  - terylt
---

# JWT Authorization Grant for `delegator/oauth`

## What?

Add RFC 7523 Section 2.1 JWT Authorization Grant support to `delegator/oauth`
as an explicit, opt-in final grant. The new mode presents the selected inbound
user or client JWT as the `assertion` and uses the returned access token as the
final delegated token.

When `grant` is omitted, PPE preserves its released behavior: direct user and
client RFC 8693 Token Exchange, the existing `caller_workload` path, and RFC
6749 Client Credentials for `this_workload`.

### Goals

- Send `grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer` and one JWT
  `assertion` without requiring RFC 8693.
- Use the selected inbound user or client JWT unchanged as the assertion.
- Verify locally that the selected JWT is addressed to the configured
  authorization-server audience before cache lookup or network access.
- Send optional OAuth `scope` by reusing the existing Praxis
  permission-to-scope serialization.
- Validate the RFC 6749 response as a direct Bearer-token grant.
- Isolate cache entries for the new grant mode.
- Record grant-specific effect metadata while preserving the existing effect
  framework.

### Non-Goals

- Acquiring, signing, rewriting, or publishing JWTs.
- Actor-token support, actor-intent plumbing, or changes to APL,
  `DelegationPayload`, or shared cache semantics.
- A provenance framework or new credential-binding structures in Praxis Core.
- A mandatory assertion profile, `typ` allowlist, or assertion-purpose
  framework.
- Prohibiting assertions solely because they contain an `act` or `cnf` claim.
- New transport, scope-validation, or sender-constraint policy.
- RFC 8707 `resource` support in the initial release.
- Subject Import, additional client authentication methods, ID-JAG, or a
  generic OAuth orchestration framework.

## Why?

PPE v0.7.0 can delegate through direct RFC 8693 Token Exchange, Client
Credentials for `this_workload`, and the existing workload path for
`caller_workload`. It cannot present an already verified inbound user or client
JWT through RFC 7523 Section 2.1.

Some authorization servers trust an external JWT issuer and can issue the final
downstream token through the JWT Authorization Grant, but do not support a
suitable RFC 8693 exchange for that external JWT. PPE can remain an assertion
presenter in those deployments. Making PPE sign or mint a replacement JWT would
add issuer and key-management responsibilities without removing the
authorization server's responsibility to validate the assertion and authorize
the grant.

## Recommended Design

### Grant Selection

A direct JWT Authorization Grant is configured explicitly:

```yaml
plugins:
  - name: downstream-jwt-grant
    kind: delegator/oauth
    config:
      token_endpoint: https://as.example/oauth/token
      client_id: praxis
      client_secret_source:
        kind: env_var
        name: PRAXIS_CLIENT_SECRET
      grant:
        kind: jwt_bearer
        authorization_server_audience: https://as.example
```

`grant.kind` selects the final OAuth grant. The initial supported value is
`jwt_bearer`; unsupported values are rejected. `authorization_server_audience`
is the operator-declared identity of the authorization server that must receive
the assertion. It can be an issuer identifier or token endpoint URL, as allowed
by RFC 10070, and is not inferred from endpoint metadata.

Direct mode supports `subject: user` and `subject: client`. The route's existing
`target_audience` remains the expected downstream audience. It is not sent as
an RFC 8693 `audience` parameter. A plugin instance must be paired with an
authorization-server policy that issues a token usable for that downstream
audience.

### Assertion Eligibility

Before cache lookup and network access, `delegator/oauth` checks that:

1. The selected raw credential exists and has `TokenKind::Jwt`.
2. The credential is the JWT selected as `DelegationPayload.bearer_token`.
3. The corresponding resolved user or client identity exists.
4. The JWT `aud` claim is a string or array containing the configured
   `authorization_server_audience`.

These checks use the existing role-keyed credential and identity selection.
They do not add a provenance framework or alter the existing host contract for
publishing raw credentials and resolved identities.

The audience check fulfills the OAuth client's RFC 10070 responsibility to
present the assertion to an appropriate authorization server. It is a local
routing and fail-fast check. It does not replace the authorization server's
normative validation of the assertion's signature, issuer, subject, audience,
lifetime, and replay characteristics.

### Request Construction

The direct grant sends a form-encoded token request:

```text
grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer
assertion=<selected inbound JWT>
scope=<route permissions, when present>
```

PPE omits `scope` when route permissions are empty. In that case, the
authorization server applies its default authorization under RFC 6749 and RFC
7521. When route permissions are present, PPE serializes them with the existing
permission-to-scope mechanism.

The request uses the existing Basic client authentication, form encoding,
timeout, response-size limit, and transport policy. Standards-conforming
production deployments use HTTPS, as required by RFC 7521. The existing
explicit `insecure_http` development exception remains unchanged and is not
made more permissive by this grant.

RFC 7521 Section 4.1 requires that the requested authorization remain within
the authorization granted to the accessor. PPE continues to request only
route-declared permissions and relies on the existing policy decision plus the
authorization server's authorization policy to satisfy that constraint. PPE
does not add a new authorization engine or scope-validation framework.

### Response Processing

The new mode uses a direct RFC 6749 response model, separate from the RFC 8693
response model. A successful response must contain nonempty `access_token` and
`token_type` values. PPE accepts `token_type` case-insensitively and only when
it is `Bearer`, because the existing delegated-token output is forwarded as a
Bearer credential. PPE must not use a token type it does not understand.

`expires_in` and `scope` remain optional. Response handling reuses the existing
mechanisms for:

- expiry defaults and route attenuation;
- scope omission and scope-overgrant checks;
- readable-JWT audience and scope checks under the existing
  `strict_response_validation` setting;
- opaque-token behavior under the same operator-controlled policy.

When `scope` is omitted, granted scope is treated as equal to requested scope,
as provided by RFC 6749. If no scope was requested, the authorization-server
default applies and PPE does not locally enumerate those permissions.

The RFC 7523 response is the final token response. PPE does not require
RFC 8693 `issued_token_type` or external-subject continuity.

### Subject Mapping

The inbound JWT resolver maps claims for the local PPE policy decision. The
authorization server that accepts the RFC 7523 grant owns federated subject
mapping and decides which subject is placed in the issued token.

RFC 8693 subject-continuity checks cannot be applied automatically to this
grant because a federated authorization server can legitimately issue a
different internal subject. PPE therefore does not compare the external
assertion subject with the final token subject. The operator must trust the
authorization server to map the federated subject correctly and to enforce the
requested authorization and downstream audience policy.

This proposal adds no claim-mapping engine, global identity mapping, or
provider-specific subject adapter. It also does not add a structural
credential-to-identity provenance guarantee that PPE does not currently
enforce.

### Actor Semantics

RFC 7523's authorization-grant request has no `actor_token` parameter. PPE
does not add one, inject an `act` claim, or rewrite the signed assertion.

The check for an already-present `actor_token` in the existing delegation
payload occurs before cache lookup.

If an existing delegation payload contains an actor token, the direct JWT grant
fails with an explicit unsupported-actor error. The request is not silently
converted into a single-subject grant. A route that selects an actor role
without providing an actor token follows the existing invoker behavior: the
absent actor does not become an actor for this grant, and PPE does not add new
actor-intent plumbing.

An `act` claim inside the signed assertion remains part of that assertion. PPE
does not interpret, require, or reject it. The authorization server owns its
interpretation and authorization.

### JWT Validation Boundaries

The existing `identity_jwt` resolver verifies the inbound JWT's signature,
issuer, audience, expiration, and not-before constraints for local identity
resolution. That validation establishes the credential used by the PPE policy
decision.

The direct grant then checks only that the selected JWT is of JWT kind and is
addressed to the configured authorization-server audience. The authorization
server independently validates the JWT as an RFC 7523 assertion and enforces
its issuer, subject, audience, lifetime, replay, and profile requirements.

These are distinct JWT applications. PPE therefore does not create a universal
`typ` allowlist, assertion-profile framework, or mutually exclusive local JWT
kind rules. This separation follows RFC 8725's guidance that validation rules
must be appropriate to the specific JWT application. The authorization server
is responsible for applying validation rules appropriate to the JWT's intended
purpose, including mutually exclusive validation rules for incompatible JWT
kinds under RFC 8725 Section 3.12, where applicable.

### Sender Constraints

The initial contract supports Bearer delegated tokens. The authorization server
must not return a token that requires a proof of possession that PPE cannot
present. PPE forwards the returned token under the existing Bearer contract.

PPE does not add a general sender-constraint framework or reject an assertion
solely because it contains a `cnf` claim. Proof-of-possession client
authentication, DPoP, and mTLS-bound delegated-token semantics require their
own future proposal and credentials.

### Cache and Effects

The delegated-token cache continues to store only the final token. Before
consulting the cache, PPE performs the current-request JWT-kind,
credential-selection, identity, and authorization-server-audience checks. A
cache hit therefore cannot bypass those eligibility checks.

The cache key retains the existing exact-credential, subject, target,
permission, trust-domain, and attenuation dimensions, and adds a direct
grant-mode discriminator plus the configured authorization-server audience.
The cache derivation domain is versioned when these components change.

Effect recording reuses the existing write-ahead intent, outcome model, and
`RetryPolicy::undelivered_only` behavior. Grant metadata records the RFC 7523
grant type rather than labeling the mint as an RFC 8693 token exchange. An
indeterminate submission is not retried automatically because the assertion can
be single-use. Effect details continue to exclude assertion and token bytes.

## Security Considerations

- PPE presents the selected assertion unchanged and does not sign, rewrite, or
  mint assertions.
- Inbound identity validation, local authorization-server audience routing,
  and authorization-server grant validation are separate responsibilities.
- Federated subject mapping, requested-authorization enforcement, assertion
  replay protection, and final-token audience policy require authorization-server
  trust.
- Requested scope remains limited to route permissions; PPE does not request a
  broader scope.
- Exact assertion bytes remain part of the cache key, preventing collisions
  between credentials with the same derived identity.
- Existing HTTPS-by-default transport and explicit `insecure_http` development
  policy remain unchanged.
- Assertions and delegated-token bytes remain excluded from logs, effect
  details, and generic serialization.

## Deferred Functionality

Additional client authentication methods, Subject Import, RFC 8707 `resource`
indicators, and ID-JAG remain outside this proposal. Future additions must not
conflate grant construction with client authentication and must not interpret
`grant.kind=jwt_bearer` as a preliminary token-conversion operation. A future
composition must be represented separately from this final-grant selector and
must define its own trust, cache, and failure semantics.

## Released Architecture Impact

Relative to PPE v0.7.0, all justified changes are contained in
`delegator/oauth`:

- add the explicit `jwt_bearer` final-grant selector;
- add direct-grant eligibility checks before cache lookup;
- build the RFC 7523 request;
- parse and validate the direct RFC 6749 response;
- extend cache-key derivation with the new grant dimensions;
- record accurate grant-specific effect metadata.

No change to APL, `DelegationPayload`, the delegation invoker, identity
resolution, Praxis Core extension structures, credential storage, transport
policy, or Bearer forwarding is required.

## Testing

Vendor-neutral tests are the conformance baseline:

- the direct grant sends the correct form-encoded `grant_type` and `assertion`;
- optional route permissions are serialized as `scope` and omitted when empty;
- scalar and multi-value assertion audiences containing the configured
  authorization-server audience are accepted;
- missing, opaque, or wrongly addressed selected credentials fail before cache
  lookup and network access;
- missing or empty `access_token`, missing `token_type`, and non-Bearer token
  types are rejected;
- omitted response `scope` follows the existing requested-scope and
  default-scope behavior;
- readable-JWT and opaque-token validation follow the existing strict-validation
  policy;
- actor tokens produce an explicit unsupported-actor error;
- cache keys distinguish the direct JWT grant from existing grant modes;
- effect metadata records the RFC 7523 grant type;
- indeterminate submissions are not retried;
- existing RFC 8693, Client Credentials, and workload behavior remains
  unchanged when `grant` is omitted.

Live authorization-server coverage can supplement these tests, but must not
replace vendor-neutral conformance cases.

## References

- [RFC 6749](https://www.rfc-editor.org/rfc/rfc6749), especially Sections 3.3,
  5.1, and 7.1.
- [RFC 7521](https://www.rfc-editor.org/rfc/rfc7521), especially Sections 3
  and 4.1.
- [RFC 7523](https://www.rfc-editor.org/rfc/rfc7523), especially Sections 2.1
  and 3.
- [RFC 8693](https://www.rfc-editor.org/rfc/rfc8693), especially Sections 2.1
  and 2.2.1.
- [RFC 8725](https://www.rfc-editor.org/rfc/rfc8725), especially Sections 3.11
  and 3.12.
- [RFC 9700](https://www.rfc-editor.org/rfc/rfc9700), especially Sections 2.2
  and 2.3.
- [RFC 10070](https://www.rfc-editor.org/rfc/rfc10070), especially Section 4.
