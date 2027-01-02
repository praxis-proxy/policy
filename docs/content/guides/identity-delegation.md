<a id="identity-and-token-exchange--delegation"></a>

# Identity and Delegation

PPE resolves the inbound caller and mints the outbound credential on every
request. Select the recipe matching the required principal, copy its plugin and
route configuration, then check the support matrix for tested IdPs.

The same config runs wherever you place it: in front of the tools, inside the
tool server, or agent-side (see [Where to place PPE](#where-to-place-ppe)).
Throughout this page "the enforcement point" means "wherever this PPE instance
runs."

For the conceptual model first, read [Use Cases](../concepts/use-cases.md) and
[Deployment](deployment.md); for the full config schema, see
[Configuration](../reference/configuration.md).

## The model in one picture

Every request crosses two identity boundaries:

![Two identity boundaries. Inbound: identity.resolve validates credentials and fills typed identity slots, additively. Outbound: token.delegate mints the downstream credential, chosen per route by subject.](../../images/identity_two_boundaries.svg)

- Inbound. `identity.resolve` plugins each read one credential (from a
  header, cookie, or query parameter) and land a typed identity in a slot.
  They are additive: one request can carry a user token *and* a workload
  SVID, both validated.
- Outbound. A `delegate(...)` step in the route runs a `token.delegate`
  plugin that mints the credential attached to the upstream call. The step's
  `subject:` chooses what the minted token *speaks for*.

## Building blocks

### Identity slots (inbound)

| Slot | Principal | Credential | JWT role |
|---|---|---|---|
| `subject` | Human user | `X-User-Token` | `user` |
| `client` | Calling app | `Authorization` | `client` |
| `caller_workload` | Calling service | `X-Workload-Token` | `caller_workload` |

Each resolver reads from one wire location — header, cookie, or query
parameter — named in the `credential:` block. See
[Configuration — Credential location](../reference/configuration.md#credential-location).

Every bundled identity resolver, `identity/jwt` included, runs with
`mode: sequential` and `on_error: fail`, and refuses any other `on_error` at
load. Under `ignore` a resolver that errors, panics or times out would let
the request on without checking its credential, and under `disable` it would
stop resolving for every later request until the next reload.

> **Delegation and non-header credentials.** Delegated tokens are
> attached to the upstream call as HTTP headers (Bearer tokens). When
> the inbound credential came from a cookie or query parameter, the
> delegator still mints a header-based outbound token. The inbound
> cookie or query parameter is not automatically stripped from the
> upstream request the way an inbound header is. Hosts that forward
> the raw request must handle this themselves.

### Delegation subjects (outbound)

The `subject:` on a `delegate(...)` step decides the OAuth mechanism the
delegator uses:

| `subject:` | Minted token speaks for | Mechanism |
|---|---|---|
| `user` (default) | the human, on-behalf-of | RFC 8693 token exchange (`subject_token` = the user's token) |
| `caller_workload` | the calling agent, as itself | RFC 7523 client assertion (the SVID) → then scope down |
| `this_workload` | the PPE instance's own identity, as itself, no inbound credential | RFC 6749 §4.4 `client_credentials` |

> `this_workload` names *this PPE instance acting as its own identity*, whatever
> you've deployed it as. It does not claim PPE is a gateway. (`gateway` is
> accepted as a deprecated alias.)

### "I want to…" → mechanism

| I want to… | Use | Spec |
|---|---|---|
| act as a service with no user | `subject: this_workload` → `client_credentials` | RFC 6749 §4.4 |
| act on behalf of a signed-in user | `subject: user` → token exchange | RFC 8693 |
| let a workload authenticate as *itself* by its SVID | `subject: caller_workload` → client assertion | RFC 7523 + `draft-ietf-oauth-spiffe-client-auth` |
| record both the user *and* the calling agent in the token | `subject: user`, `actor: caller_workload` | RFC 8693 `actor_token` |
| forward a token the caller already obtained | no `delegate`, pass the header through | — |
| authenticate a caller holding an opaque API key | `identity/api-key` → directory lookup | — |
| authenticate a username and password | `identity/basic`, [Recipe 14](#recipe-14-a-username-and-password-verified-against-a-directory) | RFC 7617 |
| authenticate an OAuth token PPE cannot verify itself, such as an opaque one | `oauth/introspection` with an `identity:` block, [Recipe 13](#recipe-13-an-opaque-oauth-token-authenticated-by-introspection) | RFC 7662 |
| require the agent to prove it holds the key its token is bound to | `dpop` on the trusted issuer, then [Recipe 11](#recipe-11-an-agent-with-a-dpop-bound-token) | RFC 9449 |
| pick the resolver by the credential the caller presents | a `first_applicable:` group, [Recipe 15](#recipe-15-maas-api-keys-and-kubernetes-tokens-on-one-route) | — |

---

## Scoping: how broadly to apply it

PPE resolves the pipeline for each request across one broad → narrow stack,
and both identity and policy (including delegation) ride it. Narrower layers
add to (or override) broader ones. Pick the broadest layer that's still
correct.

A group is a named, reusable bundle of policy (authentication steps +
authorization steps + plugins) that routes opt into. The layers, broad to
narrow:

| Layer | Applies to | Identity uses… | Policy / delegation uses… |
|---|---|---|---|
| Global | every request | `global.authentication` | always-on global policy |
| Default (per entity type) | every tool / prompt / resource | — | `global.defaults.<tool\|prompt\|resource>` |
| Group | routes that join `<name>` (via `groups:` or a matching tag) | `groups.<name>.authentication` | `groups.<name>.authorization` / `plugins` |
| Route (entity) | one route (a `tool: "*"` route replaces the implicit catch-all) | route `authentication:` | route `authorization:` steps / `plugins:` |

`delegate(...)` is not route-only. Place it (or a
`token.delegate` plugin) at the matching layer:

- every tool → a `delegate()` in a `tool: "*"` route, or the delegator
  plugin in `defaults.tool`,
- a class of tools → a group,
- one tool → a specific route (which overrides the `*` default; more
  specific wins).

### The stack in one config

```yaml
plugins:
  - name: jwt-user
    kind: identity/jwt
    hooks: [identity.resolve]
  - name: jwt-manager
    kind: identity/jwt
    hooks: [identity.resolve]
  - name: workday-oauth
    kind: delegator/oauth
    hooks: [token.delegate]

global:
  authentication: [jwt-user]            # every request gets user identity

groups:
  hr-tools:
    authentication: [jwt-manager]       # + manager identity for this group
    authorization:
      pre_invocation:
        - "require(role.hr)"            # + policy for this group

routes:
  - tool: get_compensation
    groups: hr-tools                    # join the group: jwt-user + jwt-manager, require(role.hr)
    authorization:
      pre_invocation:
        - "delegate(workday-oauth, target: workday-api, audience: workday-api, permissions: [read_compensation])"
```

`groups: hr-tools` is the first-class way to join a group, and it is sugar
over tags: `meta: { tags: [hr-tools] }` is exactly equivalent, and
host-injected runtime tags join groups the same way.

The override. A route that must stand alone drops the inherited layers:

```yaml
plugins:
  - name: jwt-workload
    kind: identity/jwt
    hooks: [identity.resolve]

routes:
  - tool: get_directory
    authentication:
      replace_inherited: true           # ignore global + group layers
      steps: [jwt-workload]             # authenticate by the SVID alone
```

That is what [Recipe 2](#recipe-2-agent-acting-as-itself-by-its-spiffe-svid)
uses. (Full group / defaults syntax: [Configuration](../reference/configuration.md).)

### Rule of thumb

| You want… | Put it at |
|---|---|
| the same identity everywhere | global `authentication` |
| a recurring identity/plugin set across many tools | a group |
| one route handled differently, standalone | a route (`authentication: replace_inherited` for identity) |
| one delegation for most tools, exceptions for a few | a default (`tool: "*"` route or `defaults.tool`) + specific overrides |

---

## Choosing a method per request

An `authentication:` list runs every resolver it names. A resolver declines a
credential it does not recognize, such as a value without its `prefix:`,
another scheme or a JWT from another issuer, so that another resolver for the
same `role:` can take it. If no resolver fills that role's slot, the request is
denied with `auth.unrecognized_credential`, even when other slots are filled.
To accept one credential or another for different slots, use a
`first_applicable:` group.

When callers on one route present different credentials, an entry can choose
its resolvers from the request instead:

<!-- validate: fragment -->
```yaml
authentication:
  - oauth-client                     # always runs
  - when: "exists(http.request_headers['x-workload-token'])"
    do: [spiffe-svid]                # runs only when the condition holds
  - first_applicable:
      fills: subject
      steps:
        - when: "http.authorization.scheme == 'bearer' & http.authorization.credentials starts_with 'sk-oai-'"
          do: [maas-key-bearer]
        - cluster-token              # unconditional, so it is the last branch
```

- **`when:`/`do:`** runs its `do:` resolvers in order when the condition holds,
  and is skipped when it does not. An optional `id:` names it in the decision
  log.
- **`first_applicable:`** runs the first branch whose condition holds, and no
  other. A branch is a `when:`/`do:` step, or an unconditional one: a resolver
  name, `run(name)`, a `name:`/`config:` map, or `do:` without `when:`. The
  loader warns about a branch after an unconditional one, since it can never
  run. Groups do not nest.
- **A `do:` item** is a resolver name, `run(name)`, or a `name:`/`config:` map.
  `run(name)` is the spelling `authorization:` uses too, so a `when:`/`do:` step
  can be copied between the two. In `authorization:`, a bare string is a rule,
  not a resolver.

A condition is an [APL predicate](../apl/apl-grammar.md#predicates) that reads
only the request: `http.request_headers.*`, `http.authorization.scheme`,
`http.authorization.credentials`, `http.authorization.unverified_jwt_issuer`,
`http.path`, `http.method` and `http.host`. Any other key is a load error naming
it. Conditions are evaluated before any resolver runs, so they never see an
identity.

On a route that accepts bearer credentials from different sources, an
authentication condition can match `http.authorization.unverified_jwt_issuer`
against the configured issuer. PPE reads the `iss` string from a compact JWT
payload on an `Authorization: Bearer` or `Authorization: DPoP` header. The
attribute is absent when the credential has no readable, nonempty issuer, as
with an opaque token. Use the claimed issuer to select the resolver that will
verify the credential. Authorization can use the identity established by that
resolver.

The claim is unverified, so a branch is only as safe as the resolver it
selects. That resolver must accept only the issuer its `when:` names. For
`identity/jwt`, list that issuer in `trusted_issuers`; the resolver then checks
the signed `iss` itself, and a token that claims an issuer it does not hold is
denied. Do not route on the claim to a resolver that ignores `iss`, such as an
API key or opaque token resolver: any caller can write the claim, so such a
branch admits whatever that resolver accepts.

For example, configure `external-oidc` as an `identity/jwt` resolver for
`https://idp.example.com` and `cluster-token` as an
`identity/kubernetes-token-review` resolver. This route sends bearer tokens
that claim the configured issuer to `external-oidc` and other bearer tokens
to `cluster-token`.

<!-- evaluate: bearer-jwt-issuer -->
<!-- validate: fragment -->
```yaml
authentication:
  - first_applicable:
      fills: subject
      steps:
        - when: "http.authorization.unverified_jwt_issuer == 'https://idp.example.com'"
          do: [external-oidc]
        - when: "http.authorization.scheme == 'bearer'"
          do: [cluster-token]
```

A condition can also be a CEL expression, written as a map:

<!-- evaluate: cel-authentication-condition -->
```yaml
plugins:
  - name: maas-key-header            # as in Recipe 15
    kind: identity/api-key
    hooks: [identity.resolve]
    capabilities: [perform_http]
    config:
      credential:
        kind: header
        name: x-api-key
      provider:
        kind: http
        url: "https://maas-api.example.com/internal/v1/api-keys/validate"
        timeout_secs: 5
      record_map:
        subject:
          id: username
          roles: groups
global:
  pdp:
    - kind: cel                      # needed for any `when: { cel: ... }`
  authentication:
    - when: { cel: "'x-api-key' in http.request_headers && !('authorization' in http.request_headers)" }
      do: [maas-key-header]
```

- **It reads only `http`**, as an APL condition reads only request
  attributes. Header names are lowercase. `http.request_headers` is always
  present, possibly empty, so guard a header with `'name' in
  http.request_headers` before reading it.
- **CEL must be compiled in and configured.** The host must enable the `cel`
  Cargo feature of `praxis-policy`, which is off by default:
  `praxis-policy = { version = "0.10.0", features = ["cel"] }`, or
  `features = ["builtins"]`, which includes it. The config must also have
  `- kind: cel` under `global.pdp`. If either is missing, the load fails.
- **It is compiled at load**, so a syntax error or a variable other than
  `http` fails the load. A misspelled function, or a field the request does not
  carry such as `http.query`, is found only when a request evaluates it.
- **A result other than `true` or `false` is an error** that denies with
  `auth.condition_error`, and so is a decision point that panics or takes more
  than 30 seconds, as in `authorization:`. The decision point's `on_error:`
  does not apply: `false` skips the step rather than denying, so reading an
  error as either value would choose a branch the condition never chose.
- **`&&` and `||` follow CEL**, where an operand that settles the result hides
  an error in the other, unlike an APL condition, which evaluates every
  operand.
- **A header sent under two spellings is an error** for any CEL condition,
  since which headers an expression reads is not known at load.
- **An absent attribute is an error**, not `false` as in APL. CEL denies
  with `auth.condition_error` when an expression reads a key the request does
  not carry, such as `http.authorization` on a request without an
  `Authorization` header, or `http.authorization.unverified_jwt_issuer` for an
  opaque token. Guard each optional key with `has()`, or the request never
  reaches a later step.

The issuer example above, written as CEL conditions, guards both keys so an
opaque bearer token still reaches `cluster-token`:

<!-- evaluate: bearer-jwt-issuer-cel -->
<!-- validate: fragment -->
```yaml
authentication:
  - first_applicable:
      fills: subject
      steps:
        - when: { cel: "has(http.authorization) && has(http.authorization.unverified_jwt_issuer) && http.authorization.unverified_jwt_issuer == 'https://idp.example.com'" }
          do: [external-oidc]
        - when: { cel: "has(http.authorization) && http.authorization.scheme == 'bearer'" }
          do: [cluster-token]
```

What denies:

| Code | When |
|---|---|
| `auth.condition_error` | a condition could not be evaluated, such as `http.method > 1`, or a header it reads arrives under two spellings; no later entry or branch runs |
| `auth.unrecognized_credential` | a group has no branch that holds, even when other entries would run; a chosen branch's resolver declines the credential (its `prefix:` does not match); or every entry is a `when:` step and none holds |
| `auth.ambiguous_credential` | more than one branch of an `exclusive: true` group holds; no resolver runs |
| `auth.slot_collision` | in a list with a group, a resolver replaces a slot an earlier one filled, or a group with `fills:` starts with that slot already filled |
| `auth.slot_unfilled` | a chosen branch of a group with `fills:` finishes without filling that slot |
| `auth.resolver_unavailable` | a resolver that must run is disabled, was unregistered, or was registered again with a weaker `mode:` or `on_error:`, or its `config:` override could not be built; a resolver of a chosen branch failed under `on_error: ignore` or did not run; or, in a list with a group, a resolver is registered at runtime in mode `transform` |

A decline in a chosen branch is final. Trying the next branch would let a
resolver's prefix check overrule the policy's choice. To make a group optional,
end it with an unconditional branch. The fallback does not waive `fills:`: if
it leaves the slot empty, the request is denied with `auth.slot_unfilled`. A
group whose fallback admits a request with no subject must not declare `fills:
subject`.

A `config:` override in a branch or a `when:` step is built the first time a
request chooses it, within `plugin_timeout`, and kept. A request that chooses
an unused branch's override does not wait for the others. A failed build
denies the request and is retried after one second, then after a backoff
that doubles up to 30 seconds.

Every `config:` override in an `authentication:` list, in a plain step, a
`when:` step or a branch, is checked at load: it must be a mapping, the
plugin's factory must accept the merged config, and the instance must serve
`identity.resolve`. An override that fails any of these fails the load, as
the plugin's own entry would. The instance built for the check is dropped
without being initialized.

A plain step's `config:` override is then built the same way as a branch's,
the first time a request on the route runs it. While it cannot be built,
because its initialization fails or outlasts `plugin_timeout`, every request
that runs it is denied with `auth.resolver_unavailable`. The plugin never
runs with its own `config:` in the override's place, since the override is
usually the narrower one, such as a stricter audience. Each failed build
raises alarm `authentication_override_unavailable`, naming the route and the
resolver. The config still loads, and routes without the override keep
serving.

Every plugin in an `authentication:` list must serve `identity.resolve`;
otherwise the load fails. If a host unregisters one of them, the requests that
need it are denied with `auth.resolver_unavailable` until it is registered
again or a configuration is loaded. Requests that need a resolver with
`mode: disabled`, or one that a host has turned off, are denied the same way.
So are those that need one that a host registered again with a weaker `mode:` or
`on_error:` than the configuration declares, because it could not refuse a request.
A resolver in an `authentication:` list may not use `on_error: disable`, whose
first error would turn it off until a reload, and an entry that every request
needs may not have `mode: disabled`; such a configuration does not load. A
`when:` step or a `first_applicable:` branch may name a disabled resolver. A
route's `plugins:` override does not change a resolver's `on_error`. To stop
using a resolver, take it out of the list.

A chosen branch runs exactly the resolvers it names, so the engine checks the
result once the pipeline ends. Each of them must have run and succeeded, and
the `fills:` slot must be filled, whatever the resolvers' `on_error:` says. A
resolver in a branch must run `mode: sequential`, the only mode that can both
end the request and fill a slot, and must serve `identity.resolve`; anything
else fails the load. A `disabled` resolver loads, and choosing its branch
denies with `auth.resolver_unavailable` while the other branches keep working.

`fills:` names a slot: `subject`, `client` or `caller_workload`. It does not
select a branch or decide where a resolver writes; the resolver's `role:` does.
The engine checks it by what the chosen branch's resolvers write. Two groups
declaring the same `fills:` in one list, as a route inherits it, fail the load.
The slot checks apply only to lists containing a group. A list without one
behaves as before.

### Refusing two credentials for one slot

A group runs its first branch that holds and never looks at the rest. When a
caller sends an API key in `x-api-key` and a JWT in `Authorization`, the
branch listed first wins and the other credential is ignored. To refuse that
request instead, mark the group `exclusive: true`:

<!-- validate: fragment -->
```yaml
authentication:
  - first_applicable:
      fills: subject
      exclusive: true
      steps:
        - id: bearer-key
          when: "http.authorization.scheme == 'bearer' & http.authorization.credentials starts_with 'sk-oai-'"
          do: [maas-key-bearer]
        - id: header-key
          when: "exists(http.request_headers['x-api-key'])"
          do: [maas-key-header]
        - id: workload-jwt
          when: "http.authorization.scheme == 'bearer' & !(http.authorization.credentials starts_with 'sk-oai-')"
          do: [workload-jwt]
```

An exclusive group evaluates every branch's condition before any resolver
runs:

| Request | Conditions that hold | Result |
|---|---|---|
| `Authorization: Bearer sk-oai-…` | `bearer-key` | the key is verified |
| `x-api-key: sk-oai-…` | `header-key` | the key is verified |
| `Authorization: Bearer eyJ…` | `workload-jwt` | the JWT is verified |
| `Authorization: Bearer eyJ…` and `x-api-key: sk-oai-…` | `header-key`, `workload-jwt` | `auth.ambiguous_credential`; nothing is verified |
| `Authorization: Bearer sk-oai-…` and `x-api-key: sk-oai-…` | `bearer-key`, `header-key` | `auth.ambiguous_credential` |
| no credential, or `Authorization: Basic …` | none | `auth.unrecognized_credential` |

- **Write each condition as "this credential is present"**, and keep them from
  overlapping. Two branches whose conditions hold for one credential make every
  such request ambiguous, which is why `workload-jwt` excludes `sk-oai-` keys.
- **Only the group's own branches count.** Credentials for another slot belong
  in other entries, so a client credential or a workload SVID beside the group
  is never ambiguous with it:

  <!-- validate: fragment -->
  ```yaml
  authentication:
    - when: "exists(http.request_headers['x-workload-token'])"
      do: [spiffe-svid]              # caller_workload; not counted
    - first_applicable:
        fills: subject
        exclusive: true
        steps: [...]
  ```

- **An unconditional branch is the fallback.** It runs only when no other
  branch holds, is not counted, and must be the last branch.
- **Every condition is evaluated**, so an error in any of them denies with
  `auth.condition_error`, even when an earlier branch holds.
- **The load fails** for an exclusive group with fewer than two `when:`
  branches, or with an unconditional branch that is not last.

The denial names the branches that held and the slot, never a request value.
A host maps the code to a status: Praxis answers every authentication denial
with 401, although [RFC 6750 §3.1](https://www.rfc-editor.org/rfc/rfc6750#section-3.1)
suggests 400 for a request that presents a token more than one way.

Inheritance is unchanged. Entries append in `global → entity default → tags →
route` order, `replace_inherited` drops what came before, and a group counts as
one entry. The decision log records `authentication.branch_selected` with the
chosen branch's `id:` (or its position), `authentication.no_branch_matched`,
`authentication.ambiguous_credential` with the branches that held, or
`authentication.condition_error` with the reason. For a decision point
condition the reason names only the decision point: its own error can quote
the request, credentials included, so it is not recorded or logged. The audit
logger
writes them as `decision_notes`, and the OCSF sink as `aid.notes` under
`unmapped`.

[Recipe 15](#recipe-15-maas-api-keys-and-kubernetes-tokens-on-one-route) is a
complete example.

---

## Recipes

Each recipe is a drop-in: the plugins it needs, the route layout, and where
it's been tested. All config is [unified-config](../reference/configuration.md)
YAML.

> One spelling. These recipes write policy under `authorization:`,
> with `pre_invocation:` and `post_invocation:` inside it. That is now
> the only spelling. The `apl:` wrapper is gone at every scope, and a
> phase list written flat on a route is a load error. Both were
> accepted once; see [Upgrading APL](upgrade-apl.md) for the rewrite.

### Recipe 1: User acting through an agent (on-behalf-of)

When: a human is signed in; the agent calls a downstream API *as that user*.
PPE exchanges the user's IdP token for a downstream-audience token.

```yaml
plugins:
  - name: jwt-user
    kind: identity/jwt
    hooks: [identity.resolve]
    config:
      role: user
      credential:
        kind: header
        name: X-User-Token
      trusted_issuers:
        - issuer: "https://idp.example.com/realms/corp"
          audiences: ["ppe"]        # the audience the user token is minted for
          algorithms: ["RS256"]
          decoding_key: { kind: jwks_url, url: "https://idp.example.com/realms/corp/protocol/openid-connect/certs" }

  - name: workday-oauth
    kind: delegator/oauth
    hooks: [token.delegate]
    capabilities: [read_inbound_credentials]
    config:
      token_endpoint: "https://idp.example.com/realms/corp/protocol/openid-connect/token"
      client_id: "ppe"              # this PPE instance's own OAuth client
      client_secret_source: { kind: env_var, name: IDP_CLIENT_SECRET }

global:
  authentication: [jwt-user]

routes:
  - tool: get_compensation
    authorization:
      pre_invocation:
        - "require(role.hr)"
        - "delegate(workday-oauth, target: workday-api, audience: workday-api, permissions: [read_compensation])"
```

The minted `workday-api` token is attached to the upstream call. Tested:
Keycloak 26.x (Standard Token Exchange v2).

### Recipe 2: Agent acting as itself, by its SPIFFE SVID

When: the *agent* is the principal (no human), and you don't trust the agent
to hold downstream authority. The agent presents its SVID; PPE brokers a
scoped downstream token. The agent holds no standing entitlement to the
target.

> The SVID is a JWT, but not an IdP token. A JWT-SVID is an `ES256` JWT
> signed by *SPIRE* (validated against SPIRE's JWKS, not your IdP's): a SPIFFE
> identity credential, not an OAuth access token. It can't be forwarded to the
> downstream or used as a bearer/subject token as-is; PPE must turn it into
> an IdP-issued token first (leg 1 below). Contrast [Recipe
> 5](#recipe-5-scope-a-token-the-agent-already-holds-1-leg), whose input is a
> token already *minted from* an SVID.

Add a workload resolver, scoped to the route so only it runs there:

```yaml
plugins:
  - name: jwt-workload
    kind: identity/jwt
    hooks: [identity.resolve]
    on_error: fail
    config:
      role: caller_workload
      credential:
        kind: header
        name: X-Workload-Token
      trusted_issuers:
        - issuer: "https://spire-oidc.internal:8443"   # SPIRE OIDC discovery
          audiences: ["https://idp.example.com/realms/corp"]   # SVID aud = the IdP
          algorithms: ["ES256"]                                # SVIDs are EC-signed
          decoding_key: { kind: jwks_url, url: "https://spire-oidc.internal:8443/keys" }

routes:
  - tool: get_directory
    # Authenticate this route by the SVID alone: drop the global user/client
    # resolvers. `jwt-workload` is NOT in global.authentication.
    authentication:
      replace_inherited: true
      steps: [jwt-workload]
    authorization:
      pre_invocation:
        - "delegate(workday-oauth, target: workday-api,
                    audience: workday-api,
                    permissions: [read_compensation],
                    subject: caller_workload)"
        - "!delegation.granted: deny"
```

For `subject: caller_workload`, the OAuth delegator runs two legs: leg 1
presents the SVID as an RFC 7523 `client_assertion` (type `…:jwt-spiffe`) to
authenticate the agent as its IdP client; leg 2 exchanges that for the scoped
downstream token. The IdP side needs a SPIFFE identity provider (validates the
SVID against SPIRE's trust bundle) and a client bound to that SVID via
SPIFFE/federated client authentication; consult your IdP's SPIFFE client-auth
docs. Tested: Keycloak 26.6 (feature `spiffe:v1`).

> Why route-scope it: keeping the workload authority off the agent's own
> identity, and requiring the enforcement point's credential for the scope-up,
> is what makes PPE the trust boundary. A compromised agent can prove who it is
> but cannot mint the downstream token itself.

### Recipe 3: A service acting as itself

When: PPE calls a downstream as *itself*, with no inbound credential to exchange
(e.g. a scheduled job, or PPE's own housekeeping).

```yaml
routes:
  - tool: sync_directory
    authorization:
      pre_invocation:
        - "delegate(svc-oauth, target: workday-api, audience: workday-api, subject: this_workload)"
```

`subject: this_workload` switches the delegator to `client_credentials`: no
`subject_token`, PPE's own `client_id`/secret is the identity. Tested:
Keycloak (client_credentials).

### Recipe 4: Forward a token the caller already has (passthrough)

When: the agent authenticated to the IdP itself and hands PPE a ready token.
PPE validates it inbound and lets the route forward it, with no `delegate` step.
This is the "agent-brokered" case; it needs no delegation code, only that the
inbound resolver validates the token and the route allows the call.

### Recipe 5: Scope a token the agent already holds (1-leg)

When: the agent authenticated to the IdP *itself* with its SVID and got back
a normal JWT, and you still want PPE to narrow that token per-tool (least
privilege at the boundary) without ever handling the SVID.

> The token is not the SVID. The agent presented its SVID as a
> `client_assertion` *upstream* and received an ordinary IdP access token. That
> token arrives here like a user token: same header, same JWKS validation,
> `RS256` (an IdP-signed JWT), *not* the `ES256` SVID. PPE never sees the SVID;
> it sees a normal token.

```yaml
plugins:
  - name: jwt-agent
    kind: identity/jwt
    hooks: [identity.resolve]
    config:
      role: client                 # the agent as an OAuth client
      credential:
        kind: header
        name: Authorization        # a normal bearer token, NOT X-Workload-Token
      trusted_issuers:
        - issuer: "https://idp.example.com/realms/corp"
          audiences: ["ppe"]
          algorithms: ["RS256"]    # an IdP-issued JWT, not the ES256 SVID
          decoding_key: { kind: jwks_url, url: "https://idp.example.com/realms/corp/protocol/openid-connect/certs" }
routes:
  - tool: get_directory
    authorization:
      pre_invocation:
        - "delegate(workday-oauth, target: workday-api,
                    audience: workday-api,
                    permissions: [read_compensation],
                    subject: client)"
```

This is a plain RFC 8693 exchange, the same engine as [Recipe
1](#recipe-1-user-acting-through-an-agent-on-behalf-of), scoping the
*agent's* token instead of a user's. One leg (the scope): the agent did
the authenticate leg upstream, so PPE doesn't.

Don't confuse this with Recipe 2. The trigger is *what the agent presents*:
an SVID, or a token minted from one:

| Agent presents | Slot → subject | PPE does | Legs |
|---|---|---|---|
| its SVID (`ES256`, SPIRE JWKS) | `caller_workload` → `subject: caller_workload` | authenticate + scope | 2 (Recipe 2) |
| a token minted from its SVID (`RS256`, IdP JWKS) | `client` → `subject: client` | scope only | 1 (this recipe) |
| a token already right for the tool | — | forward as-is | 0 (Recipe 4) |

Using `subject: caller_workload` on an already-minted token misroutes it down
the two-leg `client_assertion` path.

### Recipe 6: User acting through an agent, with the agent named (dual-principal)

When: a human is signed in *and* you want the record to name the agent that
carried out the call. The minted token speaks for the user (`sub`), and PPE
additionally names the calling agent as the RFC 8693 acting party (`act`), so a
token service that honors delegation records both who authorized the action and
who performed it.

It composes two inbound resolvers: `jwt-user` ([Recipe
1](#recipe-1-user-acting-through-an-agent-on-behalf-of)) for the human on
`X-User-Token`, and `jwt-workload` ([Recipe
2](#recipe-2-agent-acting-as-itself-by-its-spiffe-svid)) for the agent's SVID on
`X-Workload-Token`. Both must resolve; both credentials arrive on every call.

```yaml
plugins:
  - name: jwt-user            # Recipe 1
    kind: identity/jwt
    hooks: [identity.resolve]
  - name: jwt-workload        # Recipe 2
    kind: identity/jwt
    hooks: [identity.resolve]
  - name: workday-oauth
    kind: delegator/oauth
    hooks: [token.delegate]

global:
  authentication: [jwt-user, jwt-workload]   # run both

routes:
  - tool: get_compensation
    authorization:
      pre_invocation:
        - "require(role.hr)"
        - "delegate(workday-oauth, target: workday-api, audience: workday-api,
                    permissions: [read_compensation],
                    subject: user, actor: caller_workload)"
```

`subject: user` makes the user's token the RFC 8693 `subject_token` (exactly as
[Recipe 1](#recipe-1-user-acting-through-an-agent-on-behalf-of)); `actor:
caller_workload` *additionally* attaches the agent's SVID as the `actor_token`,
requesting that the minted token carry `act` alongside `sub`. This is one
exchange call with two principals in the request, not a second leg. `actor`
accepts only inbound credentials (`user`, `client`, `caller_workload`): the
acting party is by definition one that presented itself to PPE.

> Subject vs. actor. The *subject* is who the token speaks *for* (whose
> authority); the *actor* is who is *doing* it (attribution). Least-privilege
> scoping still follows the subject. The `act` claim records the agent, it
> doesn't grant it anything.

Which actor, `client` or `caller_workload`? Match it to *how the agent
authenticated*. An agent that presented a SPIFFE SVID is a `caller_workload`
(above); one that authenticated as a registered OAuth client (an `Authorization`
bearer token, resolved with `role: client`) is `actor: client`:

<!-- validate: phase-list -->
```yaml
- "delegate(workday-oauth, target: workday-api, audience: workday-api,
            permissions: [read_compensation], subject: user, actor: client)"
```

> Valid combinations. `actor:` pairs with `subject: user` or `subject:
> client`, the on-behalf-of shape. It is not supported with `subject:
> caller_workload` (the workload is already the subject) or `subject:
> this_workload` (a `client_credentials` grant carries no `actor_token`); PPE
> rejects those at config time rather than silently dropping the actor.

PPE side: implemented and e2e-tested against a mock IdP. The delegator puts the
actor on the wire exactly as RFC 8693 delegation prescribes (`actor_token` +
`actor_token_type`), and omits it when no actor is configured.

> Interop: `act` is the token service's job (impersonation vs. delegation).
> RFC 8693 (§1.1) exchanges come in two flavors. *Impersonation* returns a token
> that speaks purely for the subject, indistinguishable from one the subject
> fetched directly, with no `act` claim. *Delegation* additionally records
> the actor in a nested `act`. The `actor_token` parameter is what asks for
> delegation; only a token service that implements the delegation path emits
> `act`. PPE always sends the delegation request, but the claim only appears
> if the service honors it.
>
> Keycloak's Standard Token Exchange (v2, tested here on 26.6) does not: it
> implements impersonation only, silently ignores `actor_token`, and returns a
> subject-only token with no `act`. The tell (probed 2026-07-28): passing even
> a raw, untrusted-issuer SVID as the exchange's `actor_token` produces no
> error.
>
> Keycloak 26.8 adds delegation as a preview feature
> (`token-exchange-delegation`), and it changes that outcome for this recipe.
> It takes over any exchange carrying an `actor_token`, requires the actor
> token to be an access token from the same realm, and requires the subject
> token to name the actor in a `may_act` claim ([details](../apl/delegation.md#on-behalf-of-a-user-with-the-agent-named)).
> A raw SVID is not a realm token, so with that feature on, this recipe's
> exchange is refused rather than the actor being ignored. Against Keycloak,
> capture the acting agent at the PPE boundary (audit / downstream header)
> instead. PPE resolves both principals either way.

---

### Recipe 7: An opaque API key, resolved against a directory

Use `identity/api-key` when a caller presents an opaque key. The resolver looks
up its record and maps fields into the same identity attributes as `identity/jwt`.

**File directory:**

```yaml
plugins:
  - name: api-keys
    kind: identity/api-key
    hooks: [identity.resolve]
    config:
      credential:
        kind: header
        name: X-API-Key
      provider:
        kind: file
        path: /etc/ppe/keys.yaml
        refresh_secs: 30
        max_staleness_secs: 300
      record_map:
        subject:
          id: user
          roles: groups

global:
  authentication: [api-keys]
```

The file stores SHA-256 digests, not plaintext keys. Use high-entropy keys to
resist offline guessing if the file leaks:

<!-- validate: fragment -->
```yaml
keys:
  - hash: "sha256:59ecf12ac9ef5ee967ddd8aa324f39c7fe13f2a54fb76e3e69bc866887cff903"
    user: alice
    groups: [reader, writer]
    tenant: acme
    expires_at: 2027-01-01T00:00:00Z
```

Generate a digest with `printf %s "$KEY" | sha256sum` and add the `sha256:` prefix.

**HTTP directory:** This example uses the RHOAI MaaS `maas-api` validate endpoint.

```yaml
plugins:
  - name: maas-keys
    kind: identity/api-key
    hooks: [identity.resolve]
    capabilities: [perform_http]
    config:
      credential:
        kind: header
        name: Authorization
      prefix: "Bearer sk-oai-"
      provider:
        kind: http
        url: "https://maas-api.example.com/internal/v1/api-keys/validate"
        timeout_secs: 5
      record_map:
        subject:
          id: username
          roles: groups
      claims:
        exclude: [userId, keyId, keyName]
      cache:
        ttl_secs: 60
        negative_ttl_secs: 10

global:
  authentication: [maas-keys]
```

`maas-api` sets both `userId` and `keyId` to the key's database row ID. Map
`username` to `subject.id` instead. A captured response uses a Kubernetes
service account name (`system:serviceaccount:example-tenant:example-consumer`)
and Kubernetes groups. These are subject values; `caller_workload` requires a
SPIFFE ID.

Group names containing `:` cannot be used in attribute paths such as
`role.system:authenticated`. Use the canonical set:

<!-- validate: apl-predicate -->
```apl
require(subject.roles contains "system:authenticated")
```

If the answer carries an `expires_at` (`expires_at_field`), it must be an
RFC 3339 timestamp. PPE enforces it on every request, including a cached one, and
denies one it cannot read, `null` included, as `auth.directory_unavailable`. Set
`expiry: directory` to leave expiry to the directory; the field is then projected
like any other. With `cache.negative_ttl_secs`, a record
that arrives already expired is held with the refusals for that long, and keeps
denying as `auth.key_expired`; without it, each such request asks the directory.

An invalid key returns HTTP 200 with `valid: false`; a failed directory request
denies as `auth.directory_unavailable`. In `prefix: "Bearer sk-oai-"`, the
`Bearer` scheme is matched without case and removed. The `sk-oai-` prefix stays
in the key sent to the directory. To accept several key populations on one
route, configure a resolver for each prefix; nonmatching resolvers skip their
directory lookup. To accept the key in more than one header, see
[Recipe 15](#recipe-15-maas-api-keys-and-kubernetes-tokens-on-one-route).

The presented key is not stored in `raw_credentials` for downstream forwarding.
Use `secret.<name>` on an [assertion](../reference/assertions.md) to
authenticate to an upstream.

#### Denial codes

| Code | Means |
|---|---|
| `auth.missing_credential` | nothing at the configured location |
| `auth.empty_credential` | the location held an empty value |
| `auth.key_unknown` | the directory answered, and no record matched |
| `auth.key_expired` | a record matched and has expired |
| `auth.directory_unavailable` | the directory could not answer |
| `auth.mapping_failed` | a record resolved and the map could not project it |

#### The revocation window

A revoked key may still authenticate until the file's next successful reload
(`refresh_secs`) or the HTTP cache entry expires (`cache.ttl_secs`). If a file
reload fails, old records remain in use until `max_staleness_secs`; after that,
lookups deny as `auth.directory_unavailable`. A cache cannot be configured over
a file directory.

The MaaS mapping was checked against a captured valid response on 2026-09-24.
HTTP error handling follows the `maas-api` source; error responses were not
captured from the deployment.

---

### Recipe 8: A user's Vault-stored credential

Use `delegator/vault` when each user has enrolled a downstream PAT or API key
and PPE should retrieve it only for an authorized call. The isolation boundary
is Vault policy, not path naming alone.

Enable Vault JWT auth, bind the role to the same issuer and audience PPE
accepts, and note the auth mount accessor:

```console
vault auth enable jwt
vault write auth/jwt/config \
  oidc_discovery_url=https://idp.example.com/realms/corp \
  bound_issuer=https://idp.example.com/realms/corp
vault auth list -format=json
```

Replace `<jwt-mount-accessor>` below with the `jwt/` accessor returned by
`vault auth list`. The KV v2 policy path must contain `data/`; the PPE plugin
path must not.

```hcl
path "secret/data/agents/{{identity.entity.aliases.<jwt-mount-accessor>.name}}/*" {
  capabilities = ["read"]
}
```

Save the policy as `ppe-user.hcl`, install it, create the role, and enroll
Alice's GitHub token at the corresponding logical path:

```console
vault policy write ppe-user ppe-user.hcl
vault write auth/jwt/role/ppe-user role_type=jwt \
  bound_audiences=ppe user_claim=sub policies=ppe-user ttl=5m
vault kv put -mount=secret agents/alice/github token=ghp_xxx
```

```yaml
plugins:
  - name: github-vault
    kind: delegator/vault
    hooks: [token.delegate]
    capabilities:
      - perform_http
      - read_inbound_credentials
      - read_subject
      - read_claims
    config:
      vault_addr: "https://vault.example.com:8200"
      kv_mount: secret
      secret_path_template: "agents/{{identity}}/github"
      secret_field: token
      outbound_header: Authorization
      scheme_prefix: "token "
      auth:
        user:
          method: jwt
          identity_claim: sub
          mount: jwt
          role: ppe-user

routes:
  - tool: create_github_issue
    authorization:
      pre_invocation:
        - "require(authenticated)"
        - "delegate(github-vault, target: github-api, audience: https://api.github.com, subject: user)"
```

`identity_claim` must name a stable, issuer-asserted principal. `sub` is the
usual choice. Do not use a mutable display name, email address, request label,
or session id. The Vault role's `user_claim` and PPE's `identity_claim` must
resolve to the same path component.

### Recipe 9: A caller workload's Vault-stored credential

A workload can use the same model with its JWT-SVID. Configure the Vault JWT
role's `user_claim` to the SPIFFE claim your issuer provides, bind its audience,
and attach an identity-templated policy to that role. If the alias name is
`spiffe://example.com/agent`, enroll at the exact logical path, including its
slashes:

```console
vault auth enable -path=jwt-spiffe jwt
vault write auth/jwt-spiffe/config \
  oidc_discovery_url=https://spire-oidc.internal:8443 \
  bound_issuer=https://spire-oidc.internal:8443
vault auth list -format=json
```

Use the `jwt-spiffe/` mount accessor in the workload policy:

```hcl
path "secret/data/agents/{{identity.entity.aliases.<jwt-spiffe-mount-accessor>.name}}/*" {
  capabilities = ["read"]
}
```

```console
vault policy write ppe-workload ppe-workload.hcl
vault write auth/jwt-spiffe/role/ppe-workload role_type=jwt \
  bound_audiences=vault user_claim=sub policies=ppe-workload ttl=5m
vault kv put -mount=secret agents/spiffe://example.com/agent/github token=ghp_xxx
```

```yaml
plugins:
  - name: jwt-workload
    kind: identity/jwt
    hooks: [identity.resolve]
    capabilities: [perform_http]
    config:
      role: caller_workload
      credential:
        kind: header
        name: X-Workload-Token
      trusted_issuers:
        - issuer: "https://spire-oidc.internal:8443"
          audiences: ["vault"]
          algorithms: [ES256]
          decoding_key:
            kind: jwks_url
            url: "https://spire-oidc.internal:8443/keys"

  - name: workload-github-vault
    kind: delegator/vault
    hooks: [token.delegate]
    capabilities:
      - perform_http
      - read_inbound_credentials
      - read_workload
    config:
      vault_addr: "https://vault.example.com:8200"
      secret_path_template: "agents/{{identity}}/github"
      outbound_header: Authorization
      scheme_prefix: "token "
      auth:
        caller_workload:
          method: jwt
          identity_claim: spiffe_id
          mount: jwt-spiffe
          role: ppe-workload

routes:
  - tool: create_github_issue
    authentication:
      replace_inherited: true
      steps: [jwt-workload]
    authorization:
      pre_invocation:
        - "delegate(workload-github-vault, target: github-api, audience: https://api.github.com, subject: caller_workload)"
```

The caller-workload JWT-SVID is sent to Vault as the login JWT. A single Vault
delegator may contain separate `user`, `client`, and `caller_workload` auth
entries; each entry selects its own `identity_claim`, mount, and role.
In this example Vault's JWT alias comes from the SVID's `sub`, while PPE's
validated workload slot exposes the same value as `spiffe_id`.

### Recipe 10: A shared credential owned by this workload

For a legacy backend that has one credential owned by this PPE deployment, use
AppRole and a fixed path. Keep the role and secret IDs in environment variables
or mounted secret files rather than policy YAML. Save this policy as
`ppe-legacy.hcl`:

```hcl
path "secret/data/shared/legacy-api" {
  capabilities = ["read"]
}
```

```console
vault auth enable approle
vault policy write ppe-legacy ppe-legacy.hcl
vault kv put -mount=secret shared/legacy-api api_key=replace-me
vault write auth/approle/role/ppe-legacy policies=ppe-legacy token_ttl=5m
vault read auth/approle/role/ppe-legacy/role-id
vault write -f auth/approle/role/ppe-legacy/secret-id
```

```yaml
plugins:
  - name: legacy-vault
    kind: delegator/vault
    hooks: [token.delegate]
    capabilities: [perform_http]
    config:
      vault_addr: "https://vault.example.com:8200"
      secret_path_template: shared/legacy-api
      secret_field: api_key
      outbound_header: X-API-Key
      auth:
        this_workload:
          method: approle
          mount: approle
          role_id_source: { kind: env_var, name: VAULT_ROLE_ID }
          secret_id_source: { kind: file, path: /var/run/secrets/vault/secret-id }

routes:
  - tool: legacy_lookup
    authorization:
      pre_invocation:
        - "delegate(legacy-vault, target: legacy-api, subject: this_workload)"
```

Omitting `scheme_prefix` deliberately produces the bare `X-API-Key` value.

#### Vault delegator configuration

| Field | Meaning / default |
|---|---|
| `vault_addr` | Required Vault base URL. HTTPS is required unless `insecure_http: true`. |
| `kv_mount` | KV v2 mount; default `secret`. |
| `secret_path_template` | Required logical KV path. `{{identity}}` is mandatory when any caller-scoped auth entry is configured. Do not include the KV v2 `data/` segment. |
| `secret_field` | String field containing the downstream credential; default `token`. |
| `outbound_header` | Header used by the downstream transport; default `Authorization`. |
| `scheme_prefix` | Optional exact prefix the host prepends when constructing the outbound header value, such as `"token "` or `"Bearer "`. Unset means bare. A control character fails the load. |
| `timeout_seconds` | Timeout for each Vault request; default `5`. |
| `insecure_http` | Permit `http://` for development; default `false`. |
| `auth.<subject>` | One entry for each allowed `user`, `client`, `caller_workload`, or `this_workload` subject. Missing entries deny. |
| `auth.*.method` | `jwt` or `approle`. |
| `auth.*.identity_claim` | Principal claim/field substituted for `{{identity}}`; required for a templated path. |
| `auth.*.mount` | Auth mount; defaults to `jwt` or `approle`. |
| `auth.*.role` | Vault role for JWT auth. |
| `auth.*.role_id_source`, `secret_id_source` | AppRole credential sources: `env_var`, `file`, or development-only `literal`. |
| `cache.enabled` | Reuse a resolved credential; default `false`. |
| `cache.ttl_seconds` | Reread interval and host-side delegated-token expiry bound; default `300`. |
| `cache.max_entries` | Maximum entries when enabled; default `10000`. |

> **Praxis host compatibility:** `RawDelegatedToken` carries the exact
> `outbound_prefix`, set from `scheme_prefix` by both `delegator/vault` and
> `delegator/oauth`. This repository's reference host and the Praxis policy
> filter from Praxis v0.8.0 write it in front of the token. Earlier Praxis
> releases always write `Bearer` followed by a space, so bare values and other
> schemes such as `token` need Praxis v0.8.0 or later.

#### Vault delegation denial codes

| Code | Meaning |
|---|---|
| `delegation.vault_auth_unconfigured` | No usable auth entry exists for the selected subject. |
| `delegation.vault_auth_failed` | Vault rejected login or returned a malformed login response. |
| `delegation.identity_missing` | The configured identity claim/field was unavailable. |
| `delegation.identity_invalid` | The resolved identity was unsafe for a path. |
| `delegation.unsupported_subject` | The subject variant is unsupported. |
| `delegation.actor_unsupported` | Static credentials cannot record an actor. |
| `delegation.attenuation_unsupported` | A stored credential cannot honor route attenuation. |
| `delegation.permissions_unsupported` | A stored credential cannot prove requested permissions. |
| `delegation.bad_request` | Required request or credential input was absent or invalid. |
| `delegation.no_transport` | The host installed no HTTP transport. |
| `delegation.vault_timeout` | A Vault request timed out. |
| `delegation.vault_unreachable` | Vault could not be reached. |
| `delegation.vault_forbidden` | Vault denied the KV read. |
| `delegation.vault_secret_not_found` | No secret exists at the resolved path. |
| `delegation.vault_field_missing` | The configured field was absent or not a string. |
| `delegation.vault_revoke_failed` | PPE could not revoke the temporary login token; delegation fails closed. |
| `delegation.vault_error` | Vault returned another error or an invalid response. |

#### Vault revocation window

After every KV read attempt, successful or failed, PPE calls Vault
`auth/token/revoke-self`. Revocation is armed before the KV request, so task
cancellation also releases an independent, single-request cleanup operation.
If an awaited revocation fails, PPE returns no downstream credential. This
bounds the lifetime of the temporary Vault login token; it does not revoke the
PAT or API key stored in KV.

With caching enabled, `cache.ttl_seconds` is the maximum interval before PPE
rereads Vault, so a rotated or deleted KV value may remain in memory until that
TTL expires. The same TTL supplies `RawDelegatedToken.expires_at`, including
when caching is disabled. That timestamp is a PPE/host handling bound, not
evidence that the static downstream credential expires at its provider.

### Recipe 11: An agent with a `DPoP`-bound token

When: the agent's own credential should be useless to anyone who copies it,
from a log, a proxy, or a compromised service in between.

**What `DPoP` is.** An ordinary access token is a bearer token: whoever holds
it can use it. `DPoP` binds the token to a key pair the agent holds. When the
agent requests the token, the IdP records the public key's thumbprint in the
token (`cnf.jkt`). On every call the agent then sends, in a `DPoP` header, a
short proof signed with the private key, naming the HTTP method and URL, the
time, a unique id, and a hash of the token. PPE checks the proof against the
key the token names, so a copied token is useless without the private key, and
a copied proof is useless for any other request, after a minute, or a second
time. The key belongs to the agent's application, not to a person. [Binding
tokens to the caller's key](#binding-tokens-to-the-callers-key-dpop) lists
every check, setting and denial code.

**What changes compared with the other options:**

| | Bearer token (Recipes 1, 3) | `DPoP`-bound token (this recipe) | SPIFFE SVID (Recipe 2) |
|---|---|---|---|
| A copied credential works for someone else | yes, until it expires | no, it needs the private key | yes, until it expires |
| What PPE checks on each call | signature, expiry, audience | the same, plus a proof for this exact request | the same, against SPIRE's keys |
| PPE can exchange it downstream (RFC 8693) | yes | no: only the client it was issued to can, with its key | not directly; PPE uses it as a client assertion first |
| What policy can require | `client.*`, `subject.*` | also `client.key_binding == 'dpop'` | `caller_workload.*` |

The third row is the one that shapes the configuration. PPE verifies the
agent's bound token on the way in, but cannot pass it on in a token exchange,
so the downstream token has to come from something else. There are two ways.

**Acting for a user.** The agent sends two tokens: its own `DPoP`-bound token
in `Authorization`, with a proof in the `DPoP` header, and the signed-in user's
token, an ordinary bearer token, in `X-User-Token`. They go to different places:

1. `jwt-agent` verifies the agent's token and its proof, and fills the
   `client` slot, including `client.key_binding`. The agent's token goes no
   further.
2. `jwt-user` verifies the user's token, fills the `subject` slot, and keeps
   the raw token for delegation.
3. `delegate(..., subject: user)` sends the user's token to the IdP as the RFC
   8693 `subject_token`, authenticating as PPE's own client (`ppe`).
4. The IdP returns a `workday-api` token for the user, and PPE attaches it to
   the call to the tool.

PPE is the client that requests the downstream token, the user is who it
speaks for (`sub`), and the agent does not appear in it.

```yaml
plugins:
  - name: jwt-agent
    kind: identity/jwt
    hooks: [identity.resolve]
    capabilities: [perform_http, read_headers]   # read_headers: the proof names the request line
    config:
      role: client
      credential:
        kind: header
        name: Authorization
      trusted_issuers:
        - issuer: "https://idp.example.com/realms/corp"
          audiences: ["ppe"]
          algorithms: ["RS256"]
          decoding_key: { kind: jwks_url, url: "https://idp.example.com/realms/corp/protocol/openid-connect/certs" }
          dpop: { mode: required }               # the agent's token must be bound

  - name: jwt-user
    kind: identity/jwt
    hooks: [identity.resolve]
    capabilities: [perform_http]
    config:
      role: user
      credential:
        kind: header
        name: X-User-Token
      trusted_issuers:
        - issuer: "https://idp.example.com/realms/corp"   # same IdP, its own settings: no dpop
          audiences: ["ppe"]
          algorithms: ["RS256"]
          decoding_key: { kind: jwks_url, url: "https://idp.example.com/realms/corp/protocol/openid-connect/certs" }

  - name: workday-oauth
    kind: delegator/oauth
    hooks: [token.delegate]
    capabilities: [perform_http, read_inbound_credentials]
    config:
      token_endpoint: "https://idp.example.com/realms/corp/protocol/openid-connect/token"
      client_id: "ppe"
      client_secret_source: { kind: env_var, name: IDP_CLIENT_SECRET }

global:
  authentication: [jwt-agent, jwt-user]

routes:
  - tool: get_compensation
    authorization:
      pre_invocation:
        - "require(role.hr)"
        # subject: user (the default, written out): exchange the user's token
        # from X-User-Token. The agent's bound token cannot be exchanged.
        - >-
          delegate(workday-oauth, target: workday-api, audience: workday-api,
          permissions: [read_compensation], subject: user)
```

Each resolver has its own issuer settings, so one IdP can be trusted with `DPoP`
for the agent's token and without it for the user's. The proof is checked
against the token in the agent resolver's own header, so the user resolver
never reads it.

This works only while the user's token is not itself bound to the agent's key.
`DPoP` binds a token to whichever application requested it, so if the agent
obtained the user's token through its own `DPoP`-bound client, that token is
bound too, PPE cannot exchange it, and only the second option remains. The
user's token is also still a bearer token: the binding protects the agent's
credential, not the user's. Naming the agent as the actor in the exchange
(Recipe 6) does not help here, because the IdP checks the actor token's binding
and only the agent can prove it.

**Acting as itself.** With no user, PPE gets the downstream token on its own
credential, as in Recipe 3, after verifying the agent. With the plugins above,
a route for it:

<!-- validate: fragment -->
```yaml
routes:
  - tool: sync_directory
    authentication:
      replace_inherited: true
      steps: [jwt-agent]                         # the agent alone, no user token
    authorization:
      pre_invocation:
        - "delegate(workday-oauth, target: workday-api, audience: workday-api, subject: this_workload)"
```

Here PPE requests the downstream token with `client_credentials` on its own
client, and the token speaks for PPE (`sub` is PPE's service account). Neither
the agent's token nor any user token is sent to the IdP.

In both variants the agent is verified on the way in and governed by policy, but
it is not named in the downstream token, because its bound token is the one
credential PPE cannot pass on. A tool that needs to know which agent called has
to be told separately, for example with an
[assertion](../reference/assertions.md) built from the agent's verified
identity.

**Requiring the binding per route.** With `mode: required`, every token from
that issuer is already bound when policy runs, so a route needs nothing more.
During a rollout, `mode: optional` lets bearer tokens through, and a route can
still insist on a bound token for its own calls:

<!-- validate: apl-predicate -->
```text
client.key_binding == 'dpop'
```

Used as `require(client.key_binding == 'dpop')`, it denies a bearer token,
because `client.key_binding` is set only after a proof verifies.

Tested: inbound verification against Keycloak 26.8 (`dpop_live`, see
[Testing](testing.md)); the delegation legs are those of Recipes 1 and 3.

---

### Recipe 12: A Kubernetes token, reviewed by the API server

`identity/kubernetes-token-review` sends the caller's token to the
[TokenReview] API and maps the user the cluster names.

**Use this when** a caller presents a token only the cluster can vouch for: a
legacy Secret-based ServiceAccount token, which never expires and is revoked
only by deleting its Secret; a bound token that must stop working soon after
its pod is deleted, within the revocation window described below; or a token
the cluster authenticates through a webhook or maps through its OIDC settings.
It also returns the user's groups, which a ServiceAccount JWT does not carry.

**Prefer instead** `identity/jwt` against the cluster's issuer for projected
ServiceAccount tokens. It verifies them locally, with no call to the API server
per request. It still needs the cluster's JWKS, fetched at startup and on
refresh, and keeps the last key set if a refresh fails. The issuer discovery
and JWKS must be reachable from PPE: managed clusters publish them, and a
self-managed one grants access with a binding for `system:unauthenticated`. It
sees only the namespace and ServiceAccount, not groups. Treat legacy tokens
as something to migrate off rather than a reason to keep this path: they never
expire, and Kubernetes now removes unused ones.

```yaml
plugins:
  - name: k8s-identity
    kind: identity/kubernetes-token-review
    hooks: [identity.resolve]
    capabilities: [perform_http]
    config:
      credential:
        kind: header
        name: Authorization
      prefix: "Bearer "
      api_server:
        url: https://kubernetes.default.svc
        reviewer_token:
          kind: file
          path: /var/run/secrets/kubernetes.io/serviceaccount/token
          refresh_secs: 60
        timeout_secs: 5
      audiences: [praxis-gateway]
      record_map:
        subject:
          id: username
          roles: groups
      cache:
        ttl_secs: 30
        negative_ttl_secs: 5

global:
  authentication: [k8s-identity]
```

**PPE's own identity.** The reviewer token authenticates PPE to the API server,
and that identity needs `create` on `tokenreviews`. The built-in
`system:auth-delegator` ClusterRole grants it. A `file` token is read again once
`refresh_secs` has passed, so a projected ServiceAccount token rotates without a
restart. Outside the cluster, use `kind: env` with a variable `name`, holding a
long-lived token for a dedicated reviewer ServiceAccount.

**Trust.** The bundled `HyperTransport` trusts public CA roots and has no
custom-CA setting. A private cluster CA requires a host-installed
`HttpTransport` configured to trust that CA. The URL must be `https://`,
because the reviewer token travels on it.

**Audiences.** With `audiences` set, the API server authenticates the token
only for one of them, and the answer must name one in `status.audiences`.
Without it, any token the cluster accepts for its own API signs a caller in,
including one minted to call the API server, and the resolver logs a warning
at load. Legacy Secret-based tokens authenticate only for the API server's own
audience, so a deployment that serves them leaves `audiences` unset.

**The record.** `status.user` is what `record_map` reads: `username`, `uid`,
`groups` and `extra`. ServiceAccount groups contain `:`, so use the canonical
set rather than a `role.` path:

<!-- validate: apl-predicate -->
```apl
require(subject.roles contains "system:serviceaccounts:team-a")
```

#### Denial codes

| Code | Means |
|---|---|
| `auth.missing_credential` | nothing at the configured location |
| `auth.token_unauthenticated` | the API server did not authenticate the token, or not for a configured audience |
| `auth.token_expired` | the token's own `exp` has passed, although the API server accepted it |
| `auth.directory_unavailable` | the API server could not answer, or refused the reviewer token (`401`, `403`) |
| `auth.mapping_failed` | the review resolved and the map could not project it |

#### The revocation window

Every request is reviewed unless `cache` is set. With it, a deleted pod or
Secret keeps authenticating until the entry expires (`cache.ttl_secs`), except
that an answer for a JWT never outlives the token's own `exp`. The API server
caches its own answers too: a token it authenticated recently keeps passing
for about 10 seconds after its Secret is deleted. The revocation window for a
legacy token is therefore `cache.ttl_secs` plus that, so keep the TTL short.
Negative caching can also delay recovery from an authenticator failure by
`negative_ttl_secs`.

Tested: end to end through Praxis against Kubernetes 1.35 (kind), with
projected and legacy ServiceAccount tokens. A team-a token reached the
backend, a team-b token was denied by the role check, and a default-audience
token, a legacy token under a custom audience, an unknown token and a legacy
token whose Secret was deleted were each refused as
`auth.token_unauthenticated`. The API server's answers are the test suite's
fixtures.

[TokenReview]: https://kubernetes.io/docs/reference/kubernetes-api/authentication-resources/token-review-v1/

---

### Recipe 13: An opaque OAuth token, authenticated by introspection

Use `oauth/introspection` as a resolver when callers present OAuth access
tokens PPE cannot verify by itself, such as opaque reference tokens. On each
request it asks the issuer about the token through
[RFC 7662](https://www.rfc-editor.org/rfc/rfc7662) introspection and maps the
answer onto an identity slot with the same claim mapper `identity/jwt` uses.
The same plugin can also be the route's [revocation checker](#revocation).

```yaml
plugins:
  - name: kc-introspect
    kind: oauth/introspection
    hooks: [identity.resolve, revocation.check]
    capabilities: [perform_http, read_inbound_credentials]
    config:
      issuer: https://keycloak.example/realms/demo
      introspection_endpoint: https://keycloak.example/realms/demo/protocol/openid-connect/token/introspect
      client_id: ppe-introspect
      client_secret_source: { kind: env_var, name: PPE_INTROSPECT_SECRET }
      cache_ttl_seconds: 10
      identity:
        role: user
        audiences: [mcp-gateway]

global:
  authentication: [kc-introspect]
  revocation: [kc-introspect]
```

The `identity:` block is what makes the plugin a resolver. The load fails if
the plugin declares `identity.resolve` without the block, or has the block
without declaring the hook. As a resolver, the plugin has to run with
`mode: sequential` and `on_error: fail`. The connection settings are the
checker's; see [The introspection checker](#the-introspection-checker).

| Key under `identity:` | Default | Meaning |
|---|---|---|
| `role` | `user` | the slot the token fills: `user`, `client` or `workload` |
| `credential` | `{ kind: header, name: authorization }` | where the token sits; a `query_param` location needs the `read_query` capability |
| `prefix` | `"Bearer "` | what the value must start with; the auth scheme is removed before the token is sent. `null` accepts any value |
| `record_map` | `identity/jwt`'s `standard` map | response fields onto the slot, as in [Reading claims](#reading-claims-the-way-your-idp-writes-them) |
| `claims` | keep all | which response fields the identity's claims bag keeps |
| `audiences` | required | the response's `aud` must name one of them |
| `skip_audience_validation` | `false` | accept any `aud`, for an issuer that omits it; refused together with `audiences` |
| `leeway_seconds` | `0` | clock-skew tolerance for `exp` and `nbf` |

The resolver accepts the token only if the issuer answers `active: true`,
`exp` has not passed, and `nbf` has been reached. An `iss` in the answer must
match `issuer`, and the answer's `aud` must name one of `audiences`; an answer
with no `aud` is refused.

`audiences` is required, as it is for `identity/jwt`. An active answer only
says the issuer minted the token, not that it was minted for this service, so
without an audience a token the same issuer minted for any other client is
accepted. RFC 7662 makes `aud` optional, and some issuers never send it. For
those, set `skip_audience_validation: true` to accept the answer whatever its
audience. The load fails if the block sets neither, or both.
The standard map reads `sub` into `subject.id` and `scope` into
`subject.permissions`, and `client_id` into `client.client_id` for
`role: client`.

The resolver declines a value without the configured prefix, and a JWT whose
`iss` names a different issuer, so another resolver for the same `role:` can
take it. Neither is sent to the endpoint. Every other value at the location
is sent, opaque or not. If two IdPs issue opaque tokens to the same header,
each one's tokens reach the other's endpoint, so give each its own route or
credential location.

The token is kept for later plugins under its role, with `issuer` recorded
as the issuer that vouched for it. A delegator can exchange it, and the
checker can cover it even though an opaque token carries no `iss`. Listing
the plugin under both `authentication:` and `revocation:` with a cache
means the check right after authentication reuses the same answer. The
checks before dispatch and before release ask again once that answer
expires.

`cache_ttl_seconds` is the window for both uses. A token revoked at the
issuer keeps authenticating until its cached answer expires, and never past
the answer's `exp`. The default, `0`, asks the issuer on every request.

A route's `authentication:` list runs every resolver in order, and
`identity/jwt` denies a token that is not a JWT. So this resolver and
`identity/jwt` cannot read the same header on one route yet: whichever runs
second sees the other's tokens. Put them on separate routes or credential
locations until [#379](https://github.com/praxis-proxy/policy/issues/379)
adds a way to pick one method per request. The same holds for
`identity/kubernetes-token-review`, which sends every value carrying its
prefix to the API server.

#### Introspection denial codes

| Code | Means |
|---|---|
| `auth.missing_credential` | nothing at the configured location |
| `auth.empty_credential` | the location held an empty value |
| `auth.malformed_credential` | the location held a value that could not be read |
| `auth.token_inactive` | the issuer says the token is not active: unknown, expired or revoked, which RFC 7662 does not distinguish |
| `auth.token_expired` | the answer's `exp` has passed |
| `auth.token_not_yet_valid` | the answer's `nbf` has not been reached |
| `auth.untrusted_issuer` | the answer names another issuer |
| `auth.audience_mismatch` | the answer's `aud` names none of `audiences` |
| `auth.introspection_unavailable` | the endpoint timed out, failed, answered other than 200, or sent a body that is not an RFC 7662 answer |
| `auth.mapping_failed` | the map produced no identity from the answer |

Tested: unit tests against a fake transport only. The recipe has not been run
against a live IdP.

---

### Recipe 14: A username and password, verified against a directory

Use `identity/basic` when a caller sends `Authorization: Basic` ([RFC 7617]).
The resolver decodes the user-id and password, looks the user-id up, verifies
the password against a stored hash, and projects the record into the same
identity attributes as `identity/jwt`. It needs the `basic` feature.

Basic sends the password itself on every request, and base64 is not
encryption ([RFC 7617 Section 4]). Serve every route that accepts it over
TLS. There is no session, so with a file directory every request pays a
full password verify.

**`.htpasswd` file:** the minimal case. It needs no `record_map`, because the
verified user-id becomes `subject.id`:

<!-- evaluate: basic-htpasswd -->
```yaml
plugins:
  - name: ops-basic
    kind: identity/basic
    hooks: [identity.resolve]
    config:
      realm: "ops"
      credential:
        kind: header
        name: Authorization
      provider:
        kind: htpasswd
        path: /etc/ppe/htpasswd
        refresh_secs: 30
        max_staleness_secs: 300

global:
  authentication: [ops-basic]
```

Create the file with Apache's `htpasswd`, which prompts for the password
without echoing it, then make it readable only by the PPE user:

```console
htpasswd -c -B -C 12 /etc/ppe/htpasswd alice
htpasswd -B -C 12 /etc/ppe/htpasswd bob
chmod 0600 /etc/ppe/htpasswd
```

Use the same scheme and cost for every line. A file whose records differ in
cost fails at load, because a cheaper record would verify faster than an
unknown user and so reveal that the user-id exists. bcrypt, argon2,
sha256crypt (`$5$`) and sha512crypt (`$6$`) are accepted. apr1 (`$apr1$`)
and `{SHA}` are refused at load, with a message naming the schemes to
re-hash to. DES-crypt and plaintext are refused at load too.

`realm` is required. It names the protection space in the challenge, and a
client's saved credentials are keyed on it.

**YAML user file:** when a policy needs roles, teams or an expiry date,
which an `.htpasswd` line cannot carry:

```yaml
plugins:
  - name: ops-basic
    kind: identity/basic
    hooks: [identity.resolve]
    config:
      realm: "ops"
      credential:
        kind: header
        name: Authorization
      provider:
        kind: user_file
        path: /etc/ppe/users.yaml
        refresh_secs: 30
        max_staleness_secs: 300
      record_map:
        subject:
          id: user_id
          roles: roles

global:
  authentication: [ops-basic]
```

The file format, and what fails at load, is in
[Choosing a Basic directory](../reference/builtins.md#choosing-a-basic-directory).

**HTTP verification service:** when the passwords live in a service, not in
a file. PPE posts the user-id and password as two JSON fields and takes the
service's answer as the record:

```yaml
plugins:
  - name: ops-basic
    kind: identity/basic
    hooks: [identity.resolve]
    capabilities: [perform_http]
    config:
      realm: "ops"
      credential:
        kind: header
        name: Authorization
      provider:
        kind: http
        url: https://verify.internal/v1/basic
        cache:
          ttl_secs: 30
      record_map:
        subject:
          id: user_id
          roles: roles

global:
  authentication: [ops-basic]
```

The request and response contract, `service_auth` for a service that wants a
credential of its own, and the cache keys are in
[Delegating verification over HTTP](../reference/builtins.md#delegating-verification-over-http).

#### TLS, and the one exception

The `http` provider's URL must be `https://`. `allow_cleartext: true` admits
`http://`, and it is meant only for a loopback link or one a service mesh
already encrypts. Elsewhere it has two costs. Every password crosses the
network in the clear, so anything on the path can read every credential the
link carries. The answer crosses the same unprotected path too, so anything
that can rewrite it can send back `valid: true` for a password the service
never checked. That is a full authentication bypass, not only a disclosure.

#### What the host must do

The resolver verifies the credential and stops there. The embedding host
owns four things that keep the password from leaking:

- **Render the challenge.** A denial from this resolver carries
  `proto_error_code` 401 and a `WWW-Authenticate: Basic realm="ops"` value
  in the violation's details, under `http.headers`. Nothing in Policy writes
  either to the wire, so a client gets no 401 or prompt until the host does.
- **Remove the credential header before forwarding.** A successful resolve
  leaves `Authorization` on the request, because the identity hook cannot
  change the request. Strip it before the request reaches an upstream, or
  that upstream receives a password it can replay.
- **Redact it** from access logs, traces and request dumps. If the
  credential is configured on a header other than `Authorization`, redact
  that header.
- **Authenticate the link to the verification service.** For the `http`
  provider, the host's transport must authenticate both ends of the
  connection and pin the trust roots that verify the service. The plugin
  cannot do this: its config has no TLS field, because the transport belongs
  to the host. Restrict who can reach the service as well. Any other client
  that can call it can test user-ids and passwords directly, where this
  resolver's failure limit never sees the attempts.

[What Basic asks of the host](../reference/builtins.md#what-basic-asks-of-the-host)
covers these duties in more detail, including the client host the failure
limit is scoped to.

#### What it costs

With `htpasswd` or `user_file`, each request pays one password verify, and
so does an unknown user-id: a miss runs a full dummy verify, so it costs the
same as a wrong password. The `http` provider does the verify at the service
instead, and a cached answer skips the service call. Measured
with `make bench` (`basic_verify`) on an Apple M5 Max laptop on 2026-12-01:

| Stored hash | One verify |
|---|---|
| sha512crypt, 5,000 rounds (the format's default) | 0.7 ms |
| argon2id, 19,456 KiB, 2 passes | 10 ms |
| sha512crypt, 100,000 rounds | 14 ms |
| bcrypt, cost 10 | 40 ms |
| bcrypt, cost 12 | 160 ms |

Decoding the header and probing the index take about 0.2 µs together, at
100 records or at 100,000. The hash is the whole cost. Run the bench on your
own hardware before choosing a cost.

Verification runs off the async worker. At most
`max_concurrent_verifications` (default 32) verifications run at once, and
a request beyond that denies as `auth.directory_unavailable` instead of
queueing. Parameters above the provider's `limits` ceilings fail at load, so
an extreme cost factor in a file cannot slow every login.

#### Repeated failures

`failure_limit` counts failures per user-id, scoped to the client host when
the host supplies one, and denies as `auth.too_many_failures` once the
budget is spent (default 100 failures per 300 seconds). The counters live in
process memory. With several replicas, each keeps its own budget, and one
password tried across many user-ids never fills any single counter. Put a
shared or edge rate limit in front for both. See
[Repeated failures](../reference/builtins.md#repeated-failures).

The `http` provider's service has two jobs of its own. It must spend the
same work on an unknown user as on a wrong password, or its response time
reveals which user-ids exist. It must also apply its own failure limit.

#### The revocation window

A password changed or a user removed in a file keeps working until the next
successful reload (`refresh_secs`). If reloads keep failing, the previous
index serves until `max_staleness_secs`, and then every lookup denies as
`auth.directory_unavailable`. With the `http` provider, `cache.ttl_secs` is
the window: a password changed at the service keeps working here until its
cached entry expires.

The file holds hashes, not passwords, but a copy can still be cracked
offline. Do not make it world-readable.

#### Limits of this version

- **One Basic resolver per route.** Basic has no sub-scheme to tell two
  directories apart, so two `identity/basic` resolvers on one route would try
  each directory in turn, and the result would depend on their order. The
  configuration loads, but it is not supported.
- **Not on MCP routes.** The 401 travels in `proto_error_code`, which an MCP
  host reads as a JSON-RPC error code.
- **A route's `response:` block does not apply.** The block decorates
  authorization denials. An identity denial keeps this resolver's 401 and
  challenge.
- **A credential under another scheme gets no challenge.** A `Bearer` token
  sent to a route with only a Basic resolver is declined rather than denied,
  so that a Basic and a Bearer resolver can share one `Authorization`
  header. When no resolver for the Basic resolver's `role:` fills its slot,
  the engine denies as `auth.unrecognized_credential` itself. That denial
  carries no `WWW-Authenticate`.

#### Basic denial codes

| Code | Means |
|---|---|
| `auth.missing_credential` | nothing at the configured header |
| `auth.empty_credential` | the header held `Basic` and nothing after it, or an empty user-id or password |
| `auth.ambiguous_credential` | the header appeared more than once |
| `auth.malformed_credential` | not base64, not UTF-8, no colon, a control character, or over a length ceiling |
| `auth.invalid_credentials` | the user-id is unknown or the password is wrong; one code for both, so a client cannot tell which |
| `auth.credential_expired` | a record matched and its `expires_at` has passed |
| `auth.too_many_failures` | the failure limit for this user-id is spent |
| `auth.directory_unavailable` | the directory could not answer, the index is past `max_staleness_secs`, or verification is at capacity |
| `auth.mapping_failed` | a record resolved and the map could not project it |

Tested: the minimal `.htpasswd` block above is loaded and sent a Basic
credential by the documentation tests. The `http` provider is tested against
a fake transport only. Whether the 401 and the challenge reach a client
depends on the host, and no host in this repository renders them.

[RFC 7617]: https://datatracker.ietf.org/doc/html/rfc7617
[RFC 7617 Section 4]: https://datatracker.ietf.org/doc/html/rfc7617#section-4

### Recipe 15: MaaS API keys and Kubernetes tokens on one route

RHOAI MaaS callers present an API key as a bearer token or in `x-api-key`, and
cluster workloads present a Kubernetes token as a bearer token. A
`first_applicable:` group sends each request to the one resolver its
credential belongs to. See [Choosing a method per
request](#choosing-a-method-per-request) for the rules.

```yaml
plugins:
  - name: maas-key-bearer
    kind: identity/api-key
    hooks: [identity.resolve]
    capabilities: [perform_http]
    config:
      credential:
        kind: header
        name: Authorization
      prefix: "Bearer "
      provider:
        kind: http
        url: "https://maas-api.example.com/internal/v1/api-keys/validate"
        timeout_secs: 5
      record_map:
        subject:
          id: username
          roles: groups

  - name: maas-key-header
    kind: identity/api-key
    hooks: [identity.resolve]
    capabilities: [perform_http]
    config:
      credential:
        kind: header
        name: x-api-key
      provider:
        kind: http
        url: "https://maas-api.example.com/internal/v1/api-keys/validate"
        timeout_secs: 5
      record_map:
        subject:
          id: username
          roles: groups

  - name: cluster-token
    kind: identity/kubernetes-token-review
    hooks: [identity.resolve]
    capabilities: [perform_http]
    config:
      credential:
        kind: header
        name: Authorization
      prefix: "Bearer "
      api_server:
        url: https://kubernetes.default.svc
        reviewer_token:
          kind: file
          path: /var/run/secrets/kubernetes.io/serviceaccount/token
      record_map:
        subject:
          id: username
          roles: groups

global:
  authentication:
    - first_applicable:
        fills: subject
        steps:
          - id: bearer-key
            when: "http.authorization.scheme == 'bearer' & http.authorization.credentials starts_with 'sk-oai-'"
            do: [maas-key-bearer]
          - id: header-key
            when: "exists(http.request_headers['x-api-key'])"
            do: [maas-key-header]
          - id: cluster
            when: "http.authorization.scheme == 'bearer'"
            do: [cluster-token]
```

| Request | Branch | Result |
|---|---|---|
| `Authorization: Bearer sk-oai-good` | `bearer-key` | allowed as the key's owner |
| `Authorization: Bearer sk-oai-bad` | `bearer-key` | denied; TokenReview is not tried |
| `Authorization: bearer   sk-oai-bad` | `bearer-key` | denied; the scheme is matched without case and the spaces are skipped, as the resolver's `prefix:` does |
| a bad bearer API key and a valid `x-api-key` | `bearer-key` | denied; the bearer key wins by order |
| `x-api-key: sk-oai-good`, no `Authorization` | `header-key` | allowed |
| `Authorization: Bearer eyJ…` | `cluster` | TokenReview decides |
| neither header, or `Authorization: Basic …` | none | `auth.unrecognized_credential`, naming `subject` |

The two API key resolvers differ only in where they read the key. One resolver
reading both headers would repeat the conditions' search in the plugin, and the
two could drift. A bearer API key takes precedence over `x-api-key`, as MaaS
specifies; any other bearer token yields to `x-api-key`, because TokenReview is
the last branch.

To admit a request with none of these credentials, end the group with an
unconditional branch. Without one, the request is denied. An anonymous
fallback fills no subject, so it also needs `fills: subject` removed.

`cluster-token` needs the same deployment as Recipe 12's resolver: PPE's
reviewer identity needs `create` on `tokenreviews`, a private cluster CA needs a
host-installed transport that trusts it, and `audiences` decides which tokens
sign a caller in. See [Recipe 12](#recipe-12-a-kubernetes-token-reviewed-by-the-api-server).

To refuse a request that carries two of these credentials rather than choose
one by order, add `exclusive: true` and keep the conditions from overlapping:

<!-- validate: fragment -->
```yaml
global:
  authentication:
    - first_applicable:
        fills: subject
        exclusive: true
        steps:
          - id: bearer-key
            when: "http.authorization.scheme == 'bearer' & http.authorization.credentials starts_with 'sk-oai-'"
            do: [maas-key-bearer]
          - id: header-key
            when: "exists(http.request_headers['x-api-key'])"
            do: [maas-key-header]
          - id: cluster
            when: "http.authorization.scheme == 'bearer' & !(http.authorization.credentials starts_with 'sk-oai-')"
            do: [cluster-token]
```

The rows with one credential are unchanged. A bad bearer API key with a valid
`x-api-key`, and a Kubernetes token with an `x-api-key`, are now denied
`auth.ambiguous_credential` before either resolver runs. See [Refusing two
credentials for one slot](#refusing-two-credentials-for-one-slot).

Tested: `crates/ppe-apl-runtime/tests/conditional_authentication_e2e.rs` runs
both tables through `invoke_named` with scripted resolvers in place of the
directory and the API server.

## Reading claims the way your IdP writes them

The JWT identity plugin infers a subject from a token's claims. Which
claims, and where they sit, differs by IdP, so the mapping is
configuration rather than something to patch a crate for.

Name one of the five shipped presets:

<!-- validate: fragment -->
```yaml
claim_mapper: keycloak       # standard | keycloak | auth0 | cognito | ibmverify
```

Or write the map inline, with candidate paths tried in order:

<!-- validate: fragment -->
```yaml
claim_map:
  subject:
    roles:
      paths:
        - realm_access.roles
        - resource_access.my-api.roles
      merge: union             # first_match (default) | union
    permissions:
      paths:
        - { path: permissions, array_only: true }
        - scope
      split: whitespace        # break a delimited string into elements
      on_missing: deny         # ignore (default) | deny
```

`.` separates path segments and `\` escapes one; every other
character, `:` and `/` included, is a literal. `cognito:groups` is
one segment written plainly, and escaping the colon is rejected rather
than quietly accepted. A field whose candidates all miss is left empty
and logged, naming every path tried; `on_missing: deny` makes that a
refusal instead.

### Extending a preset

Set both, and the inline map extends the preset rather than replacing it. Per
section (`subject`, `client`, `workload`), a field the inline map sets replaces
the preset's field whole, candidates included; `null` removes the preset's
field; fields and sections it does not mention keep the preset's. The merged
map is validated like any inline map, and a fault fails the load naming the
preset it extends. This adds Keycloak per-client roles while keeping the
preset's anchor and permissions:

<!-- validate: fragment -->
```yaml
claim_mapper: keycloak
claim_map:
  subject:
    roles:                     # replaces the preset's roles field
      paths:
        - { path: realm_access.roles, array_only: true }
        - { path: resource_access.my-api.roles, array_only: true }
      merge: union
    teams: groups              # a field the preset omits
```

Each preset records what it omits. The Keycloak preset maps
`realm_access.roles`; roles under `resource_access.<client-id>.roles` need an
extending map because the client ID varies by deployment. Auth0 roles also need
one because their namespace is deployment-specific. Presets leave
fields empty rather than assign the wrong concept: Keycloak's `groups` can
contain realm roles, and Cognito's `cognito:roles` contains IAM role ARNs.
The `ibmverify` preset accepts scalar or array values for tenant-provisioned
roles, teams, permissions, client roles, and authorized scopes. Verify can emit
a scalar when one value is present; the `standard` preset reads these collections
as arrays and would leave a scalar value empty.

Naming no mapper resolves to `standard`, so an existing configuration
is unaffected.

### Gating on which IdP minted a token

Registered claims are dropped from the policy-visible bag by default.
That left a deployment trusting several issuers unable to gate on
which one signed. `claims:` overrides that, and is a sibling of both
the preset and the inline map:

<!-- validate: fragment -->
```yaml
claim_mapper: keycloak
claims:
  include: [iss]               # keep one the inference drops
  exclude: [internal_debug]    # drop an otherwise-visible claim
```

`claim.iss` is then readable from policy. Both lists take top-level
claim names, since the bag is keyed by name: a dotted entry is refused
at load rather than matching nothing, and a claim whose own name holds
a dot is written with `\.`. A `role: caller_workload` resolver carries
no claims bag and says so at load rather than ignoring the setting.

### Taking the session from a token claim

Session-scoped state, such as [Session Taint](../apl/tainting.md), is keyed by
the subject's session id when the host supplies none. The claim map's
`subject.session_id` field says which claim holds it, and every preset reads
`session_id`. Keycloak signs the login session into the OIDC `sid` claim of its
access tokens instead, so extend the preset. Check which claim your IdP puts
the session in, and whether it reaches access tokens or only ID tokens:

<!-- validate: fragment -->
```yaml
claim_mapper: keycloak
claim_map:
  subject:
    session_id: sid            # or [session_id, sid], first non-empty wins
```

The first candidate holding a non-empty string becomes the subject's session
id. A token with none still resolves: the field stays empty and the session
falls back to one derived from the identity. `session_id` holds one value, so
`merge: union`, `split` and `on_missing: deny` are refused, and only the
`subject` section accepts it. Mapping it leaves the claims bag alone: `sid` and
`session_id` stay ordinary claims, so `claims: {exclude: [sid]}` hides
`claim.sid` from policy without changing the session. The session id travels
with the subject: a plugin that can read the subject sees it without
`read_claims`.

The field is not JWT-only. `oauth/introspection` and `identity/api-key` map it
through `record_map`, which uses the same compiler. An introspection answer
for an opaque token can carry the login's `sid`; an API-key record can carry a
per-key field, so separate automation jobs under one account keep separate
taint histories:

<!-- validate: fragment -->
```yaml
record_map:
  subject:
    id: user
    session_id: job            # one value per key in the directory
```

`session_id` is mapped only from data the engine verified or looked up itself:
a signed token, the authorization server's answer, or the operator's key
directory. Never from the request. Whoever controls that source decides where
sessions begin and end: a new login, or switching to another key, starts a
different session-scoped history.
[#217](https://github.com/praxis-proxy/policy/issues/217) tracks a scope
that follows the subject across sessions.

Every route must take the session id from the same place, or one login holds
a separate session on each route and a label tainted on one is not seen on
another. An `authentication:` step's `config:` replaces each top-level key it
sets, so an override that sets `claim_map` (or `record_map`) without repeating
`subject.session_id` drops it. The load refuses an override whose session id
mapping differs from the plugin's own; repeat the mapping in the override.
Conditional authentication that picks different resolvers for one user, say
a JWT on one branch and an API key on another, splits sessions the same way
when the resolvers map the session id differently, and the load does not catch
it: map it alike in each, or accept that each credential keeps its own history.

## Binding tokens to the caller's key (DPoP)

The reference for `DPoP` (RFC 9449) in `identity/jwt`: settings, checks, the
policy view, denial codes and limits. For what `DPoP` is, how it compares with
bearer tokens and SVIDs, and how to delegate when the caller's token is bound,
start with [Recipe 11](#recipe-11-an-agent-with-a-dpop-bound-token).

Turn it on per trusted issuer. The plugin must hold `read_headers`, because the
proof is checked against the request line; without it the plugin refuses to
load.

<!-- validate: fragment -->
```yaml
- name: jwt-agent
  kind: identity/jwt
  capabilities: [perform_http, read_headers]
  config:
    trusted_issuers:
      - issuer: https://idp.example.com/realms/agents
        audiences: [gateway]
        algorithms: [RS256]
        decoding_key: { kind: jwks_url, url: https://idp.example.com/realms/agents/protocol/openid-connect/certs }
        dpop:
          mode: required            # off (default) | optional | required
          algorithms: [ES256]       # proof algorithms; asymmetric only
          iat_window_seconds: 60    # how old or early a proof may be (max 300)
          # external_base_url: https://api.example.com   # behind a proxy
```

| Mode | Unbound token | Bound token (`cnf.jkt`) |
|---|---|---|
| `off` | accepted as bearer | accepted as bearer; the `DPoP` scheme is refused |
| `optional` | accepted as bearer | needs the `DPoP` scheme and a valid proof |
| `required` | denied | needs the `DPoP` scheme and a valid proof |

A bound token presented with the `Bearer` scheme is denied in either checking
mode, as RFC 9449 requires, even if a proof is attached. So is a token whose
`cnf` carries no usable `jkt`, such as one bound to a certificate: it is bound in
a way this check cannot verify, and accepting it as a bearer token would drop the
binding.

With `mode: off` the binding is not checked at all, and a bound token presented
as `Bearer` is accepted like any other. A token stolen from a client of a
`DPoP`-checking issuer therefore works without its key wherever the same issuer
is trusted with `off`. Turn checking on for every entry of an issuer whose
tokens are bound.

The proof is checked for: type `dpop+jwt`; an accepted algorithm; a public key in
its header, with no private members; that key's RFC 7638 thumbprint equal to
`cnf.jkt`; its signature; `htm` equal to the request method; `htu` equal to the
request URL (scheme and host compared case-insensitively, default port, query
and fragment ignored); `iat` within the window; `ath` equal to the token's
hash; and a `jti` not seen before.

Behind a proxy that changes the scheme, host or port, set `external_base_url` to
the URL clients address; `htu` is then compared against it plus the request
path. Without it the URL is rebuilt from the host's request scheme, host and
path, and a host that supplies neither denies every bound token.

A verified binding is recorded on the identity the token filled, so a route
can require it for one credential and not another:

<!-- validate: apl-predicate -->
```text
subject.key_binding == 'dpop'
```

`subject.key_binding` (`client.key_binding`, `caller_workload.key_binding`)
names the proof method, and `…_thumbprint` what the token is bound to: for
`dpop`, the RFC 7638 thumbprint of the key. The method is the only one today;
the value is an open name so a certificate-bound method can follow, and its
thumbprint would be the certificate's, so compare a thumbprint together with
the method:

<!-- validate: apl-predicate -->
```text
subject.key_binding == 'dpop' & subject.key_binding_thumbprint in data.agents.approved_keys
```

The thumbprint is not a secret. It is a hash of a public key that travels in
every proof, so it is safe to log, and it is the stable handle for pinning an
agent to registered keys, blocking a leaked key, or correlating requests across
token refreshes. Treat it like `subject.id` for retention: it identifies the
key's holder. Both are absent for a token
accepted without a proof, including a token whose `cnf` was never checked
because the issuer's mode is `off`. `cnf.jkt` itself reaches policy as
`claim.cnf.jkt`, but that is the issuer's statement, not proof that the caller
holds the key.

### DPoP denial codes

| Code | Means |
|---|---|
| `auth.dpop_missing` | a bound token without a proof, a bound token sent without the `DPoP` scheme, or an unbound token where binding is required |
| `auth.dpop_invalid` | a malformed proof or one failing a check above, a `cnf` with no usable `jkt`, or the `DPoP` scheme to an issuer with `mode: off` |
| `auth.dpop_key_mismatch` | the proof is signed by a key other than the one the token is bound to |
| `auth.dpop_replay` | the proof's `jti` was already used |
| `auth.dpop_replay_unavailable` | the replay store could not answer, or this key already has its quota of live proofs; the proof is not accepted unchecked |
| `auth.config_error` | the host supplied no request line, method, or path, or no scheme and host with no `external_base_url` set |

### The replay window

The default factory remembers each accepted `jti` in this process's memory
for twice the `iat` window plus one second after first use (121 seconds with
the default window). This also covers a proof first seen near the end of one
gateway's window and later seen by a gateway whose clock is behind.

The default factory keeps one store per configured `issuer`, the string in a
`trusted_issuers` entry, and every resolver it builds that trusts the issuer
shares that issuer's store: the plugin's base instance, each route
`authentication:` step with its own `config:`, and the resolvers of a later
engine built on a policy reload. A resolver that trusts several issuers uses
the store of the issuer whose entry accepted the token. MCP tools share one
URL, so a proof for one tool passes every other tool's `htu` check; the shared
store makes it a replay on all of them, not once per instance. Sharing is safe
whatever an override changes. Entries are keyed by issuer, signing key and
`jti`, and a proof for another issuer, method or URL fails before it reaches
the store. Each `jti` is kept for the window of the resolver that accepted it
first, so give overrides of one issuer the same `iat_window_seconds`.

Each issuer's store holds at most 10,000 live proofs per key (issuer and
signing key) and 100,000 in all, across every resolver in the process that
trusts the issuer. A full store fails closed: it never evicts a live `jti` to
make room, and denies each new proof for that issuer as
`auth.dpop_replay_unavailable` until entries expire. Ten keys sending proofs at
their quota can fill it, and each needs a token bound to it. Other issuers
keep their own stores, so one issuer's traffic cannot deny another's proofs.
Stores are created from configuration only, one per issuer; a reload that
names new issuers adds stores, and a store no resolver uses any more is
dropped once its proofs expire.

The stores belong to the process, not to one engine. A host that builds a new
engine on reload, as Praxis does, still sees a proof used before the reload as
a replay after it, because the store outlives the old engine. The cost is that
every engine in the process that trusts an issuer shares that issuer's budget,
and in Praxis each policy filter in the configuration builds its own engine. If
those engines serve different tenants through one issuer, one tenant's proofs
can fill the store, and the others' are then denied as
`auth.dpop_replay_unavailable` until entries expire. Size for the sum: the
store must hold every engine's peak proof rate for that issuer times the
retention window. To give an engine its own budget, or a larger one, register a
factory with your own guard, and keep the guard across reloads so replays stay
detected. That guard is shared by every issuer the factory's resolvers trust,
so size it for all of them:

```rust
use std::sync::Arc;
use praxis_policy::{InMemoryReplayGuard, JWT_KIND, JwtIdentityFactory};

let guard = Arc::new(InMemoryReplayGuard::new(400_000, 10_000));
engine.register_factory(JWT_KIND, Box::new(JwtIdentityFactory::with_replay_guard(guard)));
```

The default covers one process. For several instances, the embedding host
must register a factory with a shared replay guard. With the `jwt` and
`valkey` features, `ValkeyReplayGuard::from_config` connects with the
`ValkeyConfig` of a `global.session_store` block, or `ValkeyReplayGuard::new`
takes the host's own `deadpool_redis::Pool`. Register this factory after
`install_builtins`, if the host uses that helper:

```rust
use std::sync::Arc;
use praxis_policy::{JWT_KIND, JwtIdentityFactory, ValkeyConfig, ValkeyReplayGuard};

// `block` is the `global.session_store` mapping, as a serde_yaml::Value.
let cfg = ValkeyConfig::from_value(&block)?;
let guard = Arc::new(ValkeyReplayGuard::from_config(&cfg, "dpop:replay:v1")?);
engine.register_factory(JWT_KIND, Box::new(JwtIdentityFactory::with_replay_guard(guard)));
```

Every instance must use the same Valkey database and prefix. The guard uses an
atomic `SET NX EX` with the same conservative retention, so a second instance
denies the same proof as `auth.dpop_replay`. Configure Valkey with a
`noeviction` policy: evicting a live replay key would allow reuse before its
window ends. Connection and command failures deny as
`auth.dpop_replay_unavailable`. The host owns the pool and can retain it across
policy reloads; the factory retains the guard. The generic host-managed store
service remains tracked by
[#127](https://github.com/praxis-proxy/policy/issues/127).

### Resolving identity more than once per request

A host may resolve identity twice for one request, for example at the HTTP
gate and again at the tool. The proof is the same both times, so a second
`first_use` would deny it as `auth.dpop_replay`. To avoid that, the resolver
records each proof it accepts in the request's `PluginContextTable`, under a
key in `global_state` that only `identity/jwt` writes. When identity is
resolved again with that table, every check runs again: signature, `iat`,
method, URL, `ath` and key. If an unexpired record matches the issuer, key,
`jti`, method, normalized URL, access-token hash and replay guard, the replay
guard is not consulted a second time. A failed verification records nothing.

A route `authentication:` step with its own `config:` builds a second
resolver instance. The record is shared through the table rather than kept
per instance, so the route's instance reuses the gate's verification when the
two share a replay guard. Every instance one factory builds shares its
guard, with the default factory and with
`JwtIdentityFactory::with_replay_guard`.

This holds only when the host passes the `PipelineResult.context_table` from
one `identity.resolve` of the request into the next, as
[HTTP routing](http-routing.md#rate-limit-hooks) asks. A fresh table is a new
request, and the same proof in it is a replay. The table is request-scoped
host state. Never build it from client input, such as a header or a cookie:
a forged record would let a captured proof be replayed.

Every identity resolver runs in `mode: sequential`, which commits context
back to the table, so the record survives. Any other mode is refused at load:
`transform` cannot refuse a token, so a refused one would leave the request
running without that identity.

Another plugin in the same pipeline can also write `global_state`. A plugin
that writes a forged record could make the resolver skip the replay guard for
a proof whose other checks pass. It still could not produce a valid proof, a
binding for a key it does not hold, or an identity. Plugins are trusted
configuration, so run only plugins you trust ahead of the resolver.

Server-issued nonces (`DPoP-Nonce`) are not supported yet.

A request must carry one `DPoP` header. A host that receives several should
join them with a comma, as HTTP does for repeated headers, so the resolver can
refuse the request; a host that keeps only one of them hides the duplicate.

### Keycloak

Keycloak issues DPoP-bound tokens when the client sets "Require DPoP bound
tokens" (`dpop.bound.access.tokens`). A bound token can be exchanged only by the
client it was issued to, with a proof from the same key. So a gateway that
verifies the agent's bound token cannot then present it in an RFC 8693
exchange. [Recipe 11](#recipe-11-an-agent-with-a-dpop-bound-token) shows the
two ways to get a downstream token instead: exchange a separate user token, or
delegate on PPE's own credential (`subject: this_workload`).

## When a delegation fails

A `delegate` step grants only when its delegator returns a minted credential.
A deny, an error, a timeout, a panic, or a failure that the delegator's
plugin-level `on_error: ignore` or `disable` steps over all mint nothing. The
step then follows its own `on_error`: the default `deny` refuses the request,
and `continue` runs the next step.

The grant facts `delegation.granted`, `delegation.granted.permissions`,
`delegation.granted.audience` and `delegation.granted.expires_at` describe the
latest `delegate` step only. Each step clears them before it runs and sets them
again only when it mints, so a failed step never leaves an earlier step's facts
behind. A route that needs two delegations checks after each one.

A `delegate` step that mints nothing also sets
`raw_credentials.delegation_unmet` on the request's extensions. It tells the
host that delegation applied to this request and produced no credential, even
when `on_error: continue` let the route allow. The host must then not forward
the caller's own credential in place of the missing one: it strips the
credential or refuses the request. The flag stays unset on a route with no
`delegate` step and on one whose step was never reached, and once set it is not
cleared for the rest of the request. A plugin may also set it, without a
capability, because it can only make the host withhold a credential.

Since a failure never grants, a lenient plugin-level `on_error` on a delegator
cannot turn a failed exchange into a forwarded credential. Keep the default
`on_error: fail` anyway, so the failure is reported as an error rather than
stepped over.

## Caching a delegated token

The OAuth delegator checks each token-exchange response by default. It requires
an access-token or JWT `issued_token_type`, rejects scopes outside a non-empty
requested set unless listed in `allowed_extra_scopes`, and checks a JWT access
token's readable `scope` claim by the same rule. It checks `aud` against the
requested audience and `sub` against the caller token's subject or the
authenticated identity when the caller token is opaque. If neither supplies a
subject, a JWT response is rejected. Opaque issued access tokens have no claims
to inspect locally, even when they contain periods. These claim reads do not
verify the returned token's signature; the configured token endpoint and TLS
connection are the trust boundary. Set `strict_response_validation: false`
under the delegator's `config:` only for an IdP whose response cannot satisfy
these checks. The default is `true`.

An empty requested scope set accepts the scopes the IdP returns, as in Recipe
3's `client_credentials` grant. When requesting scopes from an IdP that always
adds defaults, configure the delegator with, for example,
`allowed_extra_scopes: [profile, email]`. Only those named extras pass strict
validation. For a readable JWT with a `scope` claim, required permissions must
be present in that claim and the delegated token reports its scopes. Otherwise,
the granted scopes come from the token response or the request when the IdP
omits them.

The JWT identity resolver rejects non-empty `crit` headers with
`auth.unsupported_critical_header`; it implements no critical header
extensions.

A token exchange is a network call on the request path. The optional
`cache:` block holds a minted token until it expires:

<!-- validate: fragment -->
```yaml
cache:
  enabled: true
  subjects: [this_workload, client]
  max_entries: 10000
  ttl_ceiling_seconds: 300
```

The default subjects are `this_workload` and `client`, which have
bounded cardinality. `user` and `caller_workload` are opt-in through
`cache.subjects` for exactly that reason: one entry per user is not a
cache, it is a leak with an eviction policy.

Concurrent misses for one key share a single exchange rather than
stampeding the IdP, and a failure is never cached.
`ttl_ceiling_seconds` bounds how long a cached token can outlive a
revocation at the IdP, which is the real cost of caching here: the IdP
can revoke, and a cached token does not hear about it until the ceiling
expires.

### A route that delegates an unvalidated credential

A `delegate` step whose subject exchanges the caller's own token
relies on identity resolution having checked that token. But
`authentication:` is per-route and optional, so a route can reach the
delegator with a credential this process never validated.

Loading reports it, under `alarm = "delegation_without_identity_resolution"`,
naming the route and the delegate plugins on it. `subject: this_workload`
is excluded, since it carries no inbound credential.

## Revocation

Once PPE has validated a JWT, it trusts the token until it expires. If an
operator disables a user, an agent's client or a workload at the IdP,
requests carrying a token issued before that keep getting through until the
token expires. A `revocation:` list closes that gap: on each request, a
checker asks whether the caller's credentials are still good. It is
optional. Without a `revocation:` block, nothing changes.

```yaml
plugins:
  - name: kc-introspect
    kind: oauth/introspection
    hooks: [revocation.check]
    capabilities: [perform_http, read_inbound_credentials]
    config:
      issuer: https://keycloak.example/realms/demo
      introspection_endpoint: https://keycloak.example/realms/demo/protocol/openid-connect/token/introspect
      client_id: ppe-introspect
      client_secret_source: { kind: env_var, name: PPE_INTROSPECT_SECRET }
      cache_ttl_seconds: 10

global:
  revocation: [kc-introspect]

routes:
  - tool: transfer_funds
    revocation:
      - name: kc-introspect
        config: { cache_ttl_seconds: 0 }
  - http: { path: /healthz }
    revocation: { steps: [], replace_inherited: true }
```

The list combines across scopes the same way `authentication:` does.
[Configuration](../reference/configuration.md#revocation) covers where you can set it,
per-route overrides, and what the load reports.

### Where the engine checks

The host does not call anything new. The engine runs the checks while it
handles any hook registered as `Pre` or `Post`: `http.request`,
`http.response`, the tool, LLM, prompt and resource hooks, and any
host-defined hook that has a phase.

| Check point | When it runs |
|---|---|
| `AfterAuthentication` | On a `Pre` hook, before the policy pipeline. |
| `BeforeDispatch` | On a `Pre` hook, after the pipeline allows the request. This catches a credential revoked while a policy step, a PDP call or a human approval was still in progress, as long as the checker asks the issuer again. A checker that caches answers can reuse the one from before the pipeline, and then catches the revocation only once that answer expires. |
| `BeforeRelease` | On a `Post` hook, after the pipeline allows the response and before it goes back to the caller. |

Hooks without a phase are not checked: `identity.resolve`, the rate-limit
hooks, `token.delegate`, and `revocation.check` itself. A request with no
resolved identity has nothing to check, so it passes.

Checkers run on the context table the host passed with the hook, as they
would if the host called `revocation.check` itself. A checker sees what the
host and earlier checks stored there, and what it stores is passed to the
policy pipeline and returned to the host in `PipelineResult.context_table`.

One request can go through several phased hooks. For example, an HTTP
request that carries a tool call is checked at both. With
`cache_ttl_seconds: 0`, that means more than one call to the IdP per
request, so choose the cache TTL with that in mind.

### Every identity must be covered

Authentication can fill up to three [identity slots](#identity-slots-inbound)
on a request: `subject` (the user), `client` (the agent) and
`caller_workload` (the calling service). The revocation check has to cover
each one that is filled. Each checker is told which slots are filled, and
reads the identities and raw tokens it is allowed to see through its
capabilities.

A checker does one of two things:

- It denies, with `auth.revoked` if a credential is revoked, or with
  `auth.revocation_unavailable` if it is responsible for a slot but could
  not get an answer.
- It allows, and vouches for each slot it confirmed with the issuer. Slots
  it does not handle are left alone.

After all the checkers allow, the engine looks for any filled slot that no
checker vouched for, and denies the request with
`auth.revocation_unavailable` if it finds one. So if callers on a route
authenticate with an API key, a Basic password or a Kubernetes TokenReview
and the only checker is introspection, every request is denied. To fix
that, add a checker that handles those credentials, or exclude the route.

Two checkers can cover the same slot, and if either denies, the request is
denied. Adding a checker can also let requests through: one that vouches
for a slot nobody else covered turns that slot's denial into a pass. Add a
checker only for credentials it can actually confirm with their issuer.

A checker should vouch for a slot only when it actually asked the issuer. A
kill-list checker, for example, knows an identity is not on its list, but
not whether the credential is still valid, so it should allow without
vouching. The engine cannot enforce this. If you write your own checker,
follow it.

### Denial codes

| Code | Raised by | Means |
|---|---|---|
| `auth.revoked` | the checker | The issuer says the credential is no longer active. |
| `auth.revocation_unavailable` | the checker or the engine | A checker errored, timed out or panicked; no checker vouched for one of the identities; or a listed checker is missing from the running configuration or disabled (status 503). |

If a host unregisters a checker, the requests that it covers are denied until a
configuration is loaded. For a step without its own `config:` it is enough to register
the checker again, with `mode: sequential` and `on_error: fail`.

Every checker selected for a request must run before the engine allows it.
If a host disables one during dispatch and the executor skips it, the
engine denies with `auth.revocation_unavailable`, even if the remaining
checkers vouched for every identity.

Both codes come with a fixed reason, "credential revoked" or "revocation
status unavailable", and no upstream details. Engine-generated unavailable
denials carry `http.status: 503` and protocol error code `503` consistently,
whether a checker is missing, skipped, fails, or leaves an identity uncovered.
Hosts pass a violation's reason and details back to the caller, so anything
more specific, such as the
endpoint or the upstream error, goes to the log instead. If a checker
denies with any other code, the request is still denied and the engine
logs a warning. Checkers run one at a time in the order they are listed,
and the code comes from the first one that denies.

Checkers have to run with `mode: sequential` and `on_error: fail`, and the
load fails otherwise. A checker that errors must deny the request, not let
it through.

### The introspection checker

`oauth/introspection` uses
[RFC 7662](https://www.rfc-editor.org/rfc/rfc7662) token introspection to
ask the issuer whether a token is still active. It only handles a slot
whose raw token belongs to the `issuer` setting, compared exactly. When the
resolver that authenticated the token recorded its issuer, that decides.
Otherwise the token must be a JWT whose `iss` matches. It never sends a
token to the endpoint when the token belongs to another issuer, or is
opaque with no issuer recorded. Another checker has to handle those slots.

If the issuer answers `active: true`, the checker vouches for the slot, and
`active: false` denies with `auth.revoked`. A timeout, a transport error,
any status other than 200, or a response body it cannot parse denies with
`auth.revocation_unavailable`.

| Key | Default | Meaning |
|---|---|---|
| `issuer` | required | compared exactly with each token's `iss` |
| `introspection_endpoint` | required | the RFC 7662 endpoint; `https://` only |
| `client_id` | required | sent with `client_secret_basic` |
| `client_secret_source` | required | `{ kind: env_var, name }`, `{ kind: file, path }` or `{ kind: literal, secret }` |
| `timeout_ms` | `500` | per call; must be nonzero |
| `cache_ttl_seconds` | `0` | how long an active or inactive answer is reused |
| `cache_max_entries` | `10000` | cache size; must be nonzero when caching |
| `insecure_http` | `false` | allow `http://`, for a local or demo issuer only |
| `identity` | none | makes the plugin an identity resolver too; see [Recipe 13](#recipe-13-an-opaque-oauth-token-authenticated-by-introspection) |

The plugin needs two capabilities: `perform_http` to reach the endpoint
through the host's HTTP transport, and `read_inbound_credentials` to read
the raw tokens. It authenticates to the endpoint with HTTP Basic as RFC 6749
section 2.3.1 describes: the client ID and secret are each form-encoded,
joined with `:`, and base64-encoded. A secret containing `+`, `%`, `&` or a
space therefore reaches the server unchanged.

`cache_ttl_seconds` sets the revocation window. After a token is revoked at
the issuer, PPE keeps accepting it until the cached answer expires. The
default, `0`, turns caching off and asks the issuer every time. When the
issuer's answer includes `exp`, the answer is not kept past that time, even
if the TTL is longer, as RFC 7662 section 4 requires. Each cache hit checks
`exp` against the wall clock, including after a suspend or clock adjustment.
The cache key is the token's SHA-256, computed with Policy's shared hashing,
so the plugin works in a `fips` build. With caching on, if several requests check
the same token at once, only one call goes to the issuer. With the default
of `0`, each check makes its own call. A failed lookup is never cached. A
route that overrides the plugin's `config:` gets its own instance, with its
own cache.

The IdP has to offer RFC 7662 introspection to a confidential client. For
tokens another resolver authenticated, such as `identity/jwt`, it also has to
issue JWT access tokens, since the checker leaves an opaque token alone
unless this plugin authenticated it. Keycloak, Okta, Ping and ForgeRock, Curity, WSO2, Gluu, Ory Hydra, Zitadel,
Authentik, Duende IdentityServer and Spring Authorization Server all do.
Microsoft Entra ID, Auth0, Amazon Cognito and Google do not offer it for
access tokens, and OpenShift and Kubernetes use TokenReview instead. Those
need a checker that reads revocation events the IdP pushes, which is not
available yet.

## Where to place PPE

See [Deployment → Placement guidance](deployment.md). The identity-specific
read:

| Placement | Use it when | Because |
|---|---|---|
| In front of the tools (proxy / gateway) | agents are untrusted; you want one chokepoint | PPE becomes the trust boundary that holds downstream authority; agents can't bypass it |
| In the MCP / tool server | defense in depth, or no proxy in the path | the resource enforces even if a front door is skipped; validates the caller right at the data |
| Agent-side | the agent is trusted and you want it to self-limit | least-privilege hygiene at the source, not a control against a compromised agent |

Run PPE at multiple points to combine agent-side restriction, a gateway
chokepoint, and resource defense in depth. Each placement uses the same APL
policy at a different boundary.

## IdP support matrix

PPE's identity/delegation plugins are configured against OAuth/OIDC
standards, not any one vendor. Per layer:

| Capability | Standard | Tested | Should work (untested) |
|---|---|---|---|
| JWT validation (any inbound token) | JWT + JWKS (RFC 7519/7517) | Keycloak | Okta, IBM Verify, Auth0, any OIDC IdP; point at its JWKS + issuer |
| Service token (`client_credentials`) | RFC 6749 §4.4 | Keycloak | broadly supported |
| On-behalf-of exchange | RFC 8693 | Keycloak (STE v2) | IdPs vary in RFC 8693 support; verify per target |
| SVID as client credential | RFC 7523 + `draft-ietf-oauth-spiffe-client-auth` | Keycloak 26.6 (`spiffe:v1`) | emerging; an IETF OAuth WG draft, other IdPs not yet confirmed |
| Revocation check | RFC 7662 | not yet; only unit-tested against a fake transport | Keycloak, Okta, Ping, Curity, or any IdP with an introspection endpoint, for JWT access tokens or tokens the same plugin authenticated; see [Revocation](#revocation) |
| Opaque token authentication | RFC 7662 | not yet; only unit-tested against a fake transport | Keycloak, Okta, Ping, Curity, or any IdP with an introspection endpoint; see [Recipe 13](#recipe-13-an-opaque-oauth-token-authenticated-by-introspection) |

If the IdP does not support SPIFFE, PPE can still validate
the SVID *itself* (it already fetches SPIRE's JWKS in `identity.resolve`),
establish `caller_workload`, and then mint the downstream token using its *own*
credentials (`subject: this_workload`). This changes attribution: a
`client_credentials` grant carries no caller identity, so the minted token
speaks for PPE, not the agent. Capture the caller at the PPE boundary (audit) if
the backend needs it. That "PPE-validates, PPE-mints-as-itself" mode works with
any OIDC IdP today; only the recipe-2 *native* flow needs the IdP to understand
SVIDs.

"Tested" means the flow passed an end-to-end test against that IdP. "Should
work" means the IdP documents support for the required standards, but the flow
has no end-to-end result.

<!-- Stubs to flesh out as recipes are validated:
  - Live-directory validation of Recipe 7 against a running MaaS.
  - Live-Vault validation of Recipes 8–10 against an operator deployment.
  - Live-IdP validation of Recipe 6's actor_token / `act` claim (currently
    mock-tested).
  - Per-recipe "verified against <IdP> on <date>" as the support matrix grows.
    -->

## Next

- [Header Assertions](../reference/assertions.md): project resolved identity
  onto upstream requests.
- [Deployment](deployment.md): place identity and delegation controls at the
  required boundary.
