---
issue: https://github.com/praxis-proxy/policy/issues/416
discussion: >-
  A budget/admission builtin that admits every AI inference call against
  the metering service's budget flags — identity dimensions resolved from
  the settled context via plugin-local bindings, read once per upstream
  call through the service's published crate, after authentication and
  rate limiting.
repos:
  - policy
  - praxis
status: proposed
authors:
  - didierofrivia
graduation_criteria:
  - One read per upstream call, after authentication and rate limiting,
    before dispatch, bounded by a configured timeout.
  - All configuration lives in the plugin's own block — bindings over
    capability-gated attributes — and the config model gains no new scope,
    key, capability or attribute namespace.
  - The four dimensions populate wherever the credential or the settled
    context carries them; the tenant is always the document's tenant.id,
    and dispatching budget enforcement without a tenant section fails the
    load.
  - Normalization lives in exactly one function, applies no transform the
    metering service does not also apply, and is pinned by a fixture
    publishable to the service.
  - The values a call's read used are the ones its usage event carries.
  - Allow, over and deny each map to documented behaviour, and the
    over-budget signal is not client-influenceable.
  - Fail-open and fail-closed are both configurable with one documented
    default, and absence stays distinguishable from error.
  - No admission key literal appears anywhere in this repository.
stakeholders:
  - aslakknutsen
  - araujof
  - guicassolato
  - terylt
---

# Budget admission

Every AI request that crosses the gateway is admitted against a budget
flag before its upstream call, keyed on who is asking (attribution
identity) and what is being asked for (model, provider) — whether the
request resolves in one upstream call or a loop of N.

This fills the PPE half of
[Tokenomics v1](https://github.com/praxis-proxy/praxis/issues/1656),
[praxis#1657](https://github.com/praxis-proxy/praxis/issues/1657) through
[praxis#1661](https://github.com/praxis-proxy/praxis/issues/1661):
identity sources and normalization
([#1668](https://github.com/praxis-proxy/praxis/issues/1668),
[#1669](https://github.com/praxis-proxy/praxis/issues/1669),
[#1670](https://github.com/praxis-proxy/praxis/issues/1670)), resource
dimensions
([#1671](https://github.com/praxis-proxy/praxis/issues/1671),
[#1672](https://github.com/praxis-proxy/praxis/issues/1672),
[#1673](https://github.com/praxis-proxy/praxis/issues/1673)), the read
([#1674](https://github.com/praxis-proxy/praxis/issues/1674),
[#1675](https://github.com/praxis-proxy/praxis/issues/1675),
[#1676](https://github.com/praxis-proxy/praxis/issues/1676),
[#1677](https://github.com/praxis-proxy/praxis/issues/1677)),
enforcement
([#1678](https://github.com/praxis-proxy/praxis/issues/1678),
[#1679](https://github.com/praxis-proxy/praxis/issues/1679),
[#1680](https://github.com/praxis-proxy/praxis/issues/1680)) and the
read-failure policy
([#1681](https://github.com/praxis-proxy/praxis/issues/1681),
[#1682](https://github.com/praxis-proxy/praxis/issues/1682),
[#1683](https://github.com/praxis-proxy/praxis/issues/1683)).

It implements the gateway side of the approved
[ODH-ADR-0001 Tokenomics][adr] admission contract: Praxis passes the
identity it already resolved and the requested resource to the Metering
Service's crate, and acts on the returned state — no policy resolution,
no cost computation, no key names in the proxy.

The metering service budgets on four identity dimensions — `user`,
`groups`, `organization`, `tenant`, the field set of its `Identity` struct —
and both the admission read and the usage event are keyed on them. An
absent flag reads as `allow`, so the two silent failures drive the design:
a partially resolved identity selects a flag nobody wrote, and a
normalization mismatch produces flags that are written but never read.
Neither is visible until a budget silently never fires.

## Decisions

| Decision | Value | Section |
|---|---|---|
| Configuration | plugin-local bindings over capability-gated attributes; no new engine surface (the limitador pattern, [00134](00134_limitador-rate-limit-plugin.md)) | [Plugin](#the-plugin) |
| Hook point | `cmf.llm_input`; per upstream call; after auth and rate limiting, made explicit by a `run(budget)` step; provider is the policy filter's configured one (open question 3) | [Hook point](#hook-point) |
| Identity dimensions | `subject.id`, `subject.teams`, candidates for `organization`; every auth mode through the shared claim mapper | [Identity dimensions](#identity-dimensions) |
| Tenant | the document's `tenant.id` (the tenancy model, [00317](https://github.com/praxis-proxy/policy/pull/411)) — the ADR's "gateway configuration"; never a binding; budget enforcement requires a tenant-bound document | [Plugin](#the-plugin) |
| Resource dimensions | model and provider read from the call's own payload; provider is gateway knowledge, never client-echoed | [Resource dimensions](#resource-dimensions) |
| Normalization | trim only; byte-exact matching; one function, one shared fixture | [Normalization](#normalization) |
| Continuity | the read hands the host the exact values it used; the event carries them verbatim | [Continuity](#continuity) |
| Unattributable traffic | tenant-scoped read, never unbudgeted; missing dimensions explicit and counted | [Unattributable and missing dimensions](#unattributable-and-missing-dimensions) |
| `over` | forwards with `x-praxis-over-budget: true`; soft versus hard is the budget policy owner's call, never the gateway's | [Enforcement](#enforcement) |
| Read failure | configurable fail-open or fail-closed; the default is the ADR's open question 1 | [Read-failure policy](#read-failure-policy) |
| Flag staleness | no TTL; valid until the service rewrites | [Staleness](#staleness) |
| Key layout | the crate's, never reimplemented here | [The crate](#the-crate) |

## The flow

```
Client
  → AI route (dialect + shape)
  → authentication — identity resolves and settles, every mode through
    the shared claim mapper
  → rate limits — ratelimit.pre_identity / post_identity (praxis)
  → admission read, once per upstream call, before dispatch
        deny        → 429, or a terminal response mid-loop
        read error  → fail mode: open or closed
        allow/over  → provider call, attempt i
  → capture usage + status (P6, praxis — not PPE)
  → usage event (P7, praxis — not PPE) — carrying the exact values the
    read used
        → collector → metering service
                        └─ writes admission flags → flag store
                                                     read back via the crate
  → loop: the next round re-enters the admission read with the same identity
```

Three parties, one decision: **PPE decides** — the plugin resolves its
dimensions from the settled, capability-gated context, reads the flags
through the crate over a valkey connection, and returns a violation with a
stable code; it never talks to the metering service, never writes an
admission key, and owns no HTTP client. **The praxis host presents,
captures and emits** — it dispatches in order (authenticate, rate limit,
one read per upstream call), maps violations to the wire (429, or a
terminal response carrying completed rounds mid-loop), captures usage and
emits the events carrying the values the read used, and counts what PPE
signals. **The metering service owns the write side** — it prices usage
and writes the flags; its crate owns key computation on the read side. The
flag store is the meeting point: the service writes it, the crate reads
it, PPE never names a key.

## The crate

[`metering-admission`](https://github.com/opendatahub-io/ai-metering-service/tree/v2/metering-admission)
(branch `v2`) is the read side of the admission flags:

```rust
pub struct Identity { pub user: String, pub groups: Vec<String>,
                      pub organization: Option<String>, pub tenant: String }
pub type Resource<'a> = HashMap<&'a str, &'a str>;
pub enum AdmissionResult { Allowed, Over, Denied }
pub trait KVStore { async fn get(&self, keys: &[String]) -> Result<...>; }

impl AdmissionClient {
    pub fn new_with_store(store: Box<dyn KVStore + Send + Sync>) -> Self;
    pub async fn check_admission(&self, identity: &Identity, resource: &Resource<'_>)
        -> Result<AdmissionResult, AdmissionError>;
}
```

Properties that shape the design: the crate computes the keys and folds
results most-restrictive — "no metering key literal in the workspace"
holds by construction. The tenant key is always built; user and
organization keys only when present, so a request with no user and no
groups still produces a tenant-scoped read, provided the document is
tenant-bound. `Over` is not a denial — `over` is written only for budget
policies configured with soft overage, and hard enforcement writes `deny`
([ADR, admission contract][adr-contract]). The crate applies no
normalization; escaping is its concern — "a name containing a separator or
wildcard cannot address another identity's state"
([ADR, admission read][adr-read]) — and the normalization contract is
ours, below. Flags carry no TTL: a flag means "the service's last write".

## Dependency

The crate must arrive on crates.io before `crates/builtins` can name it —
`deny.toml` admits no git sources, and the builtins crate is published.
Publication is pending and this proposal plans as if it will be there: the
optional dependency behind `experimental-budget` is the design, and
publication gates *when* the real backend lands, not *what* it is.

The crate's own `RedisKVStore` is not used — it connects eagerly from a
synchronous factory and applies no read timeout. Instead the crate is
driven I/O-free through `new_with_store()` with a `KVStore` over the
engine's existing valkey connection layer
(`crates/builtins/src/session/valkey/connection.rs`), which already
provides pooling, `rediss://` TLS, auth, and `tokio::time::timeout`
around connection acquisition and command execution. A configured
datastore connection is precedented: `elicitation_ciba` and the DPoP
replay guard both hold one via `FactoryContext`. The adapter uses the
layer's pool, TLS and timeouts only — never its key prefixing or hashed
key schema: the crate's keys must reach the store verbatim, or every read
misses and silently reads as "no budget applies".

The connection is its own standalone block, not the `session_store`
reference. The ADR's store is the Metering Service's Redis, read with the
shared read-only secret the AI Gateway controller mounts into the tenant's
Praxis deployment ([ADR, enablement][adr-enablement]); the session store
is PPE's read-write taint store, and the two must not share a connection.
The standalone endpoint is a new reference kind for the tenancy model's
inventory — the admission scan already catches its `redis(s)://` form in
`plugins[].config`, and per the inventory's process rule its row lands in
the same change. No key prefix applies: the crate's keys already carry
the tenant.

The plugin is written against an engine-owned trait, never the crate
directly, with an in-tree in-memory stub so the behaviour below is
testable before publication:

```rust
#[async_trait]
pub trait AdmissionBackend: Send + Sync + std::fmt::Debug {
    async fn check(&self, identity: &AdmissionIdentity, resource: &ResourcePairs)
        -> Result<AdmissionState, AdmissionBackendError>;
}
pub enum AdmissionState { Allowed, Over, Denied }
pub enum AdmissionBackendError { Transport(String), Unavailable(String) }
```

## Hook point

The check registers on `cmf.llm_input` — the pre-invoke hook of the llm
entity, where the `llm:` route's policy chain runs. It **carries the key
material**: the settled, capability-gated extensions and the call's own
llm payload extension (model and provider). It sits **after
authentication and rate limiting** — the documented dispatch order is
`ratelimit.pre_identity` → identity resolution → (body phase) identity
resolution → `ratelimit.post_identity` → `cmf.*_pre_invoke` → assertions →
upstream. As a host contract it is dispatched **once per upstream call**,
each loop round included, so N calls perform N reads. The rate-limit hooks
fire once per request and `http.request` once per HTTP request.

Under `dispatch: policy` the placement is explicit rather than positional:
a `run(budget)` step fires exactly where it is written, after
`require(authenticated)` and after any `fetch()` a binding depends on.

<!-- validate: fragment -->
```yaml
authorization:
  pre_invocation:
    - "require(authenticated)"     # the read never runs for anonymous traffic
    - "fetch(directory)"           # before the read when an org binding reads it
    - "run(budget)"                # the admission checkpoint
```

`cmf.llm_input` runs before routing, so in v1 the provider is the policy
filter's configured one, not the routing decision's — see
[Resource dimensions](#resource-dimensions) and open question 3.

A step on one route admits only that route, so coverage is checked at load:
once a document configures `budget/admission`, **every `llm:` route must
reach its `run(budget)` step**, whether written on the route or inherited
from `global.defaults.llm` or a group the route joins. A route that does not
reach it fails the load, naming the route — the `require_revocation`
pattern, but with no opt-out, since the ADR makes metering global with no
per-tenant switch ([ADR, open question 7][adr-oq]). The usual placement is
`global.defaults.llm`, which covers every `llm:` route in one place.

A model that no `llm:` route selects reaches no route and no step, so the
route rule alone cannot cover it. Praxis denies such a model while its
`llm.require_route` setting is `true` (the default); with it `false`, the
model is admitted with no policy evaluated, so no read runs. As a host
contract, when the document configures `budget/admission`, the host
refuses to load `llm.require_route: false` unless a catch-all `llm: "*"`
route reaches `run(budget)`. Praxis already detects this gap at load and
warns (`warn_on_inference_gaps` in its policy filter); with budget
admission configured, the warning becomes a load error.

Under `dispatch: hooks` the plugin fires by its hooks rather than by steps, so a
`conditions:` block on it is a load error: a condition could only narrow
it to a subset of llm entities, which is the uncovered route in another
form.

Rejected: `ratelimit.pre_identity` (before auth — nothing to key on);
`ratelimit.post_identity` (once per request); `http.request` (once per
HTTP request, empty payload). The read never runs on the tool-callout
path — the [umbrella](https://github.com/praxis-proxy/praxis/issues/1656)'s
decision that `outbound_chain` never meters inference.

## The plugin

`crates/builtins/src/plugins/budget/`, mirroring `plugins/quota/`. The
factory refuses `mode != sequential` and a plugin-level `on_error` other
than `fail` (see [Read-failure policy](#read-failure-policy)); the hook point is registered from
code, so the operator's `hooks:` list is documentation, not a lever
(quota's pattern).

<!-- validate: fragment -->
```yaml
tenant:                                # the tenancy model (00317) — in review
  id: team-alpha                       # budget enforcement requires this section

plugins:
  - name: budget
    kind: budget/admission
    hooks: [cmf.llm_input]
    capabilities: [read_subject, read_teams, read_claims]
    mode: sequential
    config:
      connection:                      # the Metering Service's Redis, not the session store
        endpoint: valkey.metering.svc:6379
        tls: true
        username: praxis-ro
        password: { file: /var/run/secrets/metering-redis/password }  # the shared read-only secret
        command_timeout_ms: 250
      identity:
        user: subject.id               # the default
        groups: subject.teams          # the default
        organization: [claim.org_id]   # the default (the ADR's org_id claim)
      on_error: deny
      on_missing_dimension: deny       # a missing model or provider denies

global:
  defaults:
    llm:                               # one step covers every llm: route
      authorization:
        pre_invocation:
          - "require(authenticated)"
          - "run(budget)"

routes:
  - llm: claude-sonnet
  - llm: gpt-4o
```

A fetched-metadata candidate (for example
`metadata.directory.organization`) additionally needs a declared
`metadata/http` plugin of that name, its `fetch(directory)` step ordered
before `run(budget)`, and the `read_metadata` capability.

| Field | Type | Default | Optionality | Meaning |
|---|---|---|---|---|
| `connection` | a valkey block — `endpoint`, `tls`, `username`, `password` (`{env}` or `{file}`), timeouts | — | required | the Metering Service's Redis, read with the shared read-only secret; no key prefix |
| `identity.user` | source ref or candidate list | `subject.id` | optional | overridable — e.g. `[subject.id, client.client_id]` (requires `read_client`) so service-account traffic attributes to the client |
| `identity.groups` | source ref or candidate list | `subject.teams` | optional | the groups binding; plain names, never org-qualified |
| `identity.organization` | candidate list | `[claim.org_id]` | optional | absent unless a candidate resolves; spans claims and fetched metadata |
| `on_error` | `deny` \| `allow` | `deny` | optional | a failed read follows this mode — see [Read-failure policy](#read-failure-policy) |
| `on_missing_dimension` | `deny` \| `allow` | `deny` | optional | a missing resource dimension; never applies to identity |

The identity dimensions are read from the settled, capability-gated
context through these bindings — the limitador pattern ([00134](00134_limitador-rate-limit-plugin.md)): a binding
names a bag attribute, the standard capabilities gate what the plugin may
read, and the configuration model gains no new scope, key, capability or
attribute namespace. Policies already see `subject.*`, `claim.*` and —
with the tenancy model — `tenant.id`, so "a filter in a step reads the
resolved identity without re-parsing the token" ([#1668](https://github.com/praxis-proxy/praxis/issues/1668)) holds on existing
keys. The binding vocabulary is closed and load-validated — `subject.*`,
`claim.*`, `client.*` (including `client.client_id` and `client.claim.*`),
`metadata.<instance>.*` — and a `metadata.`
binding requires the matching `fetch()` step ordered before the read.

Every binding must be covered by a declared capability, checked at load:
`subject.id` needs `read_subject`, `subject.teams` needs `read_teams`,
`claim.*` needs `read_claims`, `client.*` needs `read_client`, and `metadata.*` needs `read_metadata`. This includes the
defaults, so the default `groups` binding requires `read_teams`. A missing
capability fails the load naming the binding and the capability: capability
filtering hands a plugin an empty value rather than an error (an absent
`read_teams` yields no teams), so an uncovered binding would otherwise
silently drop a dimension.

The typed config uses `deny_unknown_fields` with a hand-written
`validate()` — the quota pattern, because a typo in an optional field
would silently fail open; an unknown binding reference fails the load
naming the field. Documentation lands with the plugin: a row in
`docs/content/reference/builtins.md` and the configuration reference, in
the same change.

**There is deliberately no `identity.tenant` binding.** The tenant is the
document's `tenant.id` — the single authoritative source the
[tenant boundary model (00317)](https://github.com/praxis-proxy/policy/pull/411)
fixes: engine-written, RFC 1123-validated, never request-derived,
never sourced from a claim or fetched metadata. A document that dispatches
this plugin without a `tenant:` section fails the load — the
`require_revocation` pattern, enforced by the engine's config walk (the
factory sees only the plugin's own block). Without a tenant there is no
tenant key material, and unattributable must never become unbudgeted; and
because `tenant.id` is constrained at load to the RFC 1123 subdomain
shape, it can never reach `normalize()` rejectably. It is also the one
string the ADR requires to be "identical in the Redis key prefix, the
event's `identity.tenant`, and the filter configuration"
([ADR, open question 8][adr-oq]): the read takes it from `tenant.id`, and
the host stamps the event from the same value.

## Identity dimensions

Every supported authentication mode funnels through one shared claim
mapper (`identity/mapping`): JWT claims, an API-key directory record, an
RFC 7662 introspection response and a Kubernetes TokenReview's
`status.user` all map onto the same subject slots — the same field means
the same thing whichever credential produced it. The dimensions therefore
populate wherever the credential carries them ([#1657](https://github.com/praxis-proxy/praxis/issues/1657)'s "where the claims
exist"), with no per-mode code:

| Mode | `user` | `groups` | `organization` |
|---|---|---|---|
| JWT (`identity/jwt`) | `sub` | `teams`, falling back to `groups` | minted claim, if any |
| API key (`identity/api-key`) | record field | record field via `record_map` | record field via `record_map` |
| OAuth introspection | RFC 7662 `sub` | response claims via `claim_map` | response claim |
| Kubernetes TokenReview | `status.user.username` | `status.user.groups` | `extra` field, if populated |

A field with no dedicated slot — `organization` is the usual case — lands
in `subject.claims`, reachable as `claim.<name>`. The organization
binding defaults to `claim.org_id`: the ADR resolves the organization
"from OIDC claims (`org_id`)", and in the AI Grid shared-OIDC model each
token carries exactly one `org_id` ([ADR, group and organization
scoping][adr-scoping]). Where the claim is absent — vanilla deployments
without AI Grid organizations — the dimension is absent and no
organization key is read. Further candidates extend the default; the
third source is fetched metadata — a `metadata/http` directory lookup
keyed on the settled identity, [00215](00215_http-external-metadata-pip.md)'s
own use case.

Groups pass as plain names, exactly as received from the token. The ADR
keeps the identity's groups unqualified, and qualifying a group key with
its organization (`{org}/{name}`) is the crate's job, from the
organization it already receives ([ADR, group and organization
scoping][adr-scoping]) — the plugin never qualifies a name itself.

## Resource dimensions

The read is keyed per (identity, resource). The resource dimensions —
`model` and `provider` — are read natively from the call's own llm
payload extension. No configuration, and no derivation ahead of dispatch:
each `cmf.llm_input` invocation is one attempt, so per-attempt derivation
([#1671](https://github.com/praxis-proxy/praxis/issues/1671)) holds by construction — a later round naming a different model is
a different invocation with a different payload — and one derivation for
admission and emission ([#1672](https://github.com/praxis-proxy/praxis/issues/1672)) rides the
[continuity](#continuity) hand-off.

Trust rules: `model` is client-chosen, and legitimately so — choosing a
model chooses which per-model budget applies. `provider` is gateway
knowledge, never echoed from client input — a client-chosen provider would
select which flag is read. Values pass through the same `normalize()` —
one function serves identity and resource alike; a rejected value is a
missing dimension.

In v1 the provider is the policy filter's configured one. Praxis sets the
llm payload extension's `provider` from the filter's `llm.provider`
setting when it dispatches `cmf.llm_input`, which runs before routing.
That is correct when each policy filter fronts a single provider — v1's
supported deployment shape. A filter with no `llm.provider` configured
yields a missing dimension under `on_missing_dimension`, never a guess.
One filter routing across several providers is not supported in v1:
see open question 3.

## Normalization

Verified against the metering service's source, not assumed: no case
folding or Unicode normalization anywhere on an identity path; the only
transform is `strings.TrimSpace` on the forwarded identity headers, empty
after trim meaning absent (the crate's `non_empty()` agrees); and policy
subjects match event identity by exact string equality
(`accounting.MatchSubjects`).

There are two surfaces where identity can drift, and they are not equally
fixable:

| Surface | Risk | Fixable by |
|---|---|---|
| Gateway emission ↔ gateway admission | two resolutions of one request | us — the continuity hand-off |
| Request identity ↔ admin-authored policy subject | operator writes `Engineering`, token says `engineering` | nobody, by transform — human input matched byte-exactly |

The second surface decides the rules: any transform we apply makes it
strictly worse — an operator authors a policy by reading the value their
IdP issues, and a gateway that rewrites it before emitting makes the
policy stop matching.

| # | Rule | Rationale |
|---|---|---|
| 1 | Trim leading/trailing Unicode whitespace | matches `strings.TrimSpace` (`unicode.IsSpace`) |
| 2 | Empty after trim is absent | matches the service handler and the crate's `non_empty()` |
| 3 | Reject any C0 or C1 control character | unprintable key material is never intentional |
| 4 | Reject above 512 bytes | bounds key size against an attacker-influenced claim |
| 5 | No case change | the service folds nothing; exact equality is how subjects match |
| 6 | No Unicode normalization | the service applies none; NFC here would rewrite a value an operator pasted verbatim into a policy |
| 7 | No value transforms | consistent with the tree's stance (the Auth0 preset refuses to strip `@clients`) |

Every rule either matches a transform the service also applies, or
rejects — none rewrites a value into a different one. `normalize()` lives
in the budget plugin — the sole normalizer this series ships, serving
identity and resource values alike. The shared fixture pins the
agreement: a golden input→output table under the test fixtures, asserted
in-tree and publishable verbatim to the metering service team. It
contains no key strings; key layout belongs to the crate.

## Unattributable and missing dimensions

A dimension is missing when its source is absent: a dialect that permits
omitting `model` (the effective model is decided upstream, unknowable to
the gateway), a directory with no organization field, an organization
candidate that resolves to nothing, or a value `normalize()` rejected.

Missing is explicit, never accidental: an omitted dimension changes the
resource hash, and a hash nobody budgeted reads as `allow` — the
silent-unlimited failure this design exists to prevent.

- **Identity.** A request missing `user`, `groups` or `organization` is
  admitted to a tenant-scoped read — the crate builds the tenant key
  unconditionally, so such traffic is enforced against the tenant budget
  rather than escaping budgeting. Missing identity never denies: it is the
  ADR's normal case (keys are built only for the dimensions present), not
  an error for authenticated traffic, and anonymous traffic is not
  blocked by default. A missing or rejected identity dimension is counted
  (`budget.attribution_incomplete`).
- **Resource.** `on_missing_dimension: deny` is the default, with stable
  code `budget.resource_missing`; `allow` is the explicit operator choice
  for deployments that accept dimensionless budgeting — and counted the
  same way (`budget.resource_incomplete`). The ADR's resource map is a
  contract — "Praxis therefore resolves one canonical resource map per
  model" ([ADR, admission contract][adr-contract]) — so a call that cannot
  produce it is refused rather than keyed against a hash nobody wrote.
- **Signalling.** The read outcome reports missing and rejected
  dimensions; the alarms are rate-limited via `IntervalLog` so a
  misconfigured IdP cannot produce a log storm. Counting itself is
  host-side — this workspace has no metrics facility.

## Enforcement

- **Denials** return a `PluginViolation` with a stable code, and the HTTP
  status says whose problem it is — the repo's existing convention
  (`quota` sets 429 only on exhaustion; `ratelimit` uses 503 for a failed
  check and 400 for a malformed request):

  | Code | `details["http.status"]` | When |
  |---|---|---|
  | `budget.exhausted` | 429 | the read returned `deny` — the ADR's contract |
  | `budget.backend_unavailable` | 503 | the read failed under `on_error: deny` — an outage, not a budget |
  | `budget.resource_missing` | 400 | the call names no model — the client can fix it |
  | `budget.resource_missing` | 503 | the gateway produced no provider — the client cannot |

  An outage reported as 429 would send clients into budget back-off for a
  gateway fault, so only exhaustion carries 429, keeping denials
  distinguishable by code and status
  ([#1678](https://github.com/praxis-proxy/praxis/issues/1678)).

  The status travels in the violation's `details["http.status"]`, not in
  `proto_error_code`. Praxis maps a `cmf.llm_input` denial through
  `llm_deny_rejection`, which takes the HTTP status from
  `details["http.status"]` and defaults to 403. On that path
  `proto_error_code` sets no status: it marks the denial as a suspended
  approval (the `policy_pending` envelope type, reserved for elicitation).
  A budget violation therefore never sets `proto_error_code`, and its
  envelope stays `policy_violation`.
- **`over`** forwards the call with `x-praxis-over-budget: true`, as the
  ADR's admission contract prescribes; the plugin reports the state on its
  result, and the host writes the header upstream and on the response
  ([ADR, inference flow][adr-flow]). Whether a budget is soft or hard is
  decided by its policy in the Metering Service — `over` is only ever
  written for soft overage — so the gateway has no knob to reinterpret
  it. The host removes any client-supplied `x-praxis-over-budget` from the
  inbound request first, then writes its own value; the removal targets
  only the inbound copy, never the injected one. On the response, the
  host's value replaces any copy the upstream returned. The signal derives
  only from the store read: the plugin
  accepts no client hints, which is
  [#1679](https://github.com/praxis-proxy/praxis/issues/1679)'s
  non-spoofability.
- **Mid-loop denial** ([#1680](https://github.com/praxis-proxy/praxis/issues/1680)): the violation halts the chain at that
  round's admission read; presenting it as a terminal response rather
  than a truncated stream is the host's half. PPE supplies the violation,
  the codes and the completed-round context.
- **Scope**: `llm` routes only; tool callouts are excluded.

## Read-failure policy

- **Fail mode.** Both modes are configurable and tested. The ADR leaves
  the default open — "fail-open risks unbounded spend during an outage,
  fail-closed turns a metering outage into an inference outage" — and
  notes that treating the metering plane as cost control rather than a
  security boundary argues for fail-open plus alerting
  ([ADR, open question 1][adr-oq]). This proposal ships `on_error: deny`
  pending that decision ([#1681](https://github.com/praxis-proxy/praxis/issues/1681)).
  The ADR also fixes who sets it: the AI Gateway controller renders the
  fail-open/fail-closed choice and timeout into each tenant's admission
  configuration ([ADR, enablement][adr-enablement]), and per-tenant
  annotations may override only those two ([ADR, open question 7][adr-oq]).
- **Absence versus error** ([#1682](https://github.com/praxis-proxy/praxis/issues/1682)): an all-keys-miss read is a successful
  `Allowed` — the service's no-budget design — and must not increment a
  failure counter. A transport or timeout error follows `on_error` and
  increments one; the plugin emits a rate-limited alarm
  (`budget.read_error`) plus a decision-log record, and the host counts.
- **Latency** ([#1683](https://github.com/praxis-proxy/praxis/issues/1683)):
  the valkey layer bounds connection acquisition and command execution
  with separate timeouts, applied one after the other. The read is one
  acquisition plus one bulk read, with no retries, so the worst case is
  `connect_timeout_ms + command_timeout_ms`. That sum is the documented
  bound, and a timeout at either stage is a failed read under `on_error`
  — `budget.backend_unavailable`, the `budget.read_error` alarm and the
  decision-log record all apply.

  The executor's own deadline, `engine_settings.plugin_timeout`
  (engine-wide, in seconds), must not cut the read short: the load fails
  unless `plugin_timeout` exceeds that sum, so the read's own timeouts
  always fire first and the outcome stays the plugin's. If the executor
  deadline fires anyway, for example on a stalled host, the framework
  decides, not the plugin: it denies with code `plugin_timeout`, which
  carries no `http.status` and so renders as 403, and neither the
  plugin's `on_error` nor its alarm applies. To keep that path from
  failing open, the factory refuses a plugin-level `on_error` other than
  `fail` — `ignore` or `disable` would admit an unchecked call on any
  plugin error or timeout, bypassing the budget `on_error` setting.
- **All-keys-missed detector.** The crate folds absent keys to `Allowed`,
  so a key-agreement failure looks exactly like "no budget applies". The
  backend records whether every key missed and raises a rate-limited alarm
  when identities with complete attribution consistently match nothing —
  the cheapest insurance against normalization drift between the two
  implementations.

## Staleness

Flags carry no TTL and are valid until the service rewrites them — on
ingest, renewal and reconciliation. This is the ADR's accepted overshoot:
"a flag reflects the state as of the last accounted event", bounded by
usage-event pipeline latency ([ADR, overshoot][adr-overshoot]). A budget
exhausted between two loop rounds denies the next round only after the
service has processed the usage event. If the Metering Service stalls,
flags freeze at their last values; the ADR leaves open whether Praxis
should treat an unexpectedly old flag as unknown
([ADR, open question 4][adr-oq]), but the crate exposes no flag age, so
the gateway serves what it reads — staleness is detected by the
Metering Service's flag-recompute-age alert, not by the proxy. The
all-keys-missed detector does not cover this case, because a stale flag
is a hit, not a miss; the service's full republish on startup and Redis
reconnect is what keeps a flushed store from reading as "unlimited".

## Continuity

The values a call's read keyed on are handed to the host with the
decision — the plugin's report — and the usage event carries them
verbatim. There is no second resolution at emission ([#1670](https://github.com/praxis-proxy/praxis/issues/1670)'s "a call's
event identity is the identical value used for its admission read"); the
resource dimensions of the same call ride the same hand-off. This is the
ADR's read/write pairing: "the map Praxis passes to the crate at
admission must be the same map it emits in the usage event — … any
divergence reads as an absent flag and fails open"
([ADR, admission contract][adr-contract]); the event itself is the
host's OTEL log record ([ADR, consumption emission][adr-emission]). A
loop's rounds re-read the settled context, and identity settles once in
the executor, so rounds cannot drift.

Upstream projection needs no new vocabulary either: the assertions source
grammar already covers `subject.id`, `subject.teams` and `claim.<name>`,
and the tenancy model adds `tenant.id` — the metering service's
`X-MaaS-Username` / `X-MaaS-Group` / `X-MaaS-Organization-ID` / `X-Tenant`
headers are projectable from existing sources. One hazard stands: a group
name containing a comma would forge an extra group in the comma-separated
`X-MaaS-Group` header, so the projection must reject such values.

## Security

- **Tenant spoofing.** The tenant is `tenant.id`, engine-written; covered
  by a `tests/security` case attempting header and body injection.
- **Key material bounds.** Control-character rejection and the 512-byte
  cap bound an attacker-influenced claim; values are never rewritten,
  only accepted or rejected.
- **Capability discipline.** `read_subject`, `read_teams`, `read_claims`,
  `read_client` and `read_metadata` gate every binding source, and the load
  fails when a binding lacks its capability.
- **Coordination.** The tenant seam belongs to the [tenancy model (00317)](https://github.com/praxis-proxy/policy/pull/411);
  this proposal consumes `tenant.id` and defines no key of its own.

## Validation plan

| Acceptance criterion | Proof |
|---|---|
| Every supported authentication mode populates the dimensions where the claims exist ([#1657](https://github.com/praxis-proxy/praxis/issues/1657)) | api-key record, introspection response and TokenReview mapped through the shared claim mapper, in unit tests |
| N upstream calls perform N reads, each before dispatch ([#1659](https://github.com/praxis-proxy/praxis/issues/1659)) | loop test through the reference host; the stub backend counts reads |
| The read runs after authentication and rate limiting ([#1659](https://github.com/praxis-proxy/praxis/issues/1659)) | dispatch-order test: the `run(budget)` step fires after `require(authenticated)` and after the post-identity limit |
| A slow store produces a decision within the configured timeout ([#1659](https://github.com/praxis-proxy/praxis/issues/1659)) | paused-backend tests: a stalled acquisition times out within `connect_timeout_ms`, a stalled command within `command_timeout_ms`, and a decision always arrives within their sum; each case follows `on_error`, emits `budget.read_error` and records the decision. Load-validation tests: a `plugin_timeout` not exceeding the sum is refused, and so is a plugin-level `on_error` of `ignore` or `disable` |
| No source file in the workspace contains a metering key literal ([#1659](https://github.com/praxis-proxy/praxis/issues/1659)) | suite assertion over the tree |
| The event carries the exact values the read used ([#1658](https://github.com/praxis-proxy/praxis/issues/1658), [#1670](https://github.com/praxis-proxy/praxis/issues/1670)) | continuity test: the plugin's reported identity and resource equal the event's |
| A call that changes model produces a different resource read ([#1658](https://github.com/praxis-proxy/praxis/issues/1658)) | loop test: two rounds, different models, differently-keyed reads |
| Group and organization candidates both resolve ([#1668](https://github.com/praxis-proxy/praxis/issues/1668)) | binding-resolution unit tests + integration case against the scripted IdP |
| A metadata-sourced dimension resolves after its fetch step ([#1668](https://github.com/praxis-proxy/praxis/issues/1668)) | integration case with `metadata/http` supplying `organization` |
| A typo'd binding fails the load | plugin validation test naming the field |
| Every `llm:` route reaches the admission step ([#1659](https://github.com/praxis-proxy/praxis/issues/1659)) | load-validation test: a document with two `llm:` routes, one running `run(budget)` and one omitting it, is rejected naming the second; inheriting the step from `global.defaults.llm` covers both and loads; under `dispatch: hooks`, a `conditions:` block on the plugin is refused |
| An unmatched model cannot bypass admission ([#1659](https://github.com/praxis-proxy/praxis/issues/1659)) | host-side (praxis): with budget admission configured, `llm.require_route: true` denies an unmatched model; `llm.require_route: false` without a catch-all route reaching `run(budget)` fails the load; with such a catch-all, an unmatched model is read and admitted or denied by its flag |
| A binding without its capability fails the load | validation test: the default `groups` binding without `read_teams` is refused, naming both |
| A step reads the resolved identity without re-parsing the token ([#1668](https://github.com/praxis-proxy/praxis/issues/1668)) | policy test on the existing bag keys (`subject.*`, `claim.*`, `tenant.id`) |
| N rounds resolve identity once and use it N times ([#1668](https://github.com/praxis-proxy/praxis/issues/1668)) | loop test through the reference host |
| A document dispatching budget enforcement without a tenant section fails validation ([#1669](https://github.com/praxis-proxy/praxis/issues/1669)) | load-validation test |
| The read keys on the policy filter's configured provider | host-side (praxis): the read is keyed with the filter's `llm.provider`; a filter with none configured yields a missing dimension (503) |
| A missing model is an explicit, counted decision ([#1673](https://github.com/praxis-proxy/praxis/issues/1673)) | missing-model test: deny by default, allow when configured, counted both ways |
| A counter distinguishes missing identity dimensions ([#1669](https://github.com/praxis-proxy/praxis/issues/1669)) | missing/rejected on the read outcome + alarm; the host counts |
| Normalization exists in exactly one function ([#1670](https://github.com/praxis-proxy/praxis/issues/1670)) | the plugin's `normalize()` is the sole entry; the fixture asserts it |
| The same inputs produce the same key material on both sides ([#1670](https://github.com/praxis-proxy/praxis/issues/1670)) | the published fixture, asserted in-tree |
| A denied request returns a documented, distinguishable shape ([#1660](https://github.com/praxis-proxy/praxis/issues/1660)) | host-side (praxis) cases asserting the HTTP response through `llm_deny_rejection`: a `deny` read → status 429, a fail-closed outage → 503, a missing model → 400, a missing provider → 503; each body is an envelope of type `policy_violation` carrying the code, never `policy_pending`, and the violation sets no `proto_error_code` |
| A client cannot influence the over-budget signal ([#1660](https://github.com/praxis-proxy/praxis/issues/1660)) | host-side (praxis) security suite: an `over` read yields `x-praxis-over-budget: true` on both the upstream request and the client response; a client-supplied copy never reaches upstream, on `allow` or `over`; an `allow` read emits the header on neither |
| A missing identity dimension never denies | stub-backend test: an absent organization yields a tenant-scoped read, counted |
| A mid-loop denial returns a terminal response, not a truncated stream ([#1660](https://github.com/praxis-proxy/praxis/issues/1660)) | host-side; PPE half proven by the violation carrying completed-round context |
| Both fail modes configurable and tested; the default documented with rationale ([#1661](https://github.com/praxis-proxy/praxis/issues/1661)) | stub-backend tests for both modes; this proposal as the documented rationale |
| Absent reads allow without incrementing a failure counter ([#1661](https://github.com/praxis-proxy/praxis/issues/1661)) | stub-backend test counting absent and error separately |

## Open questions

1. **Comma in group names.** The service's `X-MaaS-Group` header is
   comma-separated, so a group containing a comma is ambiguous on that
   path. Reject at projection (proposed), or should the service accept a
   repeated header?
2. **Typed errors upstream.** `AdmissionError` is a single
   `BackendError(String)`, so a caller cannot split transient from
   permanent failure. Driving our own `KVStore` recovers the timeout
   classification at our layer; crate-internal failures stay opaque.
   Proposed upstream patch:

```rust
pub enum AdmissionError {
    Backend(String),                       // existing, retained
    Timeout,
    Unavailable(String),
    CorruptState { key: String, value: String },
}
```

3. **Provider when one filter routes across providers.** `cmf.llm_input`
   runs before routing: praxis's policy filter dispatches it in the body
   phase and sets the llm payload extension's `provider` from its static
   `llm.provider` setting (`attach_llm_attributes` in praxis's policy
   filter). That is correct only while each policy filter fronts a single
   provider. The request cannot supply the provider instead — the dialect
   is not the provider, and a model-to-provider catalog is a guess
   whenever routing can choose among providers for a model — and a guess
   fails open under the ADR's read/write pairing
   ([ADR, admission contract][adr-contract]). If a target deployment does
   route one filter's llm traffic across providers, the read needs a seam
   after endpoint selection and before dispatch, once per upstream call,
   without re-running the policy chain. Praxis already has that point
   (`on_selected_upstream_request_body`, which runs per exchange), and
   Limitador's QoS limits need the same view of model and provider.
   Upstream's `ratelimit.llm_input` is not an existing fit: praxis's policy
   filter does not dispatch it today, and its contract promises only
   `model_id`. Moving `cmf.llm_input` itself after routing is possible but
   costly: identity would resolve after routing, per-exchange dispatch
   would re-run policy effects (delegation, taint, audit) on retries, it
   conflicts with
   [#415](https://github.com/praxis-proxy/policy/pull/415)'s pre-routing
   "authorize, then bind", and it forecloses PPE's
   [`restrict`](../content/apl/restrict.md) — which praxis does not
   consume today. Does any target deployment route one policy filter's llm
   traffic across more than one provider? If so, a post-routing seam
   (a sibling admission hook, or a tightened `ratelimit.llm_input`
   dispatched there) is the follow-up.

[adr]: https://github.com/opendatahub-io/architecture-decision-records/blob/main/architecture-decision-records/ai-gateway/ODH-ADR-0001-Tokenomics.md
[adr-contract]: https://github.com/opendatahub-io/architecture-decision-records/blob/main/architecture-decision-records/ai-gateway/ODH-ADR-0001-Tokenomics.md#admission-contract
[adr-read]: https://github.com/opendatahub-io/architecture-decision-records/blob/main/architecture-decision-records/ai-gateway/ODH-ADR-0001-Tokenomics.md#api-admission-read
[adr-flow]: https://github.com/opendatahub-io/architecture-decision-records/blob/main/architecture-decision-records/ai-gateway/ODH-ADR-0001-Tokenomics.md#inference-flow-admission-and-accounting
[adr-enablement]: https://github.com/opendatahub-io/architecture-decision-records/blob/main/architecture-decision-records/ai-gateway/ODH-ADR-0001-Tokenomics.md#enablement
[adr-scoping]: https://github.com/opendatahub-io/architecture-decision-records/blob/main/architecture-decision-records/ai-gateway/ODH-ADR-0001-Tokenomics.md#group-and-organization-scoping
[adr-overshoot]: https://github.com/opendatahub-io/architecture-decision-records/blob/main/architecture-decision-records/ai-gateway/ODH-ADR-0001-Tokenomics.md#overshoot
[adr-emission]: https://github.com/opendatahub-io/architecture-decision-records/blob/main/architecture-decision-records/ai-gateway/ODH-ADR-0001-Tokenomics.md#consumption-emission
[adr-oq]: https://github.com/opendatahub-io/architecture-decision-records/blob/main/architecture-decision-records/ai-gateway/ODH-ADR-0001-Tokenomics.md#open-questions
