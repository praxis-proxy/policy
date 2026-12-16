---
issue: https://github.com/praxis-proxy/policy/issues/416
discussion: >-
  A budget/admission rate-limit plugin that admits every AI inference
  request against the metering service's budget flags — identity subjects
  bound from the settled context, read once per request through the
  service's published crate at ratelimit.llm_input, after authentication,
  the other limiters and the policy chain.
repos:
  - policy
  - praxis
status: proposed
authors:
  - didierofrivia
graduation_criteria:
  - One read per request at ratelimit.llm_input, after authentication, the
    preceding limiters and cmf.llm_input, before the upstream call, bounded
    by the read's configured timeouts.
  - The plugin is declared like any limiter — its own config block plus its
    place in rate_limits — and every llm route reaches it, with no opt-out.
  - The subjects populate wherever the credential or the settled context
    carries them; the tenant is always the document's tenant.id, and
    dispatching budget enforcement without a tenant section fails the load.
  - Normalization lives in exactly one function, applies no transform the
    metering service does not also apply, and is pinned by a fixture
    publishable to the service.
  - The values a request's read used are the ones its usage event carries.
  - Allow, over and deny each map to documented behaviour, and the
    over-budget signal is not client-influenceable.
  - Transient read failures follow a configurable fail mode with one
    documented default; permanent ones always deny; absence stays
    distinguishable from error.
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
identity) and what is being asked for (model, provider).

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
`groups`, `organization`, `tenant`, the ADR's subject kinds — and both the
admission read and the usage event are keyed on them. An absent flag
reads as `allow`, so the two silent failures drive the design: a
partially resolved identity selects a flag nobody wrote, and a
normalization mismatch produces flags that are written but never read.
Neither is visible until a budget silently never fires.

## Decisions

| Decision | Value | Section |
|---|---|---|
| Shape | a limiter with remote state: the Metering Service counts and decides, the plugin reads the decision; a rate-limit plugin, declared in `rate_limits:` like native limits | [Native and external metering](#native-and-external-metering) |
| Hook point | `ratelimit.llm_input`, once per request, after authentication, the preceding limiters and `cmf.llm_input`, before the upstream call; `ratelimit.llm_output`, required, carries the read's values to the usage event | [Hook point](#hook-point) |
| Coverage | `global.rate_limits` reaches every `llm:` route; no route may drop it | [Hook point](#hook-point) |
| Identity | `Subject { kind, id }` bindings — `user`, `group`, `organization` — over the settled, capability-gated context; groups capped | [Identity subjects](#identity-subjects) |
| Tenant | the document's `tenant.id` (the tenancy model, [00317](https://github.com/praxis-proxy/policy/pull/411)) — the ADR's "gateway configuration"; budget enforcement requires a tenant-bound document | [The plugin](#the-plugin) |
| Resource | model and provider from the request's llm payload extension; model from an explicit route only | [Resource dimensions](#resource-dimensions) |
| Normalization | trim only; byte-exact matching; one function, one shared fixture | [Normalization](#normalization) |
| Continuity | plugin-local state from `ratelimit.llm_input` to `ratelimit.llm_output`, the #417 pattern | [Continuity](#continuity) |
| `over` | forwards with `x-praxis-over-budget: true`; needs a Praxis change to pass a reserved header | [Enforcement](#enforcement) |
| Read failure | transient errors follow `on_error` (default `allow`); permanent ones always deny | [Read-failure policy](#read-failure-policy) |
| Flag staleness | no TTL; valid until the service rewrites | [Staleness](#staleness) |
| Key layout | the crate's, never reimplemented here | [The crate](#the-crate) |

## The flow

```
Client
  → AI route (dialect + shape)
  → authentication — identity resolves and settles
  → ratelimit.pre_identity / ratelimit.post_identity limiters
  → cmf.llm_input — the llm: route's policy chain
  → ratelimit.llm_input — rate_limits in declared order, the budget read
    among them
        deny        → 429
        read error  → transient: on_error; permanent: deny
        allow/over  → provider call
  → ratelimit.llm_output — the plugin reports the values its read used
  → capture usage + status, emit the usage event (P6/P7, praxis — not PPE)
        → collector → metering service
                        └─ writes admission flags → flag store
                                                     read back via the crate
```

Three parties, one decision: **PPE decides** — the plugin binds its
subjects from the settled, capability-gated context, reads the flags
through the crate over a valkey connection, and returns a violation with
a stable code; it never talks to the metering service, never writes an
admission key, and owns no HTTP client. **The praxis host presents,
captures and emits** — it dispatches the rate-limit hooks, maps
violations to the wire, writes the over-budget header, captures usage and
emits the event carrying the values the read used, and counts what PPE
signals. **The metering service owns the write side** — it prices usage
and writes the flags; its crate owns key computation on the read side.
The flag store is the meeting point: the service writes it, the crate
reads it, PPE never names a key.

## Native and external metering

A budget check is a limiter with remote state, not remote counters. The
counting happens in the Metering Service: it prices each usage event,
keeps the balances, and writes a precomputed admission flag —
`allow`, `over` or `deny`. The plugin never sees a counter and never
charges one; it only reads that flag and acts on it. It is still a peer
of the native limiters rather than a policy step, because it gates the
same requests at the same point. The intent is to support both on the
same contracts:

| | Native limits | External metering (this proposal) |
|---|---|---|
| Plugin | `ratelimit/limitador` | `budget/admission` |
| Who counts | the plugin, against in-process Limitador counters | the Metering Service; the plugin counts nothing |
| What the plugin reads | counters it checks and charges itself | a precomputed admission state, through the crate |
| Request check | `ratelimit.llm_input` ([#405](https://github.com/praxis-proxy/policy/pull/405)) | `ratelimit.llm_input` |
| Report after the call | `ratelimit.llm_output` charges tokens ([#417](https://github.com/praxis-proxy/policy/pull/417)) | `ratelimit.llm_output` hands the read's values to the usage event |
| Declared in | `rate_limits:` | `rate_limits:` |

Native request and token limits are tracked under
[#143](https://github.com/praxis-proxy/policy/issues/143) and
[#308](https://github.com/praxis-proxy/policy/issues/308). The ADR keeps
budget enforcement and rate limiting separate as concerns — QoS against
cost control — and this proposal keeps that separation in the plugins
while sharing their hooks and declaration. An operator lists both in one
`rate_limits:` block, in an explicit order.

## The crate

[`metering-admission`](https://github.com/redhat-et/pricetag-metering/tree/v2/metering-admission)
(branch `v2`) is the read side of the admission flags:

```rust
pub struct Subject { pub kind: String, pub id: String }
pub struct Identity { pub tenant: String, pub subjects: Vec<Subject> }
pub type Resource<'a> = HashMap<&'a str, &'a str>;
pub enum AdmissionResult { Allowed, Over, Denied }
pub enum AdmissionError { Backend(String), Timeout, Unavailable(String),
                          CorruptState { key: String, value: String } }
pub trait KVStore { async fn get(&self, keys: &[String]) -> Result<...>; }

impl AdmissionClient {
    pub fn new_with_store(store: Box<dyn KVStore + Send + Sync>) -> Self;
    pub async fn check_admission(&self, identity: &Identity, resource: &Resource<'_>)
        -> Result<AdmissionResult, AdmissionError>;
}
```

Properties that shape the design: the crate computes the keys and folds
results most-restrictive — "no metering key literal in the workspace"
holds by construction. It builds one key per subject with a non-empty id,
plus a tenant key that is always present, so a request with no user and
no groups still produces a tenant-scoped read, provided the document is
tenant-bound. Every key also carries the resource hash, so each budget is
per (subject, resource). A `group` subject's key is qualified with the
`organization` subject's id (`{org}/{name}`), and both parts are
percent-encoded first — `%` to `%25`, then `/` to `%2F`
([pricetag-metering#185](https://github.com/redhat-et/pricetag-metering/pull/185)),
so a `/` inside a name is never a separator. Group `acme/eng` in
organization `x` keys as `x/acme%2Feng`, distinct from group `eng` in
organization `acme`, and names containing `/` — Keycloak full-path groups,
the motivating case — are read like any other. Subject kinds are open in the crate; v1 binds only
the ADR's three request-time kinds. `Over` is not a denial — `over` is
written only for budget policies configured with soft overage, and hard
enforcement writes `deny` ([ADR, admission contract][adr-contract]). The
crate applies no normalization; escaping is its concern — "a name
containing a separator or wildcard cannot address another identity's
state" ([ADR, admission read][adr-read]) — and the normalization contract
is ours, below. Flags carry no TTL: a flag means "the service's last
write".

## Dependency

The crate must arrive on crates.io before `crates/builtins` can name it —
`deny.toml` admits no git sources, and the builtins crate is published.
Publication is pending and this proposal plans as if it will be there: the
optional dependency behind `experimental-budget` is the design, and
publication gates *when* the real backend lands, not *what* it is. The
pinned version must include
[pricetag-metering#185](https://github.com/redhat-et/pricetag-metering/pull/185):
before it, a group name containing `/` collides with another
organization's group key.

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
misses and silently reads as "no budget applies". The layer supports a
single node; a clustered metering store would need cluster support (open
question 3).

The connection is its own standalone block, not the `session_store`
reference. The ADR's store is the Metering Service's Redis, read with the
shared read-only secret the AI Gateway controller mounts into each
tenant's Praxis deployment ([ADR, enablement][adr-enablement]); the
session store is PPE's read-write taint store, and the two must not share
a connection. The standalone endpoint is a new reference kind for the
tenancy model's inventory — the admission scan already catches its
`redis(s)://` form in `plugins[].config`, and per the inventory's process
rule its row lands in the same change. No key prefix applies: the crate's
keys already carry the tenant.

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
pub enum AdmissionBackendError { Transient(String), Permanent(String) }
```

The crate's typed errors map onto that split. `Timeout` and `Unavailable`
(connection refused, I/O) are transient: an outage, which `on_error`
governs. `Backend` (any other store error — a wrong password, `NOAUTH`,
`NOPERM`) and `CorruptState` (a flag value the crate does not recognize)
are permanent: they deny whatever `on_error` says, so a misconfiguration
cannot fail open until someone fixes it. The adapter's own `KVStore`
classifies the valkey layer's errors the same way: acquisition and
command timeouts as `Timeout`, connection refusal and I/O as
`Unavailable`, authentication and authorization failures and anything
else as `Backend`.

## Hook point

The read runs at `ratelimit.llm_input`
([#405](https://github.com/praxis-proxy/policy/pull/405)), which the host
calls after `cmf.llm_input` allows, right before the upstream call. That
gives the ordering for free: authentication has settled, the earlier
limiters have run, and a request the policy chain denies never reaches
the store. Praxis wires the hook in
[praxis#1729](https://github.com/praxis-proxy/praxis/pull/1729), passing the
same extensions as at `cmf.llm_input`.

The hook runs **once per request**. A Praxis retry of the upstream call
does not run it again, so retries reuse the request's decision — the same
holds for native limits at this hook. The ADR's accounting unit is the
upstream call; the usage event still reports each attempt, and the read
admits the request as a whole. This departs from the umbrella's
"re-read per upstream call" — open question 4.

The plugin is selected like any limiter, through `rate_limits:`, where
the list order is the evaluation order:

<!-- validate: fragment -->
```yaml
global:
  rate_limits: [model-limit, budget]   # explicit order; covers every llm: route
```

Placed under `global`, it reaches every `llm:` route. The ADR makes
metering global with no per-tenant switch
([ADR, open question 7][adr-oq]), so the one rule left is that no route
may drop it: once a document configures `budget/admission`, a
`rate_limits:` block that removes it from any `llm:` route — with
`replace_inherited: true` — fails the load, naming the route.

A model that no `llm:` route selects reaches no route at all. Praxis
denies such a model while its `llm.require_route` setting is `true` (the
default); with it `false`, the model is admitted with no policy
evaluated. As a host contract, when the document configures
`budget/admission`, the host refuses to load `llm.require_route: false`;
Praxis already detects this gap and warns (`warn_on_inference_gaps` in its
policy filter), and with budget admission configured the warning becomes
a load error.

## The plugin

`crates/builtins/src/plugins/budget/`, mirroring `plugins/quota/`. The
factory refuses `mode != sequential` and a plugin-level `on_error` other
than `fail` (see [Read-failure policy](#read-failure-policy)). The plugin
registers both `ratelimit.llm_input` and `ratelimit.llm_output` from code
— the read, and the hand-off of its values to the usage event (see
[Continuity](#continuity)) — so the operator's `hooks:` list is
documentation, not a lever (quota's pattern).

<!-- validate: fragment -->
```yaml
tenant:                                # the tenancy model (00317) — in review
  id: team-alpha                       # budget enforcement requires this section

plugins:
  - name: model-limit                  # native limits, unchanged
    kind: ratelimit/limitador
    hooks: [ratelimit.llm_input]
    # ...

  - name: budget
    kind: budget/admission
    hooks: [ratelimit.llm_input, ratelimit.llm_output]  # both registered from code
    capabilities: [read_subject, read_teams, read_claims]
    mode: sequential
    config:
      connection:                      # the Metering Service's Redis, not the session store
        endpoint: valkey.metering.svc:6379
        tls: true
        username: praxis-ro
        password: { file: /var/run/secrets/metering-redis/password }  # the shared read-only secret
        command_timeout_ms: 250
      identity:                        # Subject { kind, id } for the crate
        subjects:
          - { kind: user,         from: subject.id }
          - { kind: group,        from: subject.teams, max: 50 }
          - { kind: organization, from: [claim.org_id] }
      on_error: allow                  # transient errors only
      on_missing_dimension: deny       # a missing model or provider denies

global:
  rate_limits: [model-limit, budget]   # explicit order, covers every llm: route

routes:
  - llm: claude-sonnet
  - llm: gpt-4o
```

| Field | Type | Default | Optionality | Meaning |
|---|---|---|---|---|
| `connection` | a valkey block — `endpoint`, `tls`, `username`, `password` (`{env}` or `{file}`), timeouts | — | required | the Metering Service's Redis, read with the shared read-only secret; no key prefix |
| `identity.subjects` | list of `{ kind, from, max }` | the three entries above | optional | one entry per subject kind |
| `identity.subjects[].kind` | `user` \| `group` \| `organization` | — | required | the crate's subject kind; each kind at most once |
| `identity.subjects[].from` | source ref or candidate list | — | required | where the id comes from — see [Identity subjects](#identity-subjects) |
| `identity.subjects[].max` | integer | `50` for `group` | optional | `group` only: the most groups one request may carry |
| `on_error` | `allow` \| `deny` | `allow` | optional | a transient read failure follows this mode — see [Read-failure policy](#read-failure-policy) |
| `on_missing_dimension` | `deny` \| `allow` | `deny` | optional | a missing resource dimension; never applies to identity |

The typed config uses `deny_unknown_fields` with a hand-written
`validate()` — the quota pattern, because a typo in an optional field
would silently fail open. Documentation lands with the plugin: a row in
`docs/content/reference/builtins.md`, the configuration reference and the
rate-limiting guide, in the same change.

**There is deliberately no tenant subject.** The tenant is the document's
`tenant.id` — the single authoritative source the
[tenant boundary model (00317)](https://github.com/praxis-proxy/policy/pull/411)
fixes: engine-written, RFC 1123-validated, never request-derived, never
sourced from a claim or fetched metadata. A document that configures this
plugin without a `tenant:` section fails the load. Without a tenant there
is no tenant key material, and unattributable must never become
unbudgeted; and because `tenant.id` is constrained at load to the RFC 1123
subdomain shape, it can never reach `normalize()` rejectably. It is also
the one string the ADR requires to be "identical in the Redis key prefix,
the event's `identity.tenant`, and the filter configuration"
([ADR, open question 8][adr-oq]).

## Identity subjects

Every supported authentication mode funnels through one shared claim
mapper (`identity/mapping`): JWT claims, an API-key directory record, an
RFC 7662 introspection response and a Kubernetes TokenReview's
`status.user` all map onto the same subject slots — the same field means
the same thing whichever credential produced it. The subjects therefore
populate wherever the credential carries them
([#1657](https://github.com/praxis-proxy/praxis/issues/1657)'s "where the
claims exist"), with no per-mode code:

| Mode | `user` | `group` | `organization` |
|---|---|---|---|
| JWT (`identity/jwt`) | `sub` | `teams`, falling back to `groups` | minted claim, if any |
| API key (`identity/api-key`) | record field | record field via `record_map` | record field via `record_map` |
| OAuth introspection | RFC 7662 `sub` | response claims via `claim_map` | response claim |
| Kubernetes TokenReview | `status.user.username` | `status.user.groups` | `extra` field, if populated |

**Sources.** A `from` is a closed, load-validated vocabulary — `subject.*`,
`claim.*`, `client.*` (including `client.client_id` and `client.claim.*`),
`metadata.<instance>.*` — or an ordered candidate list of them. An unknown
reference fails the load naming the entry. Policies already see
`subject.*`, `claim.*` and — with the tenancy model — `tenant.id`, so "a
filter in a step reads the resolved identity without re-parsing the
token" ([#1668](https://github.com/praxis-proxy/praxis/issues/1668)) holds
on existing keys. A `metadata.` source needs a declared `metadata/http`
plugin of that name and the `read_metadata` capability, and its fetched
record must be present in the extensions `ratelimit.llm_input` receives.
That is not automatic: the `fetch()` step runs in `cmf.llm_input`'s
`authorization.pre_invocation` chain, which installs the record in that
invocation's extensions, while `ratelimit.llm_input` is a separate
dispatch that receives the extensions the host passes it. One of two
mechanisms must carry the value across: the fetch runs as part of the
limiter's own `ratelimit.llm_input` dispatch, or the host passes the
record acquired in `cmf.llm_input` across the hook boundary into
`ratelimit.llm_input`. Until one is in place, a `metadata.` source fails
the load rather than reading as absent — an organization budget
configured that way would otherwise never be checked.

**Capabilities.** Every source must be covered by a declared capability,
checked at load: `subject.id` needs `read_subject`, `subject.teams` needs
`read_teams`, `claim.*` needs `read_claims`, `client.*` needs
`read_client`, and `metadata.*` needs `read_metadata`. A missing one fails
the load naming the subject and the capability: capability filtering
hands a plugin an empty value rather than an error (an absent
`read_teams` yields no teams), so an uncovered source would otherwise
silently drop a subject.

**Organization.** It defaults to `claim.org_id`: the ADR resolves the
organization "from OIDC claims (`org_id`)", and in the AI Grid shared-OIDC
model each token carries exactly one `org_id` ([ADR, group and
organization scoping][adr-scoping]). Where the claim is absent — vanilla
deployments without AI Grid organizations — no organization subject is
sent and no organization key is read.

**Groups.** They pass as plain names, exactly as received from the token;
the crate qualifies each key with the organization ([ADR, group and
organization scoping][adr-scoping]), and the plugin never qualifies a name
itself. A `/` in a group name needs no handling on the read side: the
crate encodes it (see [The crate](#the-crate)). The write side cannot yet
budget such a group: the service reads the first `/` in a policy subject
as organization qualification, so no policy can target a group whose
literal name contains `/`, and its flag is never written
([pricetag-metering#185](https://github.com/redhat-et/pricetag-metering/pull/185)).
Such a group therefore has no group-level budget, while the request's
other levels — user, organization, tenant and its other groups — are
still read and enforced. The plugin reads it and counts it
(`budget.attribution_incomplete`) so operators can see that traffic;
denying it would refuse every user carrying such a group to protect a
budget nobody can create. Open question 1 asks how a policy should name
it. A group value `normalize()` rejects denies
the request with `budget.group_rejected` (403), counted. Omitting it and
reading the request's other subjects and the tenant would silently skip
that group's budget — the same reason the cap below denies rather than
truncates. Each group is one key per read, so groups are capped: a request
carrying more than `max` groups (default 50) is denied with
`budget.too_many_groups` and counted, rather than truncated — dropping
groups would silently skip their budgets.

## Resource dimensions

The read is keyed per (subjects, resource). The resource dimensions —
`model` and `provider` — are read natively from the request's llm payload
extension, and one derivation for admission and emission
([#1672](https://github.com/praxis-proxy/praxis/issues/1672)) rides the
[continuity](#continuity) hand-off.

**Provider.** In v1 it is the policy filter's configured one: Praxis sets
the llm payload extension's `provider` from the filter's `llm.provider`
setting, which is correct when each policy filter fronts a single
provider — v1's supported deployment shape. A filter with none
configured yields a missing dimension under `on_missing_dimension`,
never a guess. It is gateway knowledge, never echoed from client input. One
filter routing across several providers is open question 2.

**Model.** It is whatever the client sends, and every key — user, group,
organization and tenant alike — carries the resource hash. A name nobody
budgeted therefore reads as absent at every level, and under the ADR's
first-contact rule each new name is admitted once before its flags exist
([ADR, overshoot][adr-overshoot]). A wildcard route would let a client mint
such names at will — case and alias variants of a real model included.
A single-string `llm:` selector is a glob, so `llm: "gpt-*"` does the same
for every name it matches. Once a document configures `budget/admission`,
a single-string `llm:` selector containing `*` or `?` fails the load.
Name lists are unaffected: their elements match exactly, so a listed
`"gpt-*"` selects only a model literally named that and cannot mint
names. Explicit model names, single or listed, stay valid.
Every budgeted model then needs an explicit route, which with
`llm.require_route` enforced (above) means the model in the key is
always one an operator named.

Values pass through the same `normalize()` as the subjects; a rejected
value is a missing dimension.

## Normalization

Verified against the metering service's source, not assumed: no case
folding or Unicode normalization anywhere on an identity path; the only
transform is `strings.TrimSpace` on the forwarded identity headers, empty
after trim meaning absent (the crate likewise skips a subject with an
empty id); and policy subjects match event identity by exact string
equality (`accounting.MatchSubjects`).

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
| 2 | Empty after trim is absent | matches the service handler, and the crate skips a subject with an empty id |
| 3 | Reject any C0 or C1 control character | unprintable key material is never intentional |
| 4 | Reject above 512 bytes | bounds key size against an attacker-influenced claim |
| 5 | No case change | the service folds nothing; exact equality is how subjects match |
| 6 | No Unicode normalization | the service applies none; NFC here would rewrite a value an operator pasted verbatim into a policy |
| 7 | No value transforms | consistent with the tree's stance (the Auth0 preset refuses to strip `@clients`) |

Every rule either matches a transform the service also applies, or
rejects — none rewrites a value into a different one. `normalize()` lives
in the budget plugin, serving subject and resource values alike. The
shared fixture pins the agreement: a golden input→output table under the
test fixtures, asserted in-tree and publishable verbatim to the metering
service team. It contains no key strings; key layout belongs to the
crate.

## Unattributable and missing dimensions

- **Identity.** A request missing a user, groups or an organization is
  admitted to a tenant-scoped read — the crate builds the tenant key
  unconditionally, so such traffic is enforced against the tenant budget
  rather than escaping budgeting. A missing subject never denies: it is
  the ADR's normal case, not an error for authenticated traffic. A missing
  or rejected subject is counted (`budget.attribution_incomplete`). A
  rejected group is the exception: it denies the request (see
  [Identity subjects](#identity-subjects)).
- **Resource.** `on_missing_dimension: deny` is the default, with stable
  code `budget.resource_missing`; `allow` is the explicit operator choice
  for deployments that accept dimensionless budgeting — and counted the
  same way (`budget.resource_incomplete`). The ADR's resource map is a
  contract — "Praxis therefore resolves one canonical resource map per
  model" ([ADR, admission contract][adr-contract]) — so a request that
  cannot produce it is refused rather than keyed against a hash nobody
  wrote.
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
  | `budget.backend_unavailable` | 503 | a transient failure under `on_error: deny`, or any permanent failure |
  | `budget.resource_missing` | 400 | the request names no model — the client can fix it |
  | `budget.resource_missing` | 503 | the gateway produced no provider — the client cannot |
  | `budget.too_many_groups` | 403 | the identity carries more groups than `max` |
  | `budget.group_rejected` | 403 | a group value `normalize()` rejects |

  An outage reported as 429 would send clients into budget back-off for a
  gateway fault, so only exhaustion carries 429, keeping denials
  distinguishable by code and status
  ([#1678](https://github.com/praxis-proxy/praxis/issues/1678)). The status
  travels in the violation's `details["http.status"]`, the field Praxis's
  rejection reads for limiter denials; the violation never sets
  `proto_error_code`, which Praxis reserves for suspended approvals.
- **`over`** forwards the request with `x-praxis-over-budget: true`, as
  the ADR's admission contract prescribes ([ADR, inference
  flow][adr-flow]): the plugin reports the state on its result, and the
  host writes the header upstream and on the response. Whether a budget
  is soft or hard is decided by its policy in the Metering Service —
  `over` is only ever written for soft overage — so the gateway has no
  knob to reinterpret it. Praxis today rejects any client request carrying
  an `x-praxis-*` header with 400 and strips that prefix in both
  directions, so a client cannot spoof the signal
  ([#1679](https://github.com/praxis-proxy/praxis/issues/1679)) — but the
  gateway's own header would be stripped too. The header needs a Praxis
  change that lets the host emit this one name upstream and on the
  response, while client copies stay rejected.
- **Mid-loop denial** ([#1680](https://github.com/praxis-proxy/praxis/issues/1680)):
  the violation stops the request before the upstream call; presenting it
  as a terminal response rather than a truncated stream is the host's
  half. PPE supplies the violation and its code.
- **Scope**: `llm` routes only; tool callouts are excluded.

## Read-failure policy

- **Transient failures** (`Timeout`, `Unavailable`) follow `on_error`.
  The default is `allow`, following the ADR's lean: it leaves the default
  open — "fail-open risks unbounded spend during an outage, fail-closed
  turns a metering outage into an inference outage" — and notes that
  treating the metering plane as cost control rather than a security
  boundary argues for fail-open plus alerting
  ([ADR, open question 1][adr-oq]). `deny` is available, and both are
  tested. The AI Gateway controller renders the choice and timeout into
  each tenant's admission configuration ([ADR, enablement][adr-enablement]),
  and per-tenant annotations may override only those two
  ([ADR, open question 7][adr-oq]).
- **Permanent failures** (`Backend`, `CorruptState`) deny whatever
  `on_error` says, as `budget.backend_unavailable` (503): a wrong
  password or `NOPERM` would otherwise fail open until someone fixes the
  configuration, and a corrupt flag would turn into unlimited access. A
  corrupt flag raises its own alarm (`budget.corrupt_state`) naming the
  key.
- **Absence versus error** ([#1682](https://github.com/praxis-proxy/praxis/issues/1682)):
  an all-keys-miss read is a successful `Allowed` — the service's
  no-budget design — and must not increment a failure counter. A failure
  increments one; the plugin emits a rate-limited alarm
  (`budget.read_error`) plus a decision-log record, and the host counts.
- **Latency** ([#1683](https://github.com/praxis-proxy/praxis/issues/1683)):
  the valkey layer bounds connection acquisition and command execution
  with separate timeouts, applied one after the other. The read is one
  acquisition plus one bulk read, with no retries, so the worst case is
  `connect_timeout_ms + command_timeout_ms`. A timeout at either stage is
  a transient failure. The executor's own deadline,
  `engine_settings.plugin_timeout` (engine-wide, in seconds), must not cut
  the read short: the load fails unless `plugin_timeout` exceeds that sum.
  If the executor deadline fires anyway, the framework decides, not the
  plugin: it denies with code `plugin_timeout`, which renders as 403. To
  keep that path from failing open, the factory refuses a plugin-level
  `on_error` other than `fail`.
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
usage-event pipeline latency ([ADR, overshoot][adr-overshoot]). If the
Metering Service stalls, flags freeze at their last values; the ADR leaves
open whether Praxis should treat an unexpectedly old flag as unknown
([ADR, open question 4][adr-oq]), but the crate exposes no flag age, so
the gateway serves what it reads — staleness is detected by the Metering
Service's flag-recompute-age alert, not by the proxy. The all-keys-missed
detector does not cover this case, because a stale flag is a hit, not a
miss; the service's full republish on startup and Redis reconnect is what
keeps a flushed store from reading as "unlimited".

Absent flags mean `allow`, by design: "absence means no budget applies at
that identity level" ([ADR, the contract][adr-the-contract]), and the
crate's contract reads "an identity with no budget reads as `allow`, never
as an error" ([ADR, the crate][adr-the-crate]). That is
what lets unmetered traffic be tracked — a request may match no policy,
or match one whose resource keys differ, and no admission keys exist in
either case; it is still admitted and still emits its usage event. The
consequence is the ADR's first-contact window: a flag is written by the
first accounted event for its (subject, resource) pair, so "the first
request carrying it is admitted regardless of budget state"
([ADR, overshoot][adr-overshoot]) — even under a budget created with no
capacity. The service does not write `deny` at policy creation, and the
gateway does not treat absence as anything but `allow`.

## Continuity

The values a request's read keyed on must be the ones its usage event
carries: "the map Praxis passes to the crate at admission must be the
same map it emits in the usage event — … any divergence reads as an
absent flag and fails open" ([ADR, admission contract][adr-contract]), and
#1670 asks that "a call's event identity is the identical value used for
its admission read".

The plugin follows the pattern
[#417](https://github.com/praxis-proxy/policy/pull/417) uses for token
limits. At `ratelimit.llm_input` it saves the subjects and resource it
read into plugin-local state, on the allow path only. At
`ratelimit.llm_output` it takes them back and reports them on its result,
and the host stamps the usage event — its OTEL log record
([ADR, consumption emission][adr-emission]) — from that report rather
than resolving identity again. A denial ends the request before the model
is called, so the output hook does not run and the state is discarded.
Taking the state, rather than reading it, guards against a second
dispatch.

`ratelimit.llm_output` is required: the plugin registers it from code, and
the host always stamps the event from the plugin's report, never from
values it resolves itself. A second resolution could not be relied on to
match — a candidate list or a fetched-metadata source can yield a
different value at emission than at admission — and keeping one emission
path is also the simpler implementation, for the plugin and the host
alike.

Upstream projection needs no new vocabulary: the assertions source
grammar already covers `subject.id`, `subject.teams` and `claim.<name>`,
and the tenancy model adds `tenant.id` — the metering service's
`X-MaaS-Username` / `X-MaaS-Group` / `X-MaaS-Organization-ID` / `X-Tenant`
headers are projectable from existing sources. One hazard stands: a group
name containing a comma would forge an extra group in the comma-separated
`X-MaaS-Group` header, so the projection must reject such values.

## Security

- **Tenant spoofing.** The tenant is `tenant.id`, engine-written; covered
  by a `tests/security` case attempting header and body injection.
- **Shared read credential.** Per the ADR, every gateway reads with one
  shared read-only secret and tenancy is soft: a compromised Praxis pod
  can read another tenant's flags by constructing its keys, though it
  cannot alter them. The ADR accepts this, since flags reveal budget
  exhaustion rather than usage or configuration, and per-tenant ACLs can
  be layered on later without changing the key layout
  ([ADR, multi-tenancy][adr-tenancy]).
- **Key material bounds.** Control-character rejection, the 512-byte cap
  and the group cap bound an attacker-influenced claim and the keys per
  read; values are never rewritten, only accepted or rejected.
- **Capability discipline.** `read_subject`, `read_teams`, `read_claims`,
  `read_client` and `read_metadata` gate every subject source, and the load
  fails when a source lacks its capability.
- **Coordination.** The tenant seam belongs to the
  [tenancy model (00317)](https://github.com/praxis-proxy/policy/pull/411);
  this proposal consumes `tenant.id` and defines no key of its own.

## Implementation plan

The parts land in this order; each is reviewable on its own.

1. **Plugin against the stub** (this repository). `budget/admission` on
   `ratelimit.llm_input` and `ratelimit.llm_output`: subject bindings and
   their load validation, `normalize()` and its shared fixture, the
   `AdmissionBackend` trait with the in-memory stub, status mapping,
   error classification, the group cap and the continuity local state.
   It needs nothing outside the plugin and runs entirely against the
   stub.
2. **Engine checks** (this repository, core). The checks that need more
   than the plugin's own config — `FactoryContext` carries only
   `session_store` today: the tenant-bound requirement (with 00317), the
   `plugin_timeout` bound, the `rate_limits:` no-opt-out rule and the
   refusal of single-string `llm:` selectors containing `*` or `?`, and of `metadata.`
   sources until a carry-over mechanism exists.
3. **Valkey adapter.** The `KVStore` over the valkey layer, its error
   classification, and verbatim keys.
4. **Crate dependency.** `metering-admission` behind
   `experimental-budget` once it is on crates.io; until then step 1's stub
   carries the tests.
5. **Praxis** (praxis repository). `ratelimit.llm_input` wiring
   ([praxis#1729](https://github.com/praxis-proxy/praxis/pull/1729)),
   `ratelimit.llm_output` dispatch, refusing `llm.require_route: false`
   with budget admission configured, emitting `x-praxis-over-budget`
   through the reserved-header rule, and stamping the usage event from the
   plugin's report.
6. **Documentation.** The builtins reference, the configuration
   reference and the rate-limiting guide, alongside the plugin.

## Validation plan

| Acceptance criterion | Proof |
|---|---|
| Every supported authentication mode populates the subjects where the claims exist ([#1657](https://github.com/praxis-proxy/praxis/issues/1657)) | api-key record, introspection response and TokenReview mapped through the shared claim mapper, in unit tests |
| One read per request, before the upstream call ([#1659](https://github.com/praxis-proxy/praxis/issues/1659)) | host-side: the read runs at `ratelimit.llm_input` after `cmf.llm_input` allows, in `rate_limits:` order; a policy-denied request never reaches it; a retried upstream call does not read again |
| A slow store produces a decision within the configured timeouts ([#1659](https://github.com/praxis-proxy/praxis/issues/1659)) | paused-backend tests: a stalled acquisition times out within `connect_timeout_ms`, a stalled command within `command_timeout_ms`, and a decision always arrives within their sum; each case follows `on_error`. Load-validation tests: a `plugin_timeout` not exceeding the sum is refused, and so is a plugin-level `on_error` of `ignore` or `disable` |
| No source file in the workspace contains a metering key literal ([#1659](https://github.com/praxis-proxy/praxis/issues/1659)) | suite assertion over the tree |
| Every `llm:` route reaches the read ([#1659](https://github.com/praxis-proxy/praxis/issues/1659)) | load-validation tests: `global.rate_limits` covers two routes; a route that drops the plugin with `replace_inherited: true` is refused, naming it |
| An unbudgeted model cannot be minted ([#1658](https://github.com/praxis-proxy/praxis/issues/1658)) | load-validation tests with budget admission configured: `llm: "*"`, `llm: "gpt-*"` and `llm: "gpt-4?"` are each refused; a name list containing `"gpt-*"` loads and selects only a model literally named `gpt-*`; explicit names, single or listed, load; host-side: `llm.require_route: false` is refused, and an unmatched model is denied |
| The event carries the exact values the read used ([#1658](https://github.com/praxis-proxy/praxis/issues/1658), [#1670](https://github.com/praxis-proxy/praxis/issues/1670)) | continuity test: the values reported at `ratelimit.llm_output` equal the ones read, including candidate-list and metadata-sourced subjects; a denial writes no state; a second output dispatch finds none; the plugin registers both hooks whatever its `hooks:` list says |
| Group and organization sources resolve ([#1668](https://github.com/praxis-proxy/praxis/issues/1668)) | binding-resolution unit tests + integration case against the scripted IdP |
| A metadata-sourced subject resolves after its fetch step ([#1668](https://github.com/praxis-proxy/praxis/issues/1668)) | integration case with `metadata/http` supplying `organization`: the record reaches `ratelimit.llm_input` and the organization key is read; until a carry-over mechanism exists, a `metadata.` source is refused at load |
| A typo'd source or an uncovered capability fails the load | validation tests naming the entry; the default `group` source without `read_teams` is refused |
| Subjects reach the crate as the ADR expects | unit test: a user, two groups and an organization become four subjects; an absent organization adds none; groups pass unqualified and the crate's keys carry `{org}/{group}` |
| Groups cannot collide across organizations | unit tests against the crate: group `acme/eng` with organization `x` reads under `x/acme%2Feng`, and group `eng` with organization `acme` under `acme/eng` — two distinct keys; a literal-slash group is read, not denied, and counted as `budget.attribution_incomplete`; a group with a control character denies with `budget.group_rejected`, counted |
| The group cap holds | unit test: `max + 1` groups deny with `budget.too_many_groups`, counted; `max` groups read normally |
| A step reads the resolved identity without re-parsing the token ([#1668](https://github.com/praxis-proxy/praxis/issues/1668)) | policy test on the existing bag keys (`subject.*`, `claim.*`, `tenant.id`) |
| A document configuring budget enforcement without a tenant section fails validation ([#1669](https://github.com/praxis-proxy/praxis/issues/1669)) | load-validation test |
| The read keys on the policy filter's configured provider | host-side: the read is keyed with the filter's `llm.provider`; a filter with none configured yields a missing dimension (503) |
| A missing model is an explicit, counted decision ([#1673](https://github.com/praxis-proxy/praxis/issues/1673)) | missing-model test: deny by default, allow when configured, counted both ways |
| A missing subject never denies ([#1669](https://github.com/praxis-proxy/praxis/issues/1669)) | stub-backend test: an absent organization yields a tenant-scoped read, counted |
| Normalization exists in exactly one function ([#1670](https://github.com/praxis-proxy/praxis/issues/1670)) | the plugin's `normalize()` is the sole entry; the fixture asserts it |
| The same inputs produce the same key material on both sides ([#1670](https://github.com/praxis-proxy/praxis/issues/1670)) | the published fixture, asserted in-tree |
| A denied request returns a documented, distinguishable shape ([#1660](https://github.com/praxis-proxy/praxis/issues/1660)) | host-side cases asserting the HTTP response: a `deny` read → 429, a failure → 503, a missing model → 400, a missing provider → 503, too many groups → 403; the violation carries its code and no `proto_error_code` |
| A client cannot influence the over-budget signal ([#1660](https://github.com/praxis-proxy/praxis/issues/1660)) | host-side, after the Praxis change: an `over` read yields `x-praxis-over-budget: true` upstream and on the response; a client request carrying the header is rejected with 400; an `allow` read emits it on neither |
| Transient failures follow the fail mode; permanent ones never admit ([#1661](https://github.com/praxis-proxy/praxis/issues/1661)) | stub-backend tests: `Timeout` and `Unavailable` follow `on_error` under both modes; `Backend` and `CorruptState` deny under both, `CorruptState` raising `budget.corrupt_state` |
| Absent reads allow without incrementing a failure counter ([#1661](https://github.com/praxis-proxy/praxis/issues/1661)) | stub-backend test counting absent and error separately |

## Open questions

1. **Separators in group names.** Two gaps remain on the service side.
   **Slash:** the crate keys a literal `research/eng` group as
   `research%2Feng`
   ([pricetag-metering#185](https://github.com/redhat-et/pricetag-metering/pull/185)),
   but a policy subject's first `/` always reads as organization
   qualification, so no policy can budget that group — an operator who
   writes `research/eng` meaning the literal Keycloak group gets group
   `eng` in organization `research` instead. How should a policy name a
   group whose literal name contains `/` — for instance, accepting an
   encoded subject name (`research%2Feng`) as literal? **Comma:** a `,`
   forges an extra group in the comma-separated `X-MaaS-Group` header, so
   the projection rejects such groups. Should the service accept a
   repeated header instead?
2. **Provider when one filter routes across providers.** The read runs at
   `ratelimit.llm_input`, which Praxis calls before routing with the same
   extensions as `cmf.llm_input`; Praxis sets the llm payload extension's
   `provider` from the policy filter's static `llm.provider` setting
   (`attach_llm_attributes` in its policy filter). That is correct only
   while each policy filter fronts a single provider. The request cannot
   supply the provider instead — the dialect is not the provider, and a
   model-to-provider catalog is a guess whenever routing can choose among
   providers for a model — and a guess fails open under the ADR's
   read/write pairing ([ADR, admission contract][adr-contract]). If a
   target deployment routes one filter's llm traffic across providers, the
   read needs the selected provider, after endpoint selection and before
   dispatch. Praxis already has that point
   (`on_selected_upstream_request_body`, which runs per exchange), and
   native QoS limits keyed on provider would need the same view. Does any
   target deployment route one policy filter's llm traffic across more
   than one provider?
3. **A clustered metering store.** The valkey connection layer supports a
   single node. Is the Metering Service's Redis a single node, or might it
   be clustered? A cluster would need cluster support in the layer.
4. **Admission per request, not per attempt.** The umbrella's decisions
   ([#1656](https://github.com/praxis-proxy/praxis/issues/1656)) say
   "re-read per upstream call, before dispatch", and
   [#1675](https://github.com/praxis-proxy/praxis/issues/1675) asks for N
   reads for N upstream calls. `ratelimit.llm_input` runs once per request:
   a Praxis retry reuses the request's decision. Re-reading on every retry
   would mean Praxis re-dispatching the hook per attempt, which re-runs
   every limiter in `rate_limits:` — native request limits would then count
   retries too — so it is not a change this plugin can make alone. The
   practical gap is small: a flag changes only once the accounting
   pipeline catches up, so it rarely flips between immediate retries, and
   failed attempts rarely consume tokens. Is once per request acceptable
   for v1, or should Praxis dispatch the rate-limit hooks per attempt —
   and if so, should native limits opt out of the re-dispatch?

[adr]: https://github.com/opendatahub-io/architecture-decision-records/blob/main/architecture-decision-records/ai-gateway/ODH-ADR-0001-Tokenomics.md
[adr-contract]: https://github.com/opendatahub-io/architecture-decision-records/blob/main/architecture-decision-records/ai-gateway/ODH-ADR-0001-Tokenomics.md#admission-contract
[adr-read]: https://github.com/opendatahub-io/architecture-decision-records/blob/main/architecture-decision-records/ai-gateway/ODH-ADR-0001-Tokenomics.md#api-admission-read
[adr-flow]: https://github.com/opendatahub-io/architecture-decision-records/blob/main/architecture-decision-records/ai-gateway/ODH-ADR-0001-Tokenomics.md#inference-flow-admission-and-accounting
[adr-enablement]: https://github.com/opendatahub-io/architecture-decision-records/blob/main/architecture-decision-records/ai-gateway/ODH-ADR-0001-Tokenomics.md#enablement
[adr-scoping]: https://github.com/opendatahub-io/architecture-decision-records/blob/main/architecture-decision-records/ai-gateway/ODH-ADR-0001-Tokenomics.md#group-and-organization-scoping
[adr-overshoot]: https://github.com/opendatahub-io/architecture-decision-records/blob/main/architecture-decision-records/ai-gateway/ODH-ADR-0001-Tokenomics.md#overshoot
[adr-the-contract]: https://github.com/opendatahub-io/architecture-decision-records/blob/main/architecture-decision-records/ai-gateway/ODH-ADR-0001-Tokenomics.md#the-contract
[adr-the-crate]: https://github.com/opendatahub-io/architecture-decision-records/blob/main/architecture-decision-records/ai-gateway/ODH-ADR-0001-Tokenomics.md#the-crate
[adr-emission]: https://github.com/opendatahub-io/architecture-decision-records/blob/main/architecture-decision-records/ai-gateway/ODH-ADR-0001-Tokenomics.md#consumption-emission
[adr-tenancy]: https://github.com/opendatahub-io/architecture-decision-records/blob/main/architecture-decision-records/ai-gateway/ODH-ADR-0001-Tokenomics.md#multi-tenancy
[adr-oq]: https://github.com/opendatahub-io/architecture-decision-records/blob/main/architecture-decision-records/ai-gateway/ODH-ADR-0001-Tokenomics.md#open-questions
