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
| Hook point | `cmf.llm_input`; per upstream call; after auth and rate limiting, made explicit by a `run(budget)` step | [Hook point](#hook-point) |
| Identity dimensions | `subject.id`, `subject.teams`, candidates for `organization`; every auth mode through the shared claim mapper | [Identity dimensions](#identity-dimensions) |
| Tenant | the document's `tenant.id` (the tenancy model, [00317](https://github.com/praxis-proxy/policy/pull/411)); never a binding; budget enforcement requires a tenant-bound document | [Plugin](#the-plugin) |
| Resource dimensions | model and provider read from the call's own payload; provider is gateway knowledge, never client-echoed | [Resource dimensions](#resource-dimensions) |
| Normalization | trim only; byte-exact matching; one function, one shared fixture | [Normalization](#normalization) |
| Continuity | the read hands the host the exact values it used; the event carries them verbatim | [Continuity](#continuity) |
| Unattributable traffic | tenant-scoped read, never unbudgeted; missing dimensions explicit and counted | [Unattributable and missing dimensions](#unattributable-and-missing-dimensions) |
| `over` | admits (soft overage); the signal is not client-influenceable | [Enforcement](#enforcement) |
| Read failure | fail-closed default, both modes configurable | [Read-failure policy](#read-failure-policy) |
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
tenant-bound. `Over` is not a denial — the service's `OverageState`
writes `over` for soft overage, which "keeps admitting with the
over-budget signal". No normalization: identity names are interpolated
verbatim; the contract is ours, below. Flags carry no TTL: a flag means
"the service's last write".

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
replay guard both hold one via `FactoryContext`. The store connection
reuses the `session_store` reference kind, so it is governed exactly as
CIBA's correlation store is (the [tenancy inventory](https://github.com/praxis-proxy/policy/pull/411)'s row 16): in a
tenant-bound document the endpoint must be within
`tenant.trusted.endpoints`, authority form. No new inventory row is needed
while the plugin reuses that kind; if it ever grows a reference kind of
its own, the row lands in the same change, per the inventory's process
rule.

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
entity. Nothing else satisfies the requirements: it is **per upstream
call** (each loop round re-enters it, so N calls perform N reads by
construction — the rate-limit hooks fire once per request, `http.request`
once per HTTP request); it **carries the key material** (the settled,
capability-gated extensions and the call's own llm payload); and it sits
**after authentication and rate limiting** — the documented dispatch order
is `ratelimit.pre_identity` → identity resolution → (body phase) identity
resolution → `ratelimit.post_identity` → `cmf.*_pre_invoke` → assertions →
upstream.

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

Rejected: `ratelimit.pre_identity` (before auth — nothing to key on);
`ratelimit.post_identity` (once per request); `http.request` (once per
HTTP request, empty payload); a new hook family (every host must add a
dispatch site; the framework does not prescribe hook placement). Stated as
a host contract: the check is dispatched after identity settles and after
the post-identity limit, once per upstream call, never on the tool-callout
path — the [umbrella](https://github.com/praxis-proxy/praxis/issues/1656)'s decision that `outbound_chain` never meters
inference.

## The plugin

`crates/builtins/src/plugins/budget/`, mirroring `plugins/quota/`. The
factory refuses `mode != sequential` and any `on_error` that would admit
an unchecked request (the ratelimit factory pattern); the hook point is
registered from code, so the operator's `hooks:` list is documentation,
not a lever (also quota's pattern).

<!-- validate: fragment -->
```yaml
tenant:                                # the tenancy model (00317) — in review
  id: team-alpha                       # budget enforcement requires this section
global:
  session_store:
    kind: valkey
    endpoint: valkey.metering.svc:6379
    tls: true
    connect_timeout_ms: 250
    command_timeout_ms: 500

plugins:
  - name: budget
    kind: budget/admission
    hooks: [cmf.llm_input]
    capabilities: [read_subject, read_claims, read_metadata]
    mode: sequential
    config:
      connection: session_store        # the elicitation/ciba idiom
      identity:
        user: subject.id               # the default
        groups: subject.teams          # the default
        organization:                  # candidates — resolved in order
          - claim.org_id
          - metadata.directory.organization
      on_error: deny
      on_over: allow
      on_missing_dimension: deny       # a missing model or provider denies

routes:
  - llm: claude-sonnet
    authorization:
      pre_invocation:
        - "require(authenticated)"
        - "fetch(directory)"
        - "run(budget)"
```

| Field | Type | Default | Optionality | Meaning |
|---|---|---|---|---|
| `connection` | `session_store` or a standalone valkey block | — | required | the flag store's connection |
| `identity.user` | source ref or candidate list | `subject.id` | optional | overridable — e.g. `[subject.id, client.client_id]` so service-account traffic attributes to the client |
| `identity.groups` | source ref or candidate list | `subject.teams` | optional | the groups binding |
| `identity.organization` | candidate list | `[]` | optional | absent unless a candidate resolves; spans claims and fetched metadata |
| `on_error` | `deny` \| `allow` | `deny` | optional | a read error follows this mode |
| `on_over` | `deny` \| `allow` | `allow` | optional | `over` is soft overage; `deny` makes it terminal |
| `on_missing_dimension` | `deny` \| `allow` | `deny` | optional | a missing resource dimension, or a missing or rejected identity candidate beyond the defaults |

The identity dimensions are read from the settled, capability-gated
context through these bindings — the limitador pattern ([00134](00134_limitador-rate-limit-plugin.md)): a binding
names a bag attribute, the standard capabilities gate what the plugin may
read, and the configuration model gains no new scope, key, capability or
attribute namespace. Policies already see `subject.*`, `claim.*` and —
with the tenancy model — `tenant.id`, so "a filter in a step reads the
resolved identity without re-parsing the token" ([#1668](https://github.com/praxis-proxy/praxis/issues/1668)) holds on existing
keys. The binding vocabulary is closed and load-validated — `subject.*`,
`claim.*`, `client.claim.*`, `metadata.<instance>.*` — and a `metadata.`
binding requires the matching `fetch()` step ordered before the read.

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
shape, it can never reach `normalize()` rejectably.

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
in `subject.claims`, reachable as `claim.<name>`. `organization` gets no
default binding because no researched provider has a convention for it,
and a guessed claim name is the silent mis-attribution this area exists
to prevent: traffic keyed against an org budget nobody configured reads
as absent and fails open. The third source is fetched metadata — a
`metadata/http` directory lookup keyed on the settled identity, [00215](00215_http-external-metadata-pip.md)'s
own use case.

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
knowledge, set by the host from the routing decision, never echoed from
client input — a client-chosen provider would select which flag is read.
Values pass through the same `normalize()` — one function serves identity
and resource alike; a rejected value is a missing dimension.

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

- **Decision.** A request missing `user`, `groups` or `organization` is
  admitted to a tenant-scoped read — the crate builds the tenant key
  unconditionally, so such traffic is enforced against the tenant budget
  rather than escaping budgeting. Not an error for authenticated traffic;
  anonymous traffic is not blocked by default.
- **Behaviour.** `on_missing_dimension: deny` is the default, with stable
  code `budget.resource_missing`; `allow` is the explicit operator choice
  for deployments that accept dimensionless budgeting. Both are counted:
  the read outcome reports missing and rejected dimensions, and the
  plugin raises rate-limited alarms (`budget.attribution_incomplete`,
  `budget.resource_incomplete`, via `IntervalLog`) so a misconfigured IdP
  cannot produce a log storm. Counting itself is host-side — this
  workspace has no metrics facility.

## Enforcement

- **`deny`** returns a `PluginViolation` with `proto_error_code: 429` and
  stable codes — `budget.exhausted`, `budget.backend_unavailable`,
  `budget.egress_denied`, `budget.resource_missing` — distinguishable
  from rate limiting by code ([#1678](https://github.com/praxis-proxy/praxis/issues/1678)).
- **`over`** allows by default (`on_over: allow`), carrying the signal as
  plugin metadata and a decision-log record, never as a client-influenceable
  header. The signal derives from the store read and the plugin accepts no
  client hints, which is [#1679](https://github.com/praxis-proxy/praxis/issues/1679)'s non-spoofability. `on_over: deny` makes
  it terminal for operators who want hard stops.
- **Mid-loop denial** ([#1680](https://github.com/praxis-proxy/praxis/issues/1680)): the violation halts the chain at that
  round's `cmf.llm_input`; presenting it as a terminal response rather
  than a truncated stream is the host's half. PPE supplies the violation,
  the codes and the completed-round context.
- **Scope**: `llm` routes only; tool callouts are excluded.

## Read-failure policy

- **Default: `on_error: deny`.** A fail-open gateway turns a metering
  outage into unbounded spend, and the admission read is the only
  synchronous budget call — a degraded store already degrades the request
  path, so closing adds one denial while opening silently removes
  enforcement ([#1681](https://github.com/praxis-proxy/praxis/issues/1681)). `allow` is available and both modes are tested.
- **Absence versus error** ([#1682](https://github.com/praxis-proxy/praxis/issues/1682)): an all-keys-miss read is a successful
  `Allowed` — the service's no-budget design — and must not increment a
  failure counter. A transport or timeout error follows `on_error` and
  increments one; the plugin emits a rate-limited alarm
  (`budget.read_error`) plus a decision-log record, and the host counts.
- **Latency** ([#1683](https://github.com/praxis-proxy/praxis/issues/1683)): bounded by the valkey layer's command timeout; a
  slow store produces a decision within the configured bound.
- **All-keys-missed detector.** The crate folds absent keys to `Allowed`,
  so a key-agreement failure looks exactly like "no budget applies". The
  backend records whether every key missed and raises a rate-limited alarm
  when identities with complete attribution consistently match nothing —
  the cheapest insurance against normalization drift between the two
  implementations.

## Staleness

Flags carry no TTL and are valid until the service rewrites them — on
ingest, renewal and reconciliation. Accepted by decision: the gateway
neither bounds nor exposes flag age. A budget exhausted between two loop
rounds denies the next round only after the service has processed the
usage event — the window is the service's processing lag, not a
configurable bound. If recompute never runs — events lost, the service
down — the last-written flag persists indefinitely; the all-keys-missed
detector does not cover this, because a stale flag is a hit, not a miss.
This closes [#1683](https://github.com/praxis-proxy/praxis/issues/1683)'s staleness question for the gateway side.

## Continuity

The values a call's read keyed on are handed to the host with the
decision — the plugin's report — and the usage event carries them
verbatim. There is no second resolution at emission ([#1670](https://github.com/praxis-proxy/praxis/issues/1670)'s "a call's
event identity is the identical value used for its admission read"); the
resource dimensions of the same call ride the same hand-off. A loop's
rounds re-read the settled context, and identity settles once in the
executor, so rounds cannot drift.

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
- **Capability discipline.** `read_subject`, `read_claims` and
  `read_metadata` gate every binding source; a plugin that cannot read
  claims cannot bind one.
- **Coordination.** The tenant seam belongs to the [tenancy model (00317)](https://github.com/praxis-proxy/policy/pull/411);
  this proposal consumes `tenant.id` and defines no key of its own.

## Validation plan

| Acceptance criterion | Proof |
|---|---|
| Every supported authentication mode populates the dimensions where the claims exist ([#1657](https://github.com/praxis-proxy/praxis/issues/1657)) | api-key record, introspection response and TokenReview mapped through the shared claim mapper, in unit tests |
| N upstream calls perform N reads, each before dispatch ([#1659](https://github.com/praxis-proxy/praxis/issues/1659)) | loop test through the reference host; the stub backend counts reads |
| The read runs after authentication and rate limiting ([#1659](https://github.com/praxis-proxy/praxis/issues/1659)) | dispatch-order test: the `run(budget)` step fires after `require(authenticated)` and after the post-identity limit |
| A slow store produces a decision within the configured timeout ([#1659](https://github.com/praxis-proxy/praxis/issues/1659)) | paused-backend test; decision within the command timeout |
| No source file in the workspace contains a metering key literal ([#1659](https://github.com/praxis-proxy/praxis/issues/1659)) | suite assertion over the tree |
| The event carries the exact values the read used ([#1658](https://github.com/praxis-proxy/praxis/issues/1658), [#1670](https://github.com/praxis-proxy/praxis/issues/1670)) | continuity test: the plugin's reported identity and resource equal the event's |
| A call that changes model produces a different resource read ([#1658](https://github.com/praxis-proxy/praxis/issues/1658)) | loop test: two rounds, different models, differently-keyed reads |
| Group and organization candidates both resolve ([#1668](https://github.com/praxis-proxy/praxis/issues/1668)) | binding-resolution unit tests + integration case against the scripted IdP |
| A metadata-sourced dimension resolves after its fetch step ([#1668](https://github.com/praxis-proxy/praxis/issues/1668)) | integration case with `metadata/http` supplying `organization` |
| A typo'd binding fails the load | plugin validation test naming the field |
| A step reads the resolved identity without re-parsing the token ([#1668](https://github.com/praxis-proxy/praxis/issues/1668)) | policy test on the existing bag keys (`subject.*`, `claim.*`, `tenant.id`) |
| N rounds resolve identity once and use it N times ([#1668](https://github.com/praxis-proxy/praxis/issues/1668)) | loop test through the reference host |
| A document dispatching budget enforcement without a tenant section fails validation ([#1669](https://github.com/praxis-proxy/praxis/issues/1669)) | load-validation test |
| A missing model is an explicit, counted decision ([#1673](https://github.com/praxis-proxy/praxis/issues/1673)) | missing-model test: deny by default, allow when configured, counted both ways |
| A counter distinguishes missing identity dimensions ([#1669](https://github.com/praxis-proxy/praxis/issues/1669)) | missing/rejected on the read outcome + alarm; the host counts |
| Normalization exists in exactly one function ([#1670](https://github.com/praxis-proxy/praxis/issues/1670)) | the plugin's `normalize()` is the sole entry; the fixture asserts it |
| The same inputs produce the same key material on both sides ([#1670](https://github.com/praxis-proxy/praxis/issues/1670)) | the published fixture, asserted in-tree |
| A denied request returns 429 with a documented, distinguishable shape ([#1660](https://github.com/praxis-proxy/praxis/issues/1660)) | integration case asserting code and `proto_error_code` |
| A client cannot influence the over-budget signal ([#1660](https://github.com/praxis-proxy/praxis/issues/1660)) | security suite: header and body attempts to set or override it |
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
