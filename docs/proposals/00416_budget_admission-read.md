---
discussion: >-
  A budget/admission builtin that reads the metering service's admission
  flags once per upstream call, through the published crate — identity
  dimensions resolved from the settled context via plugin-local bindings,
  after authentication and rate limiting.
repos:
  - policy
  - praxis
status: proposed
authors:
  - didierofrivia
graduation_criteria:
  - The configuration lives in the plugin's own block — bindings over
    capability-gated attributes — and the config model gains no new scope,
    key, capability or attribute namespace.
  - One read per upstream call, after authentication and rate limiting,
    before dispatch, bounded by a configured timeout.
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

# Budget admission read

Part of the budget-admission series;
[00416_budget_admission-general.md](00416_budget_admission-general.md) holds
the overall flow, ownership map and settled decisions.

Fills P3–P5 of [Tokenomics v1](https://github.com/praxis-proxy/praxis/issues/1656)
— [praxis#1659](https://github.com/praxis-proxy/praxis/issues/1659)
admission read, [praxis#1660](https://github.com/praxis-proxy/praxis/issues/1660)
enforcement behaviour,
[praxis#1661](https://github.com/praxis-proxy/praxis/issues/1661)
read-failure policy — plus the PPE half of P2
([praxis#1658](https://github.com/praxis-proxy/praxis/issues/1658)): the
resource dimensions. It consumes the sources, normalization and continuity
contract from
[identity](00416_budget_admission-identity.md). Usage capture and emission
(P6/P7) are the praxis host's, not PPE's.

## The crate

[`metering-admission`](https://github.com/opendatahub-io/ai-metering-service/tree/v2/metering-admission)
(branch `v2`) is the read side of the admission flags. Its public surface:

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

Properties that shape the design:

- The crate computes the keys and folds results most-restrictive.
  #1659's "no source file in the workspace contains a metering key literal"
  holds by construction: we never write a key.
- The tenant key is always built; user and organization keys only when
  present. A request with no user and no groups still produces a
  tenant-scoped read — #1669's required behaviour, provided the document is
  tenant-bound; the load rule under [The plugin](#the-plugin) guarantees it.
- `Over` is not a denial. The service's `OverageState` writes `over` for
  soft overage, which "keeps admitting with the over-budget signal".
- No normalization: identity names are interpolated verbatim. The
  normalization contract lives in
  [identity](00416_budget_admission-identity.md).
- Flags carry no TTL: a flag means "the service's last write". See
  [Staleness](#staleness).

## Dependency

P3-1 asks for the crate as a first-class dependency and nothing else.
`deny.toml` admits no git sources and `crates/builtins` is published, so the
crate must arrive on crates.io. Publication is pending and this proposal
plans as if it will be there: the optional dependency behind
`experimental-budget` is the design, and publication gates *when* it lands,
not *what* it is.

The crate's own `RedisKVStore` is not used — it connects eagerly from a
synchronous factory and applies no read timeout. Instead the crate is driven
I/O-free through `new_with_store()` with a `KVStore` over the engine's
existing valkey connection layer
(`crates/builtins/src/session/valkey/connection.rs`), which already provides
pooling, `rediss://` TLS, auth, and `tokio::time::timeout` around connection
acquisition and command execution — the bound #1659 requires. A configured
datastore connection is precedented: `elicitation_ciba` and the DPoP replay
guard both hold one via `FactoryContext`.

| Concern | Owner |
|---|---|
| Key layout, `resource_hash`, most-restrictive fold | the crate |
| Connection, pooling, TLS, timeouts | engine (valkey layer) |
| Fail-open / fail-closed | plugin (`on_error`) |
| Observability | plugin |

The plugin is written against an engine-owned trait, never the crate
directly, with an in-tree in-memory stub so P3–P5 behaviour is testable
before publication:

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
entity. Nothing else satisfies the requirements:

- **Per upstream call.** Each loop round re-enters `cmf.llm_input`, so N
  calls perform N reads (#1675) by construction. The rate-limit hooks fire
  once per request; `http.request` fires once per HTTP request — both wrong
  for the loop shape.
- **Carries the key material.** The invocation holds the settled, capability
  -gated extensions (identity, claims, fetched metadata) and the call's own
  llm payload (model, provider) — every dimension the read needs.
- **After authentication and rate limiting.** The documented dispatch order
  is `ratelimit.pre_identity` → identity resolution → (body phase) identity
  resolution → `ratelimit.post_identity` → `cmf.*_pre_invoke` → assertions →
  upstream. The pre-invoke chain sits after auth and after the post-identity
  limit by that sequence — and under `dispatch: policy` the placement is
  made explicit rather than positional: a `run(budget)` step fires exactly
  where it is written.

<!-- validate: fragment -->
```yaml
authorization:
  pre_invocation:
    - "require(authenticated)"     # the read never runs for anonymous traffic
    - "fetch(directory)"           # before the read when an org binding reads it
    - "run(budget)"                # the admission checkpoint
```

Rejected alternatives: `ratelimit.pre_identity` (before auth — nothing to
key on); `ratelimit.post_identity` (once per request, not per upstream
call); `http.request` (per HTTP request, empty payload); a new hook family
(every host must add a dispatch site; the framework does not prescribe hook
placement).

Stated as a host contract: the check is dispatched after identity settles
and after the post-identity rate limit, once per upstream call, never on
the tool-callout path — the umbrella's decision that `outbound_chain` never
meters inference.

## The plugin

`crates/builtins/src/plugins/budget/`, mirroring `plugins/quota/`. The
factory refuses `mode != sequential` and any `on_error` that would admit an
unchecked request (the ratelimit factory pattern), and the hook point is
registered from code, so the operator's `hooks:` list is documentation, not
a lever (also quota's pattern).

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
        organization:                  # candidates — from identity's contract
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
| `identity.user` | source ref or candidate list | `subject.id` | optional | the user binding ([identity](00416_budget_admission-identity.md)) |
| `identity.groups` | source ref or candidate list | `subject.teams` | optional | the groups binding |
| `identity.organization` | candidate list | `[]` | optional | the organization binding; absent unless a candidate resolves |
| `on_error` | `deny` \| `allow` | `deny` | optional | a read error follows this mode |
| `on_over` | `deny` \| `allow` | `allow` | optional | `over` is soft overage; `deny` makes it terminal |
| `on_missing_dimension` | `deny` \| `allow` | `deny` | optional | a missing resource dimension, and a missing or rejected identity candidate beyond the defaults |

There is deliberately no `identity.tenant` binding: the tenant is always
the document's `tenant.id` (00317), and **a configuration dispatching this
plugin on a document without a `tenant:` section fails the load** — the
`require_revocation` pattern, enforced by the engine's config walk rather
than the factory, which sees only the plugin's own block. Without a tenant
there is no tenant key material, and unattributable must never become
unbudgeted.

The typed config uses `deny_unknown_fields` with a hand-written
`validate()` — the quota pattern, because a typo in an optional field would
silently fail open — and the capabilities are the existing
`read_subject` / `read_claims` / `read_metadata`, each gating exactly one
class of binding source. Documentation lands with the plugin: a row in
`docs/content/reference/builtins.md` and the configuration reference, in
the same change.

**Boundary note.** The store connection reuses the `session_store`
reference kind, so it is governed exactly as CIBA's correlation store is
(the tenancy inventory's row 16): in a tenant-bound document the endpoint
must be within `tenant.trusted.endpoints`, authority form. No new inventory
row is needed while the plugin reuses that kind; if it ever grows a
reference kind of its own, the row lands in the same change, per the
inventory's process rule.

## Resource dimensions (P2's PPE half)

The read is keyed per (identity, resource). The resource dimensions —
`model` and `provider` — are read natively from the call's own llm payload
extension. No configuration, and no derivation ahead of dispatch: each
`cmf.llm_input` invocation is one attempt, so "per request class and per
attempt" (#1671) holds by construction — a later round naming a different
model is a different invocation with a different payload — and one
derivation for admission and emission (#1672) rides the continuity
hand-off: the plugin reports the values attempt *i* used and the event for
attempt *i* carries them verbatim.

Trust rules:

- `model` is client-chosen, and legitimately so — choosing a model chooses
  which per-model budget applies.
- `provider` is gateway knowledge, set by the host from the routing
  decision, never echoed from client input — a client-chosen provider would
  select which flag is read.
- Values pass through the same `normalize()` from
  [identity](00416_budget_admission-identity.md) — one function serves
  identity and resource alike; a rejected value is a missing dimension.

A missing dimension is explicit (#1673): an omitted dimension changes the
resource hash, and a hash nobody budgeted reads as `allow` — the
silent-unlimited failure this plan exists to prevent. A dialect that
permits omitting `model` leaves the effective model decided upstream,
unknowable to the gateway; there is no fallback dimension (unlike identity,
which always has the tenant key). The behaviour is `on_missing_dimension:
deny` by default — stable code `budget.resource_missing`, counted and
alarmed (`alarm = "budget.resource_incomplete"`) — with `allow` as the
explicit operator choice for deployments that accept dimensionless
budgeting, counted the same way.

## Enforcement (P4)

- **`deny`** returns a `PluginViolation` with `proto_error_code: 429` and
  stable codes — `budget.exhausted`, `budget.backend_unavailable`,
  `budget.egress_denied`, `budget.resource_missing` — distinguishable from
  rate limiting by code (#1678).
- **`over`** allows by default (`on_over: allow`), carrying the signal as
  plugin metadata and a decision-log record, never as a client-influenceable
  header. The signal derives from the store read and the plugin accepts no
  client hints, which is #1679's non-spoofability. `on_over: deny` makes it
  terminal for operators who want hard stops.
- **Mid-loop denial** (#1680): the violation halts the chain at that round's
  `cmf.llm_input`; presenting it as a terminal response rather than a
  truncated stream is the host's half. PPE supplies the violation, the codes
  and the completed-round context.
- **Scope**: `llm` routes only. Tool callouts are excluded.

## Read-failure policy (P5)

- **Default: `on_error: deny`.** A fail-open gateway turns a metering outage
  into unbounded spend, and the admission read is the only synchronous
  budget call — a degraded store already degrades the request path, so
  closing adds one denial while opening silently removes enforcement
  (#1681). `allow` is available and both modes are tested.
- **Absence versus error** (#1682): an all-keys-miss read is a successful
  `Allowed` — the service's no-budget design — and must not increment a
  failure counter. A transport or timeout error follows `on_error` and
  increments one. Counter boundary: this workspace has no metrics facility;
  the plugin emits a rate-limited `tracing` alarm (`budget.read_error`, via
  `IntervalLog`) plus a decision-log record, and the host counts.
- **Latency** (#1683): bounded by the valkey layer's command timeout; a slow
  store produces a decision within the configured bound.
- **All-keys-missed detector.** `check_admission` folds absent keys to
  `Allowed`, so a key-agreement failure looks exactly like "no budget
  applies". The backend records whether every key missed and raises a
  rate-limited alarm when identities with complete attribution consistently
  match nothing — the cheapest insurance against normalization drift between
  the two implementations.

## Staleness

Flags carry no TTL and are valid until the service rewrites them — on
ingest, renewal and reconciliation. Accepted by decision: the gateway
neither bounds nor exposes flag age. Consequences, documented rather than
hidden:

- A budget exhausted between two rounds of a loop denies the next round only
  after the service has processed the usage event; the window is the
  service's processing lag, not a configurable bound.
- If recompute never runs — events lost, the service down — the last-written
  flag persists indefinitely. The all-keys-missed detector does not cover
  this: a stale flag is a hit, not a miss.

This closes #1683's staleness question for the gateway side.

## Validation plan

| Acceptance criterion | Proof |
|---|---|
| N upstream calls perform N reads, each before dispatch (#1659) | loop test through the reference host; the stub backend counts reads |
| The read runs after authentication and rate limiting (#1659) | dispatch-order test: the `run(budget)` step fires after `require(authenticated)` and after the post-identity limit |
| A slow store produces a decision within the configured timeout (#1659) | paused-backend test; decision within the command timeout |
| No source file in the workspace contains a metering key literal (#1659) | suite assertion over the tree |
| The event carries the exact values the read used (#1658, #1670) | continuity test: the plugin's reported identity and resource equal the event's |
| A call that changes model produces a different resource map (#1658) | loop test: two rounds, different models, two reads keyed differently |
| A denied request returns 429 with a documented, distinguishable shape (#1660) | integration case asserting code and `proto_error_code` |
| A client cannot influence the over-budget signal (#1660) | security suite: header and body attempts to set or override it |
| A mid-loop denial returns a terminal response, not a truncated stream (#1660) | host-side; PPE half proven by the violation carrying completed-round context |
| Both modes configurable and tested; the default documented with rationale (#1661) | stub-backend tests for both modes; this proposal as the documented rationale |
| Absent reads allow without incrementing a failure counter (#1661) | stub-backend test counting absent and error separately |
| A missing resource dimension is an explicit decision (#1673) | missing-model test: deny by default, allow when configured, counted both ways |

## Open questions

**Typed errors upstream.** `AdmissionError` is a single `BackendError(String)`,
so a caller cannot split transient from permanent failure. Driving our own
`KVStore` recovers the timeout classification at our layer; crate-internal
failures stay opaque. Proposed upstream patch:

```rust
pub enum AdmissionError {
    Backend(String),                       // existing, retained
    Timeout,
    Unavailable(String),
    CorruptState { key: String, value: String },
}
```
