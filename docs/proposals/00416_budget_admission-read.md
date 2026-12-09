---
discussion: >-
  A budget/admission plugin that reads the metering service's admission flags
  once per upstream call, through the published metering-admission crate.
repos:
  - policy
  - praxis
status: proposed
authors:
  - didierofrivia
graduation_criteria:
  - metering-admission is a first-class optional dependency, driven through
    new_with_store() over the engine's valkey connection layer, and no
    admission key literal appears anywhere in this repository.
  - One read per upstream call, before dispatch, bounded by a configured
    timeout.
  - Allow, over and deny each map to documented behaviour, and the over-budget
    signal is not client-influenceable.
  - Fail-open and fail-closed are both configurable with one documented
    default, and absence stays distinguishable from error.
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

Fills P3–P5 of [Tokenomics v1](https://github.com/praxis-proxy/praxis/issues/1656):
[praxis#1659](https://github.com/praxis-proxy/praxis/issues/1659) admission
read, [praxis#1660](https://github.com/praxis-proxy/praxis/issues/1660)
enforcement behaviour,
[praxis#1661](https://github.com/praxis-proxy/praxis/issues/1661) read-failure
policy. It consumes the frozen attribution identity from
[00416_budget_admission-identity.md](00416_budget_admission-identity.md) and the resource
keys from [00416_budget_admission-resource.md](00416_budget_admission-resource.md).
Usage capture and emission (P6/P7) are the praxis host's, not PPE's.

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

- The crate computes the keys
  (`ai-metering:{tenant}:admit:{kind}:{name}:{resource_hash}`) and folds
  results most-restrictive. #1659's "no source file in the workspace contains
  a metering key literal" holds by construction: we never write a key.
- The tenant key is always built; user and organization keys only when
  present. A request with no user and no groups still produces a
  tenant-scoped read — #1669's required behaviour, provided the document is
  tenant-bound; the load rule under [The plugin](#the-plugin) guarantees it.
- `Over` is not a denial. The service's `OverageState` writes `over` for soft
  overage, which "keeps admitting with the over-budget signal"; treating
  `Over` as deny would convert every soft budget into a hard one.
- No normalization: identity names are interpolated verbatim. The
  normalization contract lives in
  [identity](00416_budget_admission-identity.md).
- Flags carry no TTL: a flag means "the service's last write". See
  [Staleness](#staleness).

## Dependency

P3-1 asks for the crate as a first-class dependency and nothing else.
`deny.toml` admits no git sources and `crates/builtins` is published, so the
crate must arrive on crates.io. Publication is pending and this proposal plans
as if it will be there: the optional dependency behind `experimental-budget`
is the design, and publication gates *when* it lands, not *what* it is.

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

The plugin is written against an engine-owned trait, never the crate directly,
with an in-tree in-memory stub so P3–P5 behaviour is testable before
publication:

```rust
#[async_trait]
pub trait AdmissionBackend: Send + Sync + std::fmt::Debug {
    async fn check(&self, identity: &AttributionExtension, resource: &ResourceKeys)
        -> Result<AdmissionState, AdmissionBackendError>;
}
pub enum AdmissionState { Allowed, Over, Denied }
pub enum AdmissionBackendError { Transport(String), Unavailable(String) }
```

## The plugin

`crates/builtins/src/plugins/budget/`, mirroring `plugins/quota/`:
`BudgetCheck` on `cmf.llm_input` — one read per upstream call, before
dispatch, covering both request shapes and every loop round (#1675). The
factory refuses `mode != sequential` and any `on_error` that would admit an
unchecked request (the ratelimit factory pattern).

```yaml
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
    capabilities: [read_attribution, read_resource_keys]
    mode: sequential
    config:
      connection: session_store   # or a standalone valkey block
      on_error: deny
      on_over: allow
      on_missing_dimension: deny   # a missing model or provider denies (the resource proposal)
```

The `connection: session_store` form is what `elicitation_ciba` already
accepts, so no new configuration vocabulary. No admission key or key prefix
appears anywhere in the surface. Both capabilities are required: the check consumes the frozen attribution
([identity](00416_budget_admission-identity.md)) and the per-attempt
resource map ([resource](00416_budget_admission-resource.md)) — with either
withheld, the read lacks its key material and denies every request,
fail-closed but not what anyone wants.

| Field | Type | Default | Optionality | Meaning |
|---|---|---|---|---|
| `connection` | `session_store` or a standalone valkey block | — | required | the flag store's connection |
| `on_error` | `deny` \| `allow` | `deny` | optional | a read error follows this mode |
| `on_over` | `deny` \| `allow` | `allow` | optional | `over` is soft overage; `deny` makes it terminal |
| `on_missing_dimension` | `deny` \| `allow` | `deny` | optional | a missing resource dimension, per [resource](00416_budget_admission-resource.md) |

The typed config uses `deny_unknown_fields` with a hand-written
`validate()` — the quota pattern, because a typo in an optional field would
silently fail open — and the hook points are registered from code, so the
operator's `hooks:` list is documentation, not a lever (also quota's
pattern). Documentation lands with the plugin: a row in
`docs/content/reference/builtins.md` and the configuration reference, in
the same change.

**A document that dispatches this plugin must be tenant-bound.** The read's
tenant dimension is the document's `tenant.id` (the tenancy model, 00317);
without a `tenant:` section there is no tenant key material at all, so a
configuration running `budget/admission` on any route without one fails the
load — the `require_revocation` pattern, enforced by the engine's config
walk rather than the factory, which sees only the plugin's own block.

**Boundary note.** The store connection reuses the `session_store`
reference kind, so it is governed exactly as CIBA's correlation store is
(the tenancy inventory's row 16): in a tenant-bound document the endpoint
must be within `tenant.trusted.endpoints`, authority form. No new inventory
row is needed while the plugin reuses that kind; if it ever grows a
reference kind of its own, the row lands in the same change, per the
inventory's process rule.

## Enforcement (P4)

- **`deny`** returns a `PluginViolation` with `proto_error_code: 429` and
  stable codes — `budget.exhausted`, `budget.backend_unavailable`,
  `budget.egress_denied` — distinguishable from rate limiting by code
  (#1678).
- **`over`** allows by default (`on_over: allow`), carrying the signal as
  plugin metadata and a decision-log record, never as a client-influenceable
  header. The signal derives from the store read and the plugin accepts no
  client hints, which is #1679's non-spoofability. `on_over: deny` makes it
  terminal for operators who want hard stops.
- **Mid-loop denial** (#1680): the violation halts the chain at that round's
  `cmf.llm_input`; presenting it as a terminal response rather than a
  truncated stream is the host's half. PPE supplies the violation, the codes
  and the completed-round context.
- **Scope**: `llm` routes only. Tool callouts are excluded, matching the
  umbrella decision that `outbound_chain` never meters inference.

## Read-failure policy (P5)

- **Default: `on_error: deny`.** A fail-open gateway turns a metering outage
  into unbounded spend, and the admission read is the only synchronous budget
  call — a degraded store already degrades the request path, so closing adds
  one denial while opening silently removes enforcement (#1681). `allow` is
  available and both modes are tested.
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
ingest, renewal and reconciliation. Accepted by decision: the gateway neither
bounds nor exposes flag age. Consequences, documented rather than hidden:

- A budget exhausted between two rounds of a loop denies the next round only
  after the service has processed the usage event; the window is the service's
  processing lag, not a configurable bound.
- If recompute never runs — events lost, the service down — the last-written
  flag persists indefinitely. The all-keys-missed detector does not cover
  this: a stale flag is a hit, not a miss.

This closes #1683's staleness question for the gateway side.

## Resource keys

The read is keyed per (identity, resource). The resource map comes from
[00416_budget_admission-resource.md](00416_budget_admission-resource.md)
(P2, #1658): at least `model` and `provider` per inference call, derived once
per attempt and shared by admission and emission. The plugin declares a
`ResourceKeys` input and consumes what that proposal derives; a missing
dimension denies by default (`on_missing_dimension: deny`), counted and
alarmed, with `allow` as the explicit operator choice.

## Validation plan

| Acceptance criterion | Proof |
|---|---|
| N upstream calls perform N reads, each before dispatch (#1659) | loop test through the reference host; the stub backend counts reads |
| A slow store produces a decision within the configured timeout (#1659) | paused-backend test; decision within the command timeout |
| No source file in the workspace contains a metering key literal (#1659) | suite assertion over the tree |
| A denied request returns 429 with a documented, distinguishable shape (#1660) | integration case asserting code and `proto_error_code` |
| A client cannot influence the over-budget signal (#1660) | security suite: header and body attempts to set or override it |
| A mid-loop denial returns a terminal response, not a truncated stream (#1660) | host-side; PPE half proven by the violation carrying completed-round context |
| Both modes configurable and tested; the default documented with rationale (#1661) | stub-backend tests for both modes; this proposal as the documented rationale |
| Absent reads allow without incrementing a failure counter (#1661) | stub-backend test counting absent and error separately |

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
