---
discussion: >-
  Derive the resource keys — at least model and provider — once per upstream
  call, so the admission read and the usage event for the same call key the
  same budget.
repos:
  - policy
  - praxis
status: proposed
authors:
  - didierofrivia
graduation_criteria:
  - Every inference call produces a resource map containing at least model
    and provider, derived once per attempt and frozen for that attempt.
  - The map used at admission is the identical value exposed for the same
    call's usage event.
  - A missing dimension is an explicit, counted decision with a documented
    default — never a silently different key.
  - The key set stays open to future dimensions as code, never as a config
    language a client could influence.
stakeholders:
  - aslakknutsen
  - araujof
  - guicassolato
  - terylt
---

# Resource keys

Part of the budget-admission series;
[00416_budget_admission-general.md](00416_budget_admission-general.md) holds
the overall flow, ownership map and settled decisions.

Fills P2 of [Tokenomics v1](https://github.com/praxis-proxy/praxis/issues/1656)
— [praxis#1658](https://github.com/praxis-proxy/praxis/issues/1658): derive
the resource key set per request class and per attempt
([#1671](https://github.com/praxis-proxy/praxis/issues/1671)), guarantee
admission/emission resource consistency
([#1672](https://github.com/praxis-proxy/praxis/issues/1672)), and define
missing-dimension and extensibility behaviour
([#1673](https://github.com/praxis-proxy/praxis/issues/1673)).

The admission flag is keyed per (identity object, resource). A resource map
that differs between admission and emission points at one budget and charges
another — and because an absent flag reads as `allow`, the failure is silent.
The shape of the problem is identity's
([identity](00416_budget_admission-identity.md)): one value, two consumers,
drift invisible until a budget never fires. The asymmetry is the lifetime —
identity freezes per request, resource freezes per attempt.

## What?

A typed map on the CMF payload's extensions, derived by the engine when it
dispatches `cmf.llm_input` — once per upstream call:

```rust
/// The crate's `Resource` on our side: label-like string pairs.
/// BTreeMap so derivation output is deterministic for tests and audit.
/// Values are `AttributionValue` — the one normalize() from the identity proposal.
pub struct ResourceKeys(pub BTreeMap<String, AttributionValue>);
```

- **Per attempt, not per request.** Who is asking cannot change mid-loop; the
  model can — a later round may name a different model, and #1658 requires
  the map to change with it. Derivation happens at each `cmf.llm_input`
  dispatch, at dispatch entry and before that hook's handlers run, so the
  budget plugin reads the frozen value rather than being its trigger; the
  value is frozen for that attempt: an engine-set flag, the attribution
  pattern, and a second derivation for the same attempt that would differ is
  an error, not an overwrite.
- **One value, two consumers.** The admission read
  ([read](00416_budget_admission-read.md)) consumes the map at
  `cmf.llm_input`; the usage event for the same call (P7, the praxis host's)
  must carry the identical map. PPE derives once and exposes the value on
  Extensions and in the decision log, and the host emits what it was handed —
  #1672's guarantee is structural: there is no second derivation to drift.
- **Per request class is absorbed by CMF.** #1671's "per request class" needs
  no per-dialect code: the CMF payload already normalizes dialect differences
  into `LlmExtension`, so one derivation serves every class.

## Dimensions

v1 derives exactly two:

| Dimension | Source | Trust rule |
|---|---|---|
| `model` | `LlmExtension.model_id`, from the request's CMF payload | client-chosen, and legitimately so: choosing a model chooses which per-model budget applies |
| `provider` | `LlmExtension.provider`, set by the host from the routing decision before dispatch | gateway knowledge, never echoed from client input — a client-chosen provider would select which flag is read |

The key set stays open as code: a future dimension lands in this derivation,
capability-gated, never as an operator-configurable expression. A config
language for arbitrary dimensions would let a client-influenced value select
the budget that applies.

Values are `AttributionValue` — the single `normalize()` from
[identity](00416_budget_admission-identity.md): trim, reject control characters,
reject above 512 bytes, no case change, no Unicode normalization. A rejected
value is a missing dimension, never a rewritten one. Keys are our own ASCII
dimension names and carry no client data.

## Missing dimensions

A dimension is missing when its source is absent — a dialect that permits
omitting `model` (the provider default applies upstream, so the gateway
cannot know the effective model), or a host that surfaces no `provider` for
the route.

Missing must be explicit (#1673): an omitted dimension changes the resource
hash, and a hash nobody budgeted reads as `allow` — the silent-unlimited
failure this plan exists to prevent. Unlike identity, there is no fallback
dimension: the tenant key always exists; a resource map has no guaranteed
component.

The derivation exposes `missing` explicitly (the attribution pattern); the
choice of what to do belongs to the consumer, as plugin config in
[read](00416_budget_admission-read.md):

- **Default: `on_missing_dimension: deny`**, stable code
  `budget.resource_missing`, counted and alarmed
  (`alarm = "resource_incomplete"`), so operators see the traffic shape.
- **`allow`** is the explicit operator choice for deployments that accept
  dimensionless budgeting — a budget can be written for the partial resource
  — and it is counted the same way.

## What stays out

Per #1658's non-goals:

- Rate matching and pricing — the metering service's.
- Canonicalization, escaping and hashing — the crate's. `resource_hash`
  escapes keys and values (unlike identity names), so no delimiter rules are
  needed here.
- Non-token resource keys — tool calls, images, audio — are out for v1.

## Validation plan

| Acceptance criterion | Proof |
|---|---|
| Inference calls produce a map containing at least `model` and `provider` (#1658) | `cmf.llm_input` dispatch test |
| A call that changes model produces a different map than the previous call (#1658) | loop test: two rounds, different models, two maps |
| The map used at admission is identical to the one emitted for the same call (#1658) | same-attempt test: the value handed to the read equals the exposed value |
| A missing dimension is an explicit decision (#1673) | missing-model test: deny by default, allow when configured, counted both ways |
| Provider is gateway knowledge | security suite: client attempts to influence it |
| Normalization is the one function (#1670) | values are `AttributionValue`; the identity fixture covers them |

## Implementation breakdown

- **R1** — the `ResourceKeys` type over the shared `AttributionValue`; unit
  tests.
- **R2** — engine derivation at `cmf.llm_input` dispatch from
  `LlmExtension`; per-attempt freeze and engine-only flag; the
  `read_resource_keys` capability, filtered all-or-nothing.
- **R3** — missing and rejected dimension exposure; the plugin-side
  `on_missing_dimension` choice in the read proposal; alarm and counting.
- **R4** — integration tests, including the loop and model-change case.
