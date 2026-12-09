---
issue: https://github.com/praxis-proxy/policy/issues/416
discussion: >-
  Overall design for budget admission in Tokenomics v1 — how identity,
  resource keys, the admission read, enforcement and failure policy compose,
  and where each part lives. The reference document for the area-specific
  proposals.
repos:
  - policy
  - praxis
status: proposed
authors:
  - didierofrivia
graduation_criteria:
  - The composition is described end to end — request path, loop, write side —
    with each P1–P5 area mapped to the proposal or repository that owns it.
  - The boundary between PPE, the praxis host and the metering service is
    explicit — who decides, who presents, who writes, who counts.
  - The settled cross-cutting decisions are recorded in one place, each with a
    pointer to where it is argued.
stakeholders:
  - aslakknutsen
  - araujof
  - guicassolato
  - terylt
---

# Budget admission — general design

Every AI request that crosses the gateway is admitted against a budget flag
before its upstream call, keyed on who is asking (attribution identity) and
what is being asked for (resource keys) — whether the request resolves in one
upstream call or a loop of N. This is the reference document for the P1–P5
areas of [Tokenomics v1](https://github.com/praxis-proxy/praxis/issues/1656),
hosted by [#416](https://github.com/praxis-proxy/policy/issues/416); the
area-specific proposals carry the detail, and where the two overlap the
specific document wins.

| Area | Issue | Proposal |
|---|---|---|
| P1 — Identity assembly | [#1657](https://github.com/praxis-proxy/praxis/issues/1657) | [00416_budget_admission-identity.md](00416_budget_admission-identity.md) |
| P2 — Resource derivation | [#1658](https://github.com/praxis-proxy/praxis/issues/1658) | [00416_budget_admission-resource.md](00416_budget_admission-resource.md) |
| P3 — Admission read | [#1659](https://github.com/praxis-proxy/praxis/issues/1659) | [00416_budget_admission-read.md](00416_budget_admission-read.md) |
| P4 — Enforcement behaviour | [#1660](https://github.com/praxis-proxy/praxis/issues/1660) | read, same document |
| P5 — Read-failure policy | [#1661](https://github.com/praxis-proxy/praxis/issues/1661) | read, same document |

The four files share the epic's number as a series prefix
(`00416_budget_admission-*`); each area's tracking issue, once created, is
linked from the epic rather than mirrored in a filename.

P6 and P7 (usage capture, emission, draining) belong to the praxis host, not
PPE. They appear in the flow below for context only; no proposal in this
series covers them.

## The flow

One request, single-shot or looped:

```
Client
  → AI route (dialect + shape)
  → identity, resolved once and frozen (P1)
  → resource keys, per attempt (P2)
  → admission read, once per upstream call, before dispatch (P3)
        deny        → 429, or a terminal response mid-loop (P4)
        read error  → fail mode: open or closed (P5)
        allow/over  → provider call, attempt i
  → capture usage + status (P6, praxis — not PPE)
  → usage event (P7, praxis — not PPE)
        → collector → metering service
                        └─ writes admission flags → flag store
                                                     read back via the crate (P3)
  → loop: the next round re-enters the admission read with the same identity
```

The loop is the reason identity is frozen: every round re-reads the flags but
must not re-resolve who is asking.

## Who does what

Three parties, one decision:

- **PPE (this repository) decides.** The `budget/admission` plugin reads the
  flags through the metering service's crate over a valkey connection and
  returns a violation with a stable code. It never talks to the metering
  service, never writes an admission key, and owns no HTTP client.
- **The praxis host presents, captures and emits.** It dispatches the hooks
  once per upstream call, maps the violation to the wire response — 429 for a
  single shot, a terminal response carrying the completed rounds mid-loop —
  captures usage and emits the usage events (P6/P7), and counts what PPE
  signals. Metrics live host-side; this workspace has no metrics facility.
- **The metering service owns the write side.** It prices usage, computes and
  writes the admission flags. Its crate owns key computation on the read side,
  so key layout, escaping and precedence never appear in this repository.

The flag store is the meeting point: the service writes it, the crate reads
it, PPE never names a key.

## Settled decisions

Cross-cutting choices, each argued in the document that owns it:

| Decision | Value | Argued in |
|---|---|---|
| Accounting unit | the upstream inference call (attempt) | #1656 |
| Admission cadence | re-read per upstream call, before dispatch | read (P3) |
| Identity | four dimensions, resolved once per request, frozen | identity (P1) |
| Tenant | the document's `tenant.id` (the tenancy model, 00317), never request-derived | identity (P1) |
| Attribution sources | claims from every auth mode, plus fetched metadata — tenant never | identity (P1) |
| Normalization | trim only; byte-exact matching, no case folding | identity (P1) |
| Unattributable traffic | tenant-scoped read, never unbudgeted | identity (P1) |
| Resource map | per attempt; one derivation for admission and emission | resource (P2) |
| Missing resource dimension | explicit deny by default, configurable and counted | resource (P2) |
| `over` | admits (soft overage); the signal is not client-influenceable | read (P4) |
| Read failure | fail-closed default, both modes configurable | read (P5) |
| Absence vs error | distinct end to end; absence is not a failure | read (P5) |
| Flag staleness | no TTL; valid until the service rewrites | read (P5) |
| Key layout | the crate's, never reimplemented here | read (P3) |
| Mid-loop denial | terminal response with completed rounds; the host presents | read (P4) |

## Dependencies between the areas

- P3 consumes P1's frozen identity
  ([identity](00416_budget_admission-identity.md)) and P2's resource map
  ([resource](00416_budget_admission-resource.md)). Neither is implemented
  yet, so the read proposal ships against a stub backend and a
  `ResourceKeys` input, and fills in as they land.
- The tenant dimension is the document's `tenant.id` from the [tenant
  boundary model](https://github.com/praxis-proxy/policy/pull/411) (00317,
  in review), and budget enforcement requires a tenant-bound document. No
  proposal in this series defines a tenant key of its own.
- P4 and P5 are properties of the P3 plugin, not separate components.
- The `metering-admission` crate must publish to crates.io before the real
  backend lands (`deny.toml` admits no git sources). Publication is pending,
  and the plan assumes it will be there.
- #1656's rollout order is identity and resource keys first, then the read
  and deny contract against a stubbed store — matching the proposal split
  here.
