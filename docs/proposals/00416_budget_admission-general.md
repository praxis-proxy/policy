---
issue: https://github.com/praxis-proxy/policy/issues/416
discussion: >-
  Overall design for budget admission in Tokenomics v1 — how identity,
  resource dimensions, the admission read, enforcement and failure policy
  compose, and where each part lives. The reference document for the
  area-specific proposals.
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
what is being asked for (model, provider) — whether the request resolves in
one upstream call or a loop of N. This is the reference document for the
P1–P5 areas of [Tokenomics v1](https://github.com/praxis-proxy/praxis/issues/1656),
hosted by [#416](https://github.com/praxis-proxy/policy/issues/416); the
area-specific proposals carry the detail, and where the two overlap the
specific document wins.

| Area | Issue | Proposal |
|---|---|---|
| P1 — Identity assembly | [#1657](https://github.com/praxis-proxy/praxis/issues/1657) | [00416_budget_admission-identity.md](00416_budget_admission-identity.md) |
| P2 — Resource derivation | [#1658](https://github.com/praxis-proxy/praxis/issues/1658) | [00416_budget_admission-read.md](00416_budget_admission-read.md), resource section |
| P3 — Admission read | [#1659](https://github.com/praxis-proxy/praxis/issues/1659) | [00416_budget_admission-read.md](00416_budget_admission-read.md) |
| P4 — Enforcement behaviour | [#1660](https://github.com/praxis-proxy/praxis/issues/1660) | same document |
| P5 — Read-failure policy | [#1661](https://github.com/praxis-proxy/praxis/issues/1661) | same document |

The three files share the epic's number as a series prefix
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
  → authentication — identity resolves and settles, every mode through
    the shared claim mapper (P1)
  → rate limits — ratelimit.pre_identity / post_identity (praxis)
  → admission read, once per upstream call, after auth and rate
    limiting, before dispatch (P3)
        deny        → 429, or a terminal response mid-loop (P4)
        read error  → fail mode: open or closed (P5)
        allow/over  → provider call, attempt i
            identity dimensions — the plugin's bindings over the
            settled, capability-gated context; tenant from the
            document's tenant.id (P1)
            model + provider — read from the call's own payload (P2)
  → capture usage + status (P6, praxis — not PPE)
  → usage event (P7, praxis — not PPE) — carrying the exact values the
    read used
        → collector → metering service
                        └─ writes admission flags → flag store
                                                     read back via the crate (P3)
  → loop: the next round re-enters the admission read with the same identity
```

The loop is the reason continuity is a contract: every round re-reads the
flags, but must not re-resolve who is asking.

## Who does what

Three parties, one decision:

- **PPE (this repository) decides.** The `budget/admission` plugin resolves
  its dimensions from the settled, capability-gated context, reads the flags
  through the metering service's crate over a valkey connection, and returns
  a violation with a stable code. It never talks to the metering service,
  never writes an admission key, and owns no HTTP client.
- **The praxis host presents, captures and emits.** It dispatches in order —
  authenticate, rate limit, then one admission read per upstream call — maps
  the violation to the wire response (429 for a single shot, a terminal
  response carrying the completed rounds mid-loop), captures usage and emits
  the usage events (P6/P7) carrying the values the read used, and counts
  what PPE signals. Metrics live host-side; this workspace has no metrics
  facility.
- **The metering service owns the write side.** It prices usage, computes and
  writes the admission flags. Its crate owns key computation on the read
  side, so key layout, escaping and precedence never appear in this
  repository.

The flag store is the meeting point: the service writes it, the crate reads
it, PPE never names a key.

## Settled decisions

Cross-cutting choices, each argued in the document that owns it:

| Decision | Value | Argued in |
|---|---|---|
| Accounting unit | the upstream inference call (attempt) | #1656 |
| Hook point | `cmf.llm_input`; a `run(budget)` step makes the after-auth, after-rate-limit placement explicit | read (P3) |
| Admission cadence | re-read per upstream call, before dispatch | read (P3) |
| Identity dimensions | bindings over the settled context — no new extension, attribute namespace or capability (the limitador pattern) | identity (P1) |
| Tenant | the document's `tenant.id` (the tenancy model, 00317), never request-derived; budget enforcement requires a tenant-bound document | identity (P1) |
| Normalization | trim only; byte-exact matching; one function in the plugin, one shared fixture | identity (P1) |
| Unattributable traffic | tenant-scoped read, never unbudgeted | identity (P1) |
| Admission/emission continuity | the read hands the host the exact values it used; the event carries them verbatim; a fixture pins it | identity (P1) |
| Resource dimensions | model and provider read from the call's own payload; provider is gateway knowledge, never client-echoed | read (P2) |
| Missing dimension | explicit deny by default, configurable and counted | read (P2/P5) |
| `over` | admits (soft overage); the signal is not client-influenceable | read (P4) |
| Read failure | fail-closed default, both modes configurable | read (P5) |
| Absence vs error | distinct end to end; absence is not a failure | read (P5) |
| Flag staleness | no TTL; valid until the service rewrites | read (P5) |
| Key layout | the crate's, never reimplemented here | read (P3) |
| Mid-loop denial | terminal response with completed rounds; the host presents | read (P4) |

## Dependencies between the areas

- Identity's normalization, sources and continuity contract land with the
  plugin series; the plugin consumes them directly.
- The tenant dimension is the document's `tenant.id` from the [tenant
  boundary model](https://github.com/praxis-proxy/policy/pull/411) (00317,
  in review), and budget enforcement requires a tenant-bound document. No
  proposal in this series defines a tenant key of its own.
- The `metering-admission` crate must publish to crates.io before the real
  backend lands (`deny.toml` admits no git sources). Publication is pending,
  and the plan assumes it will be there.
- #1656's rollout order is identity and resource dimensions first, then the
  read and deny contract against a stubbed store — in this series they ship
  together, with the stub backend covering the crate's absence.
