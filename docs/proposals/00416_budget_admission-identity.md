---
discussion: >-
  Resolve the four attribution dimensions once per request and freeze them, so
  every consumer — admission read, usage event, policy — reads one value.
repos:
  - policy
status: proposed
authors:
  - didierofrivia
graduation_criteria:
  - A typed attribution extension carries user, groups, organization and
    tenant, with absence explicit per dimension, assembled once per request and
    frozen for its lifetime.
  - The tenant dimension is the document's `tenant.id` — the tenancy
    model's single authoritative source — and a document that dispatches
    budget enforcement without one fails to load.
  - Normalization lives in exactly one function, applies no transform the
    metering service does not also apply, and is pinned by a fixture
    publishable to the service.
  - An unattributable request is an explicit, observable case rather than an
    unbudgeted one.
stakeholders:
  - aslakknutsen
  - araujof
  - guicassolato
  - terylt
---

# Identity attribution

Part of the budget-admission series;
[00416_budget_admission-general.md](00416_budget_admission-general.md) holds
the overall flow, ownership map and settled decisions.

Fills P1 of [Tokenomics v1](https://github.com/praxis-proxy/praxis/issues/1656)
— [praxis#1657](https://github.com/praxis-proxy/praxis/issues/1657) and its
items: [#1668](https://github.com/praxis-proxy/praxis/issues/1668) resolve the
identity set per request,
[#1669](https://github.com/praxis-proxy/praxis/issues/1669) unattributable-request
behaviour, [#1670](https://github.com/praxis-proxy/praxis/issues/1670)
normalization and continuity.

Attribution identity is the four dimensions the metering service budgets on:
`user`, `groups`, `organization`, `tenant` — the field set of the service's
`Identity` struct, so it is a fixed consumer contract, not a design choice.
Both the admission read and the usage event are keyed on it: a partially
resolved identity selects the wrong budget, and a normalization mismatch
produces flags that are written but never read. Neither failure is visible
until a budget silently never fires.

The consumer of this value — the budget admission read against the metering
service's crate — is
[00416_budget_admission-read.md](00416_budget_admission-read.md). This proposal stops at
producing the frozen value. Authentication itself, IdP integration and
inventing identity for anonymous callers are out of scope.

## What?

A new typed slot on `Extensions`, assembled by the engine after the
`identity.resolve` chain settles — never by a resolver:

```rust
pub struct AttributionExtension {
    pub tenant: Option<AttributionValue>,  // the document's tenant.id (00317)
    pub user: Option<AttributionValue>,
    pub organization: Option<AttributionValue>,
    pub groups: BTreeSet<AttributionValue>,
    pub missing: BTreeSet<Dimension>,   // explicit absence, enumerated
    pub rejected: BTreeSet<Dimension>,  // failed normalization, enumerated
}

pub struct AttributionValue { normalized: String, raw: String }
// Constructible only through normalize(): no public constructor, no From<String>.
```

Why a new type rather than fields on `SubjectExtension`:

- **Tenant provenance becomes structural.** `SubjectExtension` is
  resolver-written from token claims, so anything placed there is
  request-derived by construction. A struct assembled from the settled
  subject plus the document's `tenant.id` — engine-written by the tenancy
  model, never request-derived — makes "the tenant value cannot be
  influenced by a request header or body field" a property of the type
  graph.
- **Absence survives filtering.** Capability filtering collapses withheld
  collections to empty, erasing the "no groups" / "not permitted to read
  groups" distinction. Attribution is filtered all-or-nothing and carries
  `missing` explicitly.
- **Normalized and verbatim stay separate.** The tree carries identity values
  verbatim today; normalizing `subject.id` in place would silently change
  existing APL predicates and `assertions:` projections.
- **One value, one owner.** Admission and emission read the same struct; there
  is no second computation to drift.

`BTreeSet` for groups gives a stable order for fixtures, tests and audit
records.

## Assembly

Attribution is assembled by the engine, once per request, at its first read —
after the identity chain has settled and after any `fetch()` steps the
dimension sources name, since a consumer placed after a fetch is already how
metadata reaches predicates. That ordering is validated at load, not left to
operator discipline: a configuration naming `metadata.<instance>.*` as a
dimension source must declare the matching `fetch()` step, and a policy whose
steps read `attribution.*` — or dispatch the budget plugin — before that
fetch fails validation, the same fail-at-load discipline as
`require_revocation`. Without the check, a predicate placed before the fetch
would freeze the metadata-sourced dimension absent for the whole request. The
first readers are the natural ones: an APL predicate, the budget admission
read, an assertion projection.
Assembly draws on the settled `IdentityPayload`, the acquired metadata and
the document's `tenant.id`; an engine-only flag on `PluginContextTable` (the
`pre_identity_rate_limited` pattern, deliberately out of plugin reach)
records that it happened, and concurrent first reads assemble once,
idempotently. A later resolution that would produce a different value is an
error, not a silent overwrite: the freeze runs from first assembly.

This closes a real gap: the reference host resolves identity twice per request
(header phase at the HTTP coordinates, body phase at the entity's) and discards
the first result. Freezing gives #1668's "a loop of N rounds resolves identity
once and uses it N times" for free — every per-round CMF hook reads the same
frozen extension.

## Dimension sources

Every supported authentication mode funnels through one shared claim mapper
(`identity/mapping`): JWT claims, an API-key directory record, an RFC 7662
introspection response and a Kubernetes TokenReview's `status.user` all map
onto the same subject slots — the same field means the same thing whichever
credential produced it. The dimensions therefore populate wherever the
credential carries them:

| Mode | `user` | `groups` | `organization` |
|---|---|---|---|
| JWT (`identity/jwt`) | `sub` | `teams`, falling back to `groups` | minted claim, if any |
| API key (`identity/api-key`) | record field | record field via `record_map` | record field via `record_map` |
| OAuth introspection | RFC 7662 `sub` | response claims via `claim_map` | response claim |
| Kubernetes TokenReview | `status.user.username` | `status.user.groups` | `extra` field, if populated |

A field with no dedicated slot — `organization` is the usual case — lands in
`subject.claims`, reachable as `claim.<name>`, exactly where a JWT claim
without a preset mapping lands. No per-mode code is added.

The third source is fetched metadata: a `metadata/http` instance (proposal
00215 — "facts the request does not carry, such as … tenant entitlements")
can resolve what the credential does not, typically the authenticated user's
organization, via a directory lookup keyed on the already-settled identity.
`fetch(name)` runs where it is written in `authorization.pre_invocation`, so
its facts reach any consumer placed after it — the same rule predicates
already follow.

| Dimension | Default source | Configurable |
|---|---|---|
| `user` | `subject.id` | any source reference |
| `groups` | `subject.teams` | any source reference |
| `organization` | none — absent unless configured | any source reference |
| `tenant` | the document's `tenant.id` (00317) | **no** — never a claim or metadata |

A source reference spans the unified attribute vocabulary — `subject.*`,
`claim.*`, `client.*`, `metadata.<instance>.*` — resolved against the same bag APL
predicates read, with candidate lists and `on_missing` carried over from the
mapping machinery in `identity/mapping/`. `subject.teams` is the default
group source because the standard claim map already fills it; `organization`
gets no default because no researched provider has a convention for it, and a
guessed claim name would silently attribute traffic to the wrong budget.

**Tenant is never sourced from a claim or from fetched metadata.** A
request-derived tenant selects which flags are read — the authority boundary
#1657 draws, and the boundary the prior art's `x-tenant-*` header approach
violated. The tenant is the document's `tenant.id` — the single
authoritative source the [tenant boundary
model](https://github.com/praxis-proxy/policy/pull/411) (00317) already
fixes: a top-level `tenant:` section, RFC 1123-validated, engine-written.
That model's identity binding is what *validates* that an identity belongs
to the configured tenant — a check, never a second source.

## Normalization

Verified against the metering service's source, not assumed:

- No case folding or Unicode normalization anywhere on an identity path.
- The only transform is `strings.TrimSpace` on the forwarded identity headers;
  empty after trim means absent. The Rust crate's `non_empty()` agrees.
- Policy subjects match event identity by exact string equality
  (`accounting.MatchSubjects`).

There are two surfaces where identity can drift, and they are not equally
fixable:

| Surface | Risk | Fixable by |
|---|---|---|
| Gateway emission ↔ gateway admission | two resolutions of one request | us — one frozen value, this proposal |
| Request identity ↔ admin-authored policy subject | operator writes `Engineering`, token says `engineering` | nobody, by transform — human input matched byte-exactly |

The second surface decides the rules: any transform we apply makes it strictly
worse. An operator authors a policy by reading the value their IdP issues; if
the gateway rewrites it before emitting, the policy stops matching.

Rules — one function, applied in order:

| # | Rule | Rationale |
|---|---|---|
| 1 | Trim leading/trailing Unicode whitespace | matches `strings.TrimSpace` (`unicode.IsSpace`) |
| 2 | Empty after trim is absent | matches the service handler and the crate's `non_empty()` |
| 3 | Reject any C0 or C1 control character | unprintable key material is never intentional |
| 4 | Reject above 512 bytes | bounds key size against an attacker-influenced claim |
| 5 | No case change | the service folds nothing; exact equality is how subjects match |
| 6 | No Unicode normalization | the service applies none; NFC here would rewrite a value an operator pasted verbatim into a policy |
| 7 | No value transforms | consistent with the tree's stance (the Auth0 preset refuses to strip `@clients`) |

Every rule either matches a transform the service also applies, or rejects —
none rewrites a value into a different one. A rejected dimension is absent and
recorded in `rejected`. The tenant cannot arrive rejectably: `tenant.id` is
constrained at load to the RFC 1123 subdomain shape (00317), which excludes
whitespace and control characters by construction.

`:` is deliberately not rejected: `system:authenticated` is a standard
Kubernetes group and the service accepts such names. The `admit:{kind}:`
segment precedes the name, so a crafted name cannot migrate across subject
kinds. The latent constraint — never parse an admission key back into parts —
belongs in the crate's documentation, not in a rejection rule here.

**Fixture.** A golden input→output table under the test fixtures, asserted
in-tree and publishable verbatim to the metering service team. It contains no
key strings; key layout belongs to the crate. This is #1670's "a fixture
asserts the same inputs produce the same key material on both sides".

## Unattributable requests

#1669 asks for a decision, a guarantee and a counter.

- **Decision.** A request missing `user`, `groups` or `organization` is
  admitted to a tenant-scoped read. The crate builds the tenant key
  unconditionally, so such traffic is enforced against the tenant budget
  rather than escaping budgeting. It is not an error for authenticated
  traffic, and anonymous traffic is not blocked by default.
- **Guarantee.** The tenant is the document's `tenant.id` (00317) —
  shape-validated, engine-written, single-sourced. A document that dispatches
  budget enforcement without a `tenant:` section fails the load; the rule
  lives in [read](00416_budget_admission-read.md), and `require_revocation`
  is the precedent for failing a load for a missing required thing.
- **Signalling.** `missing` and `rejected` are machine-readable state;
  `attribution.complete` is a policy attribute; a DecisionLog warning plus a
  rate-limited `tracing` alarm (`alarm = "attribution_incomplete"`, through
  `IntervalLog`) so a misconfigured IdP cannot produce a log storm. The
  counter itself is host-side — this workspace has no metrics facility; see
  open questions.

## Visibility

- New capability `read_attribution`; filtering is all-or-nothing (like
  `client`), so a plugin without it sees `None`, never a half-set.
- APL bag keys `attribution.user`, `attribution.organization`,
  `attribution.groups` (StringSet) and `attribution.complete`. The tenant is
  deliberately not duplicated into this namespace: the tenancy model (00317)
  already exposes `tenant.id` on every invocation of a tenant-bound
  document. Empty sets are emitted rather than omitted — the existing CEL
  strict-evaluation rule — so a policy does not deny every group-less
  subject.
- Assertion-source vocabulary entries, so the frozen values can be projected
  upstream. This gives a second consumer for free: the metering service's REST
  API reads `X-MaaS-Username`, `X-MaaS-Group` (comma-separated),
  `X-MaaS-Organization-ID` and `X-Tenant` from its upstream proxy — this
  gateway — and the headers it receives then derive from the same struct the
  admission read used. One hazard: a group name containing a comma would forge
  an extra group on arrival, so the projection must reject such values.

## Configuration

<!-- validate: fragment -->
```yaml
global:
  attribution:
    user: [subject.id]            # the default
    groups: [subject.teams]       # the default
    organization:                 # no default; absent unless a candidate resolves
      - claim.org_id
      - metadata.directory.organization
```

There is no `tenant` key. The tenant dimension is the document's `tenant.id`
— the single authoritative source the [tenant boundary
model](https://github.com/praxis-proxy/policy/pull/411) (00317) already
fixes. A second spelling under `attribution:` would be the competing source
this proposal's own security section forbids.

| Field | Type | Default | Optionality | Meaning |
|---|---|---|---|---|
| `attribution.user` | list of source refs | `[subject.id]` | optional | ordered candidates; first match wins |
| `attribution.groups` | list of source refs | `[subject.teams]` | optional | candidates; resolved values union |
| `attribution.organization` | list of source refs | `[]` | optional | ordered candidates; first match wins |

Placement and validation, following the process the other
configuration-introducing proposals set (00134, 00215, 00317):

- **`attribution:` is accepted under `global:` only.** Attribution is
  resolved once per request and frozen, and one request traverses more than
  one entity route — a route- or group-level spelling would promise
  per-route variance the freeze cannot honour coherently. The precedent is
  the `pdp:` / `session_store:` rule: global-only scopes wire machinery with
  nowhere narrower to mean anything. Rejected alternative: four-level
  stacking like `authentication:`, which candidate lists make unnecessary —
  one global list covers every authentication mode a fleet uses, because
  candidates resolve against whatever the request's mode populated.
- **`deny_unknown_fields` with a hand-written `validate()`**, the quota
  pattern: a typo in an optional field (`organisation` for `organization`)
  would otherwise silently drop a dimension and mis-attribute traffic.
- **Source references are a closed, load-validated vocabulary** —
  `subject.*`, `claim.*`, `client.*`, `metadata.<instance>.*` — the same
  discipline as the assertion-source grammar. An unknown reference fails
  the load naming the field; a `metadata.<instance>.*` reference
  additionally requires the matching `fetch()` step, the ordering rule in
  Assembly.
- **Documentation lands with the block**: a
  `docs/content/reference/configuration.md` section — the accept-set row,
  the field table, the placement rule — in the same change.

## Security

- **Tenant spoofing.** The tenant never reads request data; covered by a
  `tests/security` case attempting header and body injection.
- **Key material bounds.** Control-character rejection and the 512-byte cap
  bound an attacker-influenced claim.
- **Capability leakage.** All-or-nothing filtering behind
  `read_attribution`.
- **Coordination.** The [tenant boundary
  model](https://github.com/praxis-proxy/policy/pull/411) (00317, #368's
  design) fixes the tenant seam: a top-level `tenant:` section and an
  engine-written `tenant.id`. Attribution consumes that value and defines no
  tenant key of its own, so no competing source can exist.

## Implementation breakdown

- **P0** — this proposal; agreement on the normalization rules.
- **P1** — the `attribution` module: `AttributionValue`, `normalize()`, unit
  tests, the golden fixture (praxis#1670).
- **P2** — the `global.attribution` block and its load validation (closed
  source vocabulary, `deny_unknown_fields`, the `configuration.md` section),
  the tenant-bound requirement for budget enforcement, first-read assembly
  with the engine-only settled flag, freeze from first assembly, and the
  fetch-ordering validation (praxis#1668, praxis#1669).
- **P3** — the `read_attribution` capability, `attribution.*` bag keys,
  assertion-source entries.
- **P4** — unattributable signalling and the integration test pinning the
  behaviour.

## Validation plan

| Acceptance criterion | Proof |
|---|---|
| Group and organization claims both resolve (#1668) | unit tests + integration case against the scripted IdP |
| Every supported authentication mode populates the dimensions where the claims exist (#1657) | api-key record, introspection response and TokenReview mapped through the shared claim mapper, in unit tests |
| A metadata-sourced dimension resolves after its fetch step (#1668) | integration case with `metadata/http` supplying `organization` |
| An early reader cannot freeze a metadata-sourced dimension absent (#1668) | load-validation test: a policy reading `attribution.*` before the named `fetch()` fails to load |
| Absent organization yields explicit absence, not an empty string (#1668) | assertion on `missing` |
| A step reads the resolved identity without re-parsing the token (#1668) | attribute-projection test |
| N rounds resolve identity once and use it N times (#1668) | loop test through the reference host asserting a frozen value |
| A document that dispatches budget enforcement without a `tenant:` section fails validation (#1669) | load-validation test |
| A typo'd source reference fails the load | load-validation test naming the field |
| A request with no user or group still produces a tenant-scoped read (#1669) | covered by the admission proposal's stub-backend test |
| A counter distinguishes missing identity dimensions (#1669) | `missing`/`rejected` state + alarm; host-side counter per open question 1 |
| Normalization exists in exactly one function (#1670) | fixture test + no public constructor for `AttributionValue` |
| The same inputs produce the same key material on both sides (#1670) | the published fixture, asserted in-tree |
| Identity does not drift across rounds (#1670) | the loop test above |

## Open questions

1. **The counter.** Is a decision-log warning plus a stable alarm sufficient
   for #1669, or should an `AttributionObserver` trait be added so the host
   can increment a real metric?
2. **Comma in group names.** The service's `X-MaaS-Group` header is
   comma-separated, so a group containing a comma is ambiguous on that path.
   Reject at projection (proposed), or should the service accept a repeated
   header?
