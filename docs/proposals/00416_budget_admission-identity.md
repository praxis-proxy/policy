---
discussion: >-
  Where the four attribution dimensions come from, the one normalization
  function shared with the metering service, and the continuity contract
  that a call's admission read and its usage event name the same subject.
repos:
  - policy
status: proposed
authors:
  - didierofrivia
graduation_criteria:
  - The four dimensions populate wherever the credential or the settled
    context carries them — every authentication mode through the shared
    claim mapper, and the tenant always from the document's tenant.id.
  - Normalization lives in exactly one function, applies no transform the
    metering service does not also apply, and is pinned by a fixture
    publishable to the service.
  - A document that dispatches budget enforcement without a tenant section
    fails to load.
  - The values a call's admission read used are the ones its usage event
    carries, pinned by a fixture and a loop test.
  - Unattributable traffic is an explicit, observable, tenant-scoped case
    rather than an unbudgeted one.
stakeholders:
  - aslakknutsen
  - araujof
  - guicassolato
  - terylt
---

# Attribution identity — sources and normalization

Part of the budget-admission series;
[00416_budget_admission-general.md](00416_budget_admission-general.md) holds
the overall flow, ownership map and settled decisions.

Fills P1 of [Tokenomics v1](https://github.com/praxis-proxy/praxis/issues/1656)
— [praxis#1657](https://github.com/praxis-proxy/praxis/issues/1657):
[#1668](https://github.com/praxis-proxy/praxis/issues/1668) resolve the
identity set per request, [#1669](https://github.com/praxis-proxy/praxis/issues/1669)
unattributable-request behaviour, [#1670](https://github.com/praxis-proxy/praxis/issues/1670)
normalization and continuity.

Attribution identity is the four dimensions the metering service budgets
on — `user`, `groups`, `organization`, `tenant`, the field set of its
`Identity` struct, so a fixed consumer contract rather than a design
choice. Both the admission read and the usage event are keyed on them: a
partially resolved identity selects the wrong budget, and a normalization
mismatch produces flags that are written but never read. An absent flag
reads as `allow`, so neither failure is visible until a budget silently
never fires.

## No new engine surface

The dimensions are read from the settled, capability-gated context through
the plugin's own bindings — the limitador pattern (00134): a binding names
a bag attribute, the standard capabilities (`read_subject`, `read_claims`,
`read_metadata`) gate what the plugin may read, and no new extension,
attribute namespace, capability, or configuration scope is introduced. The
bindings live in the plugin's `config:` block — details and the worked
example in [read](00416_budget_admission-read.md).

Policies already see `subject.*`, `claim.*` and — with the tenant boundary
model — `tenant.id`, so #1668's "a filter in a step reads the resolved
identity without re-parsing the token" holds on existing keys.

What is genuinely P1's: where `organization` comes from, the single
normalization contract, the tenant-bound requirement, and the continuity of
one value across admission and emission.

## Sources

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

A field with no dedicated slot — `organization` is the usual case — lands
in `subject.claims`, reachable as `claim.<name>`, exactly where a JWT claim
without a preset mapping lands. No per-mode code is added.

| Dimension | Binding | Default |
|---|---|---|
| `user` | `subject.id` | default; overridable — e.g. `[subject.id, client.client_id]` so service-account traffic attributes to the client identity instead of reading as user-less |
| `groups` | `subject.teams` | default; overridable |
| `organization` | none — candidates required | absent unless configured; candidate lists span claims and fetched metadata |
| `tenant` | `tenant.id` | **not a binding** — see below |

The binding vocabulary is closed and load-validated — `subject.*`,
`claim.*`, `client.claim.*`, `metadata.<instance>.*` — the same discipline
as the assertion-source grammar. An unknown reference fails the plugin's
load validation naming the field; a `metadata.` binding additionally
requires the matching `fetch()` step ordered before the read.

`organization` gets no default because no researched provider has a
convention for it, and a guessed claim name is the silent mis-attribution
this area exists to prevent: traffic keyed against an org budget nobody
configured reads as absent and fails open. The third source is fetched
metadata — a `metadata/http` directory lookup keyed on the settled
identity, 00215's own use case.

## Tenant

The tenant is the document's `tenant.id` — the single authoritative source
the [tenant boundary model](https://github.com/praxis-proxy/policy/pull/411)
(00317) fixes: a top-level `tenant:` section, RFC 1123-validated,
engine-written, never request-derived, never sourced from a claim or
fetched metadata. There is deliberately no tenant binding.

**A document that dispatches budget enforcement without a `tenant:` section
fails the load** — the `require_revocation` pattern, enforced by the
engine's config walk (the factory sees only the plugin's own block).
Without a tenant there is no tenant key material at all, and an
unattributable request must never become an unbudgeted one.

Because `tenant.id` is constrained at load to the RFC 1123 subdomain shape,
it arrives excluding whitespace and control characters by construction —
it can never reach `normalize()` rejectably.

## Normalization

Verified against the metering service's source, not assumed:

- No case folding or Unicode normalization anywhere on an identity path.
- The only transform is `strings.TrimSpace` on the forwarded identity
  headers; empty after trim means absent. The Rust crate's `non_empty()`
  agrees.
- Policy subjects match event identity by exact string equality
  (`accounting.MatchSubjects`).

There are two surfaces where identity can drift, and they are not equally
fixable:

| Surface | Risk | Fixable by |
|---|---|---|
| Gateway emission ↔ gateway admission | two resolutions of one request | us — the continuity hand-off below |
| Request identity ↔ admin-authored policy subject | operator writes `Engineering`, token says `engineering` | nobody, by transform — human input matched byte-exactly |

The second surface decides the rules: any transform we apply makes it
strictly worse.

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
rejects — none rewrites a value into a different one. A rejected dimension
is absent and counted, never silently coerced, never fatal on its own.

`normalize()` lives in the budget plugin — the sole normalizer this series
ships; resource values (read) pass through the same function, so there is
exactly one on the PPE side of the seam. The shared fixture pins the
agreement: a golden input→output table under the test fixtures, asserted
in-tree and publishable verbatim to the metering service team. It contains
no key strings; key layout belongs to the crate.

## Unattributable requests

- **Decision.** A request missing `user`, `groups` or `organization` is
  admitted to a tenant-scoped read. The crate builds the tenant key
  unconditionally, so such traffic is enforced against the tenant budget
  rather than escaping budgeting. It is not an error for authenticated
  traffic, and anonymous traffic is not blocked by default.
- **Guarantee.** The tenant-bound load rule above: a document dispatching
  budget enforcement without a `tenant:` section fails validation.
- **Signalling.** The read outcome reports missing and rejected dimensions;
  the plugin raises a rate-limited alarm
  (`alarm = "budget.attribution_incomplete"`, through `IntervalLog`) so a
  misconfigured IdP cannot produce a log storm. Counting itself is
  host-side — this workspace has no metrics facility.

## Continuity

The values a call's admission read keyed on are handed to the host with the
decision — the plugin's report — and the usage event carries them
verbatim. There is no second resolution at emission (#1670's "a call's
event identity is the identical value used for its admission read"); the
resource dimensions of the same call ride the same hand-off. A loop's
rounds re-read the settled context, and identity settles once in the
executor, so rounds cannot drift; a loop test pins it (#1668, #1670).

Upstream projection needs no new vocabulary either: the assertions source
grammar already covers `subject.id`, `subject.teams` and `claim.<name>`,
and the tenancy model adds `tenant.id` — the metering service's
`X-MaaS-Username` / `X-MaaS-Group` / `X-MaaS-Organization-ID` / `X-Tenant`
headers are projectable from existing sources. One hazard stands: a group
name containing a comma would forge an extra group in the comma-separated
`X-MaaS-Group` header, so the projection must reject such values.

## Security

- **Tenant spoofing.** The tenant is `tenant.id`, engine-written; covered by
  a `tests/security` case attempting header and body injection.
- **Key material bounds.** Control-character rejection and the 512-byte cap
  bound an attacker-influenced claim; values are never rewritten, only
  accepted or rejected.
- **Capability discipline.** The standard capabilities gate every binding
  source; a plugin that cannot read claims cannot bind one.
- **Coordination.** The tenant seam belongs to the tenant boundary model
  (00317); this series consumes `tenant.id` and defines no key of its own.

## Validation plan

| Acceptance criterion | Proof |
|---|---|
| Every supported authentication mode populates the dimensions where the claims exist (#1657) | api-key record, introspection response and TokenReview mapped through the shared claim mapper, in unit tests |
| Group and organization candidates both resolve (#1668) | binding resolution unit tests + integration case against the scripted IdP |
| A metadata-sourced dimension resolves after its fetch step (#1668) | integration case with `metadata/http` supplying `organization` |
| A typo'd binding fails the load | plugin validation test naming the field |
| Absent organization yields explicit absence, not an empty string (#1668) | missing-dimension classification on the read outcome |
| A step reads the resolved identity without re-parsing the token (#1668) | policy test on the existing bag keys (`subject.*`, `claim.*`, `tenant.id`) |
| N rounds resolve identity once and use it N times (#1668) | loop test through the reference host |
| A document dispatching budget enforcement without a tenant section fails validation (#1669) | load-validation test |
| A counter distinguishes missing identity dimensions (#1669) | missing/rejected on the read outcome + alarm; host-side counter per open question 1 |
| Normalization exists in exactly one function (#1670) | the plugin's `normalize()` is the sole entry; the fixture asserts it |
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
