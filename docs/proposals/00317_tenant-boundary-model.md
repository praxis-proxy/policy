---
issue: https://github.com/praxis-proxy/policy/issues/317
discussion: >-
  Design for the tenant boundary model and its configuration surface: an
  optional top-level `tenant:` section declaring a tenant's trusted set, a
  `tenant.id` attribute-bag key, per-issuer identity binding, and the
  reference inventory that admission-time and runtime enforcement check
  against.
repos:
  - policy
status: proposed
authors:
  - guicassolato
graduation_criteria:
  - The worked fixture loads cold in `tests/integration/fixtures/`
    through the reference host's real config walk, and its live-gated tier
    exercises the boundary against real backends.
  - Every row of the reference inventory names its checking layer, giving
    the coverage map across the admission scan, the structural checks, the
    run-time choke points, and resolve-time checks, with the honesty
    rows documented as governed at the checked transport or as host-side
    seams.
  - The boundary has no fail-open path: every relaxation is named, the
    binding claim stays visible under any mapping, and a group-ceiling
    declaration whose claims the document's mapping cannot carry fails
    the load.
  - The representation and `meta.scope` decision is recorded with
    rationale, and the shared-gateway evolution keeps today's shape as
    the degenerate one-entry case.
stakeholders:
  - shaneutt
  - leseb
  - maleck13
  - aslakknutsen
  - araujof
  - terylt
  - danielezonca
---

# Tenant boundary model and configuration surface

## What?

An optional top-level `tenant:` section that declares a tenant's isolation
boundary in the policy document itself: the trusted identity issuers and
the groups they may assert, the permitted outbound endpoints, the permitted
file-path prefixes, the permitted secret names, the identity-binding claim,
and required compliance profiles. A typed context extension bridged into
the attribute bag as `tenant.id`, engine-written and immutable, carrying
the designated tenant on every invocation of a tenant-bound document. A
host-side minimum source and expected-tenant pin, for hosts that refuse
unbound or wrong-tenant documents. And a reference inventory of every
reference kind a PPE document can make today, each row naming the layer
that checks it: the admission scan and structural checks at load, the
run-time choke points and resolve-time checks in use. That inventory is
the contract [admission validation][issue-366] and [runtime
enforcement][issue-367] implement.

The configuration in this proposal is a design, not a surface the current
loader accepts. The sibling issues under [epic 316][issue-316] build the
enforcement; this document fixes the contract they check against.

## Why?

Every AI Gateway deployment on the Praxis proxy belongs to a tenant. The
3.7 control plane has no `Tenant` kind: the tenant model is tacit, and the
operator that lowers the configuration into Praxis resources is the party
that assigns a gateway to its tenant. What 3.7 does fix is the invariant
that each gateway belongs to exactly one tenant. A tenant may own several
gateways; none is shared. A later control plane may give the tenant its
own resource kind; this proposal holds under either outcome. The
requirement it serves is one authoritative tenant identity carried
consistently across authentication, policy evaluation, rate limits,
metering, credentials, routing, logs and traces, and never derived from
unauthenticated client headers.

A tenant gathers the organisation-level constraints that define its
boundary: trusted sources of identity, authorised PIPs, authorised
secrets, and compliance constraints. The load-bearing rule: every
reference a policy makes must be validated as contained within the
tenant's boundary, at admission time and, for dynamically resolved
references, at runtime. A policy must not delegate API-key validation to
an external validator the tenant does not trust; PPE must refuse such a
policy at load and such a call at runtime.

This matters even for single-tenant gateways. With one tenant per
gateway, enforcement is admission control on the policy document itself:
a tenant admin (or a mis-generated control-plane lowering) pointing
identity validation, delegation, a PDP, or a PIP at an untrusted endpoint
is exactly the violation to prevent, before any shared-gateway story
exists. The same primitive extends to shared gateways later, keyed per
resolved tenant.

### Where the field stands

- LiteLLM's trusted-issuer list is documented as routing configuration,
  not an allowlist: an unmatched `iss` falls back to global settings, and
  its caller-controlled end-user field needed a dedicated remediation.
  An issuer list that falls back is not a boundary.
- Envoy AI Gateway (Agent Router) has no tenant object; its canonical
  rate-limit example buckets on a client-sent `x-tenant-id` header,
  which its own docs call safe only when a trusted filter overwrites the
  value. Client input as tenant identity is the anti-pattern; the
  claim-to-header overwrite is the half worth keeping.
- agentgateway has no tenant object either: tenancy emerges from key
  metadata and claims, flattened to `jwt.*` with no per-issuer mapping.
  Metadata key-value pairs buy no allowlist anchor and no
  document-to-tenant binding.
- Kong splits the calling identity (Consumer) from the administrative
  tenant (Workspace; AI Gateway 2.x instance), allows a single OIDC
  issuer per 2.x gateway, and its decK `_workspace:` field (one mis-set
  field lands config in the wrong tenant) is the cautionary tale for
  naming conventions as boundaries.

## Decisions

### D1. Representation: a top-level `tenant:` section plus a typed context extension

Both, split by question. A new top-level `tenant:` section (a seventh
top-level key) declares the boundary: *what is permitted*. A new typed
context extension, bridged into the attribute bag as `tenant.id`, carries
the resolved tenant identity at runtime: *who this is*.

The tenant is the frame of the document: everything in it is inside the
boundary, the section is never inherited (no level exists above the
document) and never scoped narrower than the document. `global:` cannot
host it; it is the top of a four-level inheritance stack and the home of
process-global wiring, and nesting there would promise exactly the
semantics a frame must not have: that a route or group could narrow,
`replace_inherited`, or opt out. Admission validation also needs a
declared boundary *in the document*, and the every-key-is-known contract
makes a new top-level key deliberate and reviewable.

Rejected: `global.tenant:` (frame semantics do not survive nesting);
context extension only (no admission check, agentgateway's shape);
section only (no runtime identity for the binding to match or
observability to attribute).

### D2. Relationship to `meta.scope`: separate, with the evolution documented

Keep separate. The tenant is never derived from `meta.scope`; routes may
carry scopes freely; the boundary check does not read scope; documents
exercising scope values `tenant-a`/`tenant-b` today are unaffected. Scope
is host-supplied route grouping whose matching semantics are routing
conveniences (a scoped request falls back to unscoped routes) and that
fallback is a deny-shaped hole if scope values become security
assertions: overloading a routing mechanism with security meaning turns
every host bug in scope assignment into a tenant-confusion bug. The
boundary is a document property, not a route attribute. The
shared-gateway evolution stays open through a future `tenants:` map
([phasing](#the-37-honesty-limit-and-phasing)); whenever it lands,
per-request tenant resolution MUST be fail-closed: an unresolved tenant
denies, never falls back to a default entry.

### D3. Trusted-set shape: an allowlist contract, not a re-declaration

The `tenant:` section carries what is *permitted*; the existing sections
carry what *exists*; admission validation fails the load when
exists ⊄ permitted. `tenant.trusted.issuers` holds exact issuer strings or
maps carrying an optional group ceiling; `tenant.trusted.endpoints` holds
permitted outbound endpoints; `tenant.trusted.identifiers` holds
URL-shaped names that are never fetched (the admission scan, Load time);
`tenant.trusted.files` holds permitted
file-path prefixes; `tenant.secrets.allowed` holds permitted secret names
(D4). Each allowlist defaults to empty, and empty means *nothing
permitted*: there is no "absent allowlist = unconstrained" spelling; the
boundary is fail-closed and non-negotiable.

The group dimension: an issuer may be trusted for `team-x` groups and not
for `platform-admin`. A map entry names the issuer in `issuer:` and MAY
carry `groups:`, a **declaration** of where this issuer keeps its group
values and which it may assert: `claims:` (the exact claim names that
carry this issuer's group values) and `allow:` (the exact group names
permitted), both required when `groups` is present. An identity resolved
from that issuer denies when **any value on its group surfaces** falls
outside `allow`, whichever claim filled it. The group surfaces are
`subject.roles` and `subject.teams` for users and `client.roles` and
`client.teams` for clients (D5). This is the same no-knob class as a
tenant-claim mismatch; enforcement is 6.4's, the shape and semantics are
fixed here.

The check covers the whole surface, not only the values the declared
claims carried (proposal decision). A mapper can fill one surface from
several claims: the standard mapper fills `subject.teams` from `teams`
and falls back to `groups` only when `teams` is absent, and fills
`subject.roles` from `roles`. A check keyed on the declared claims alone
would let a token from a ceilinged issuer carry `teams: [platform-admin]`
past a `claims: [groups]` declaration. Checking the surface closes that
without asking the author to enumerate every claim a mapper might read.
The cost is that `allow` must list every role and team name the issuer
may assert onto either surface, not only its group names. Omitted
`groups` = no ceiling;
`allow: []` = none. The ceiling keys by issuer string, whichever surface
resolved the identity (JWT or introspection). Duplicate issuer entries
(across either form) are a load error, not last-one-wins: a coexisting
string and map entry for one issuer leaves the ceiling ambiguous, and a
mis-generated lowering must fail at the seam, not silently drop it.

**Ceiling load rules: the declaration supplies the knowledge.** The
declaration names the claims that carry this issuer's group values, so the
load needs no list of curated mappers. Such a list would not work with the
shipped presets: Keycloak maps `subject.roles` only, Cognito maps
`subject.teams` only, and Auth0 maps neither. When a `trusted.issuers` entry
carries `groups:`, two load rules hold for every identity source that resolves
that issuer's identities. First, **the declared claims are mapped**: the
source's mapping, a preset or an authored `claim_map`/`record_map` alike, MUST
route the declared claims into a group surface (`subject.roles` or
`subject.teams`, either, not both; which one is the mapper's business, and
this is what makes the shipped presets usable), and into no other `subject.*`
field: an authored map that also routes a declared claim to
`subject.permissions` or any other unchecked field would expose group values
the ceiling never sees. A source that leaves a declared claim unmapped, or
maps it anywhere else, is a load error naming the plugin and the claim.
Second, **the declared claims are not raw-exposed**: every route by which an
unmapped claim reaches policy MUST be disjoint from the declared claims. That
covers the default claims bag (which keeps every claim the mapper did not
consume whole), `claims: {include:}` on JWT sources, per role, and the
record-field exposure on introspection sources, so this issuer's group values
reach policy only through the ceiling-checked surfaces. The bag is keyed by
top-level claim name, and a mapper path that traverses a claim
(`realm_access.roles`) consumes nothing: the parent stays in the bag, and
`claim.realm_access.roles` stays readable. A declared path therefore overlaps
its parent and its children, and a source whose bag still holds any of them is
a load error naming the plugin and the claim. The fix is `claims: {exclude:
[<top-level name>]}`. Authored mappers are admissible for ceilinged issuers:
the declaration, not mapper curation, is what the ceiling keys on. Working
configs for the expected IdPs: Keycloak `groups: {claims:
[realm_access.roles], allow: [...]}` (the keycloak preset maps it to
`subject.roles`) with `claims: {exclude: [realm_access]}` on the source, since
the preset's path traverses `realm_access` and leaves it in the bag; Cognito
`groups: {claims: [cognito:groups], allow: [...]}` (the cognito preset maps it
to `subject.teams`); Auth0 mints no groups claim by default, so an Auth0
issuer has no ceiling unless the tenant adds a custom claim, which the
declaration then names. Honest residual, stated: the author could declare the
wrong claims, the same trust level as the ceiling list itself (D7); the
declaration makes the ceiling's coverage explicit and checkable, not
author-proof. A per-source group ceiling for directories joins the open
questions: v1 directories have none.

Rejected: re-declaring the trusted set in two places (the copies drift,
and an issuer list that falls back is not a boundary); replacing the
declarations (breaking, and plugin configs carry operational detail the
boundary has no business owning).

### D4. Unit of secret ownership: an allowlist of names, strongest rule

The unit is the `secrets.values` name, the logical unit; the physical
units are the existing containments (the file provider's `base_dir` rule;
the values map as the reachable set). When a `tenant:` section is present,
the document MUST satisfy the reduced rule, **declared values ⊆ allowed,
providers inside the boundary**: every *declared* `secrets.values` key
(not only referenced ones) must be within `tenant.secrets.allowed`
(permitted-but-unused entries are fine: subset, not equality), and every
provider the values name must itself be within the boundary (its address
in `trusted.endpoints`, its `base_dir` in `trusted.files`). Env-provider
`ref`s remain governed: the environment-variable name must be allowed
too, so an env-backed value needs *both* its value name and its `ref`
allowed; the ref is the boundary on process-environment reads.
`secrets.allowed` governs every **name-shaped** secret reference, however
spelled: `secrets.values` keys and the values-name forms below; env
provider `ref`s; capability grants `read_secret:<name>`; assertion
sources `secret.<name>`; `metadata/http` `auth.secret` and
`auth.client_secret`; Valkey store
passwords `password: { env: NAME }` (session and CIBA stores, the
environment variable name).

**Values-only for plugin secrets.** Tenant-bound documents name plugin secrets
only through `secrets.values`. The per-plugin direct sources
(`client_secret_source` and the AppRole `role_id_source`/`secret_id_source` of
`kind: env_var | file | literal`) are **load errors** in tenant-bound
documents. The OAuth-family plugins (`delegator/oauth`, `elicitation/ciba`,
`oauth/introspection`, `delegator/vault`) gain a values-name reference form
(`client_secret: <values-name>`, and the AppRole `role_id:`/`secret_id:`
equivalents), matching `metadata/http`'s `auth.secret` and
`auth.client_secret` idiom: a plain values name where the credential is read.
NEW config, implementation in #366; this proposal fixes the shape.

**The provider bootstrap carve-out.** The secret providers' own auth cannot
route through the values map they implement, so the Vault provider's
Kubernetes `token_path` and AppRole `secret_id` remain direct references: file
paths in `trusted.files` (defaults resolved: a reference field with a default
is checked at its effective value, load time), env var names in
`secrets.allowed`, literal refused. (`role_id` is Vault's public role
identifier, not credential material, and stays a plain string.)

Path-shaped secret references (the `file` provider's `base_dir`, the CIBA
store password file, the bootstrap carve-out's file forms) are governed by
`trusted.files`: the path MUST be opened beneath an allowed prefix,
following the rule the file provider's `base_dir` already enforces
(`openat2` with `RESOLVE_BENEATH` on Linux, a checked walk elsewhere).
Relative symlinks that stay beneath the prefix are followed, so
Kubernetes Secret volumes and CSI projections (`..data` indirection) keep
working; a link that leaves the prefix is refused, and an absolute link
is refused even when its target is inside. The prefix itself may be a
symlink.
Vault-backed secrets are governed at the **address** level only
(`trusted.endpoints`); within-Vault path isolation remains Vault policy's
job, which PPE cannot inspect or repair; an out-of-tenant Vault `ref`
passes both checks and is stopped by Vault policy at read time, which
stops startup: fail-closed at initialization, not rejection at admission.

**Inline secret material, narrowed to what is actually secret.** The
inline refusal covers **secret key material**: private keys, symmetric
(HS-family) keys, and credentials: `kind: literal` on the credential
sources, a bare string `password:` on the Valkey stores, credentials in a
`redis://`/`rediss://` endpoint's userinfo, the Vault provider's dev-only
`literal` auth, and `decoding_key: {kind: secret}`. A tenant-bound
document using any of these fails the load, with no override:
`allow_insecure_literal` buys nothing here. **Inline public verification
keys are permitted**: an inline PEM or JWK decoding key is trust material,
not credential material (the same class as the issuer allowlist itself,
and JWKS is public by design), parsed and restricted at load to public
fields only: a JWK carrying `d`, `k`, `p` or any private member is
refused, and a PEM must parse as a `SubjectPublicKeyInfo`, not a private
key. The refusal's rationale (referenced, never copied into config) is
about credentials, which the narrowing restores; the symmetric-key
refusal keeps its teeth, which is where the actual leakage hazard lives.

**One name, every spelling.** `secrets.allowed` is one flat namespace by
design: a granted name authorizes *every* mechanism that spells it (a
`secrets.values` key, an env provider `ref`, a `read_secret:<name>` grant,
an assertion `secret.<name>`, a Valkey `password: {env:}` name), so the
control plane's `secretRef.name` grant is mechanism-scoped in appearance
only. The per-mechanism split was declined: its threat (one of this
tenant's names authorizing this tenant's other spelling of it) is
intra-tenant, decided by the document's own author, not tenancy. The
collision strengthening is taken: a **declared collision** (a
`secrets.values` key and an env-provider `ref` (or a legacy source name)
spelling the same name) **is a load error**, not a warning; the operator
who needs both spellings renames one, and the ambiguity was never doing
anyone a favor.

Rejected: the Kubernetes namespace, because PPE is host-agnostic and runs
embedded anywhere. A naming convention: a soft boundary enforceable only
by discipline; Kong's `_workspace:` field and LiteLLM's caller-controlled
`user` field are the drift tales. Referenced-only checking: a
declared-but-unreferenced value is still reachable, so only declaration
checking makes the reachable set equal the allowlist.

### D5. Identity binding: reserved config shape, exact match in v1

Enforcement is [identity binding (#368)][issue-368]'s; this proposal fixes
the shape and the v1 semantics; the mechanics are what is deferred, not
the behaviour. The claim is named per trusted issuer and read per role
(`claim.<name>` for user identities, `client.claim.<name>` for client
identities); the check runs on each verified identity at resolution time,
before that identity joins the merged subject; the verified claim value
is checked against the gateway's configured tenant by exact match; a
present-but-mismatched claim always denies, with no knob; an absent claim
denies by default, with an explicit issuer-scoped relaxation; and the bag
carries `tenant.id` whenever a `tenant:` section is present, binding or
not. Shape and semantics: [Identity binding](#identity-binding).

Rejected for v1: a translation table mapping issuer-specific values to
the canonical id. It is another trust root to own and audit, and a wrong
row silently re-binds tenants. It stays an open question, not a knob.

### D6. Compliance: require a profile, attest it, refuse what breaks it

`tenant.compliance.profiles` is a list; v1 recognises exactly one value,
`fips`; unknown values are load errors. When a profile is required, the
engine MUST fail the load if it cannot attest the profile from its
build-time crypto posture (the same report hosts already consult at
startup), and plugin kinds that break the profile are refused by the
existing machinery (HMAC/EdDSA under `jwt-openssl-fips`; keyed content
provenance under `fips`; `identity/basic`, whose password verification is
not attestable on any build). The declaration's value: the load fails even
when no crypto-touching config would otherwise trip: a document with no
JWT plugins on a non-FIPS build loads fine today; with `profiles: [fips]`
it must not.

Honesty: PPE can enforce at load (crypto-backend attestation, algorithm
policy, plugin-kind/profile compatibility); can check only with the
host's help (that the OpenSSL FIPS provider was loaded before
`initialize()`); cannot check at all (the supply chain, host posture;
the FIPS documentation says so explicitly). No free-text compliance
strings: if PPE cannot check it, the document cannot assert it; an
unchecked `compliance: [pci-dss]` string is audit theatre. A future seam,
named not built: per-plugin profile attestation at registration.

### D7. Trust anchor: the document, and the config channel that authors it

The boundary definition comes from the document itself: whoever can author and
load the document defines the boundary. In 3.7 that actor is **the operator,
directly rather than controller-mediated**: the same trust, one less layer.
Where a control plane with a `Tenant` kind is deployed (not 3.7), it is the
**provenance layer**: the controller lowers the `Tenant` resource into the
document, RBAC-per-layer keeps a Tenant Admin off the proxy/PPE kinds the
controller generates, and the document reaches the engine only through that
channel. The isolation property is *cross-tenant*: no tenant-bound document's
references may reach another tenant's secrets, files, endpoints or issuers,
because the allowlists are what the platform lowers and the resources a tenant
can name are the ones materialised inside its own deployment. A tenant admin
widening their *own* boundary is self-inflicted and within their own
authority: the Tenant Admin owns their `Tenant`'s authorized-credentials list,
which the controller lowers into that tenant's `secrets.allowed` and nothing
else, so the widening cannot cross tenants; the identity, endpoint, file and
compliance dimensions carry no Tenant-Admin surface in the CRD. PPE's
contribution: the boundary is explicit (one section), total (every reference
kind inventoried), and fail-closed (load time).

**The delivery-channel-integrity ladder.** The embedded `tenant:` section
trusts the config channel as the operator manages it; the signed record
(below) protects the channel against every party except the signer; the
authority ties the record to an attested workload at runtime. None of the
rungs binds the *author*, because the author is the platform in all three
: the signer is the platform, the authority is platform-run; the rungs
differ in how much of the channel they verify. The guarantee is unchanged
by the ladder: the boundary holds **as strongly as the config channel's
authorship control**; in the control-plane deployment that is controller
ownership plus RBAC, a real control, not an absence of one; in a
hand-operated deployment it is the operator's own authority over their
config, which is the deployment's choice to make.

**Open framing question: boundary or consistency check in 3.7.** The
review left one disagreement for the maintainers to settle. Both
positions agree on every mechanism in this proposal; they differ on what
the 3.7 guarantee should be called.

- *Consistency check (terylt).* In 3.7 one operator writes both the
  `tenant:` section and the policy, and the pin arrives through the same
  channel. The section and the pin therefore catch a mis-generated
  lowering and the wrong document on a gateway, but they do not constrain
  the document's author. The proposal should call that a consistency
  check, and reserve "boundary against the author" for the signed record.
- *Boundary (author).* The author of the boundary is the platform in
  every phase, never the tenant: the operator lowers it in 3.7, a signer
  or an authority later. The phases differ in how much of the delivery
  channel PPE verifies, not in whether the boundary is real. Against
  anyone who cannot write the config channel, the embedded section is a
  boundary.

Recommendation: state both properties, because both are true. The
section is a **cross-tenant boundary** against any party that cannot
author the document, and against its own author it is a **consistency
check**, as strong as the channel's authorship control. Docs and error
text should not claim that an embedded section stops its own author.
This changes wording only; no rule in this proposal depends on the
choice.

**The expected-tenant pin.** The host can pin an expected tenant id
alongside the document: a host API parameter at `initialize` or a
host-config value, **never a document key** (the document cannot supply
its own expectation). The engine refuses the load when a tenant-bound
document names a different tenant, or when the pin is set and the
document is unbound. The pin's source is the deploying party: the
control-plane controller where deployed, which is the same party that
authors the document, so pin and document come from one trusted channel;
the operator otherwise. The pin adds the deployment-consistency check
(the wrong document on the wrong gateway, the mis-generated lowering),
inherited for free when the controller sets it.

**One source per engine (invariant, operative from phase 2).** A document
carrying a `tenant:` section while the host supplies an external record
fails the load; never two answers to which tenant this is. No external
record exists in v1; the invariant is stated now so the phase-2 design
cannot violate it.

**The signed record, the designed phase-2 path (recorded, not built).**
For the deployments where the embedded section really is self-asserted
with nothing out of band (standalone operators), the next rung is a
**signed tenant record**: a record shape of `id`, `boundary` (this
proposal's fields and matching rules, unchanged), `issuer` (who asserts
it; absent for embedded), `version` (increases per change), `state`
(`active` | `suspended`) and `valid_until` (an expiry), signed by the
platform (JWS), delivered as a ConfigMap or file. PPE verifies it against
keys in **host config**, never from the record or the document (nothing
vouches for itself), and `tenant_source_minimum` gains `signed` (below).
Re-validation when a record changes under a loaded document: still
contained → swap in; narrower and no longer contained → stop serving the
document, fail closed, report; refresh failure → keep serving until
`valid_until`, then fail closed; `suspended` → deny immediately.
`version`/`state`/`valid_until` are kept in the shape now so the
**authority source** (phase 3, the only source tying a tenant to a
gateway at runtime, the shared-gateway era) fits later without a format
change; it is referenced, not designed.

The host-side floor is the **minimum source**: an enum, default `none`, of
`none` | `embedded`. A tenant source weaker than the minimum fails the load:
with `embedded`, a document without a `tenant:` section fails, naming the
setting, the direct analogue of `require_revocation` failing routes that
authenticate without a checker. v1 accepts only these two values; `signed` and
`authority` are reserved for the later phases. A host setting naming them is
refused when the engine is configured, naming the valid values and the phase
that will add them, fail-closed rather than silently accepted.
AI-Gateway-style hosts set `embedded`, general-purpose embedders leave `none`.
The pin is the stronger per-deployment form: a pinned host refuses both
unbound and wrong-tenant documents, whatever the minimum.

The minimum is **host-controlled, never a document key**: it is supplied
and enforced by the host, through the same channel as the pin. A
document-side setting would be self-assertion: an unbound replacement
document could omit it and default to `none`, weakening a host that
relies on `embedded`. A document cannot set, remove, or weaken the
host's minimum; `tenant_source_minimum` is not a document key at all,
and a key of that name under `engine_settings:` is a load error naming
the setting as host-controlled.

### D8. Non-declared runtime resources: the hard honesty limit

The 3.7 PPE tenant boundary ends at the **declared surface of the policy
document** (the references inventoried below) plus the runtime-resolved
references the runtime enforcement re-checks. Non-declared per-process
resources are shared and outside this boundary: the single host
`HttpTransport` and its connection pool; in-process caches (the PDP
decision cache, the `identity/jwt` JWKS key cache, the
`oauth/introspection` result cache, the `delegator/oauth` and
`delegator/vault` token caches, the `metadata/http` response cache and
its OAuth client-credentials token cache, and the CIBA `memory`
correlation store); rate-limit counters; and log outputs. The effect log
is *not* in this category: `engine_settings.effect_log_path` is a declared
reference, and a tenant-bound document may point that write only inside
`trusted.files`. No `tenant:` section isolates the non-declared surface,
and this proposal must not be read as claiming it does. One tenant per
gateway is the deployment model that makes the non-declared surface safe;
declared-surface enforcement exists independent of it and is the part that
extends to shared gateways; see [the honesty limit and
phasing](#the-37-honesty-limit-and-phasing).

**Process consistency (a host requirement).** A host MUST refuse to run
documents with differing tenant ids in one process when any declares one.
The engine cannot see across engines (each document's boundary checks
its own references), but the host builds them, and with the
expected-tenant pin (D7) the check is trivial. The rationale is this
decision's own: the shared non-declared surface (transport, pools,
caches) is exactly what a mixed-tenant process would violate.
Hand-authored multi-gateway tenants face the same consistency question
across processes, where PPE has no cross-document visibility at all;
composition by include stays deliberately undesigned (D1's frame
semantics, D7's trust anchor) and shares its seam with the signed record
(D7) if ever revisited.

### D9. Origin of the designated tenant

The designated tenant is the document's `tenant.id`. The host binds the
gateway to its tenant by loading that document; runtime enforcement checks
references against it; the binding matches claims against it. It is a
non-empty string constrained at load to the lowercase RFC 1123 subdomain
shape (dot-separated segments, each a lowercase label
(`[a-z0-9]([a-z0-9-]*[a-z0-9])?`, 1–63 characters), at most 253 characters
in total), which is the shape a Kubernetes `metadata.name` accepts for a
custom resource, so header, metric, log and CRD rendering are safe by
construction rather than by auditing each consumer: the shape excludes
whitespace and control characters outright, and dots are safe in every one
of those consumers. A single label remains the common case, and the dot is
what admits the qualified `name.namespace` spelling a namespaced `Tenant`
CRD lowers from (see [control-plane
agreement](#control-plane-agreement)): a label-only charset would block
exactly that. It SHOULD be a stable identifier unique within the
operator's estate; for the control plane, the Tenant's canonical id:
`metadata.name` where Tenants are cluster-scoped, a qualified or explicit
estate-unique form where they are namespaced. Exposed to the host through
an accessor in the style of the existing engine accessors,
`PolicyEngine::tenant_id()` returning an owned value (`Option<String>`)
or an `Arc<str>`-backed handle (not a `&str` borrowed from the
ArcSwap-replaced config, which would dangle across a reload), `None` when
the loaded document carries no `tenant:` section; exposed to the bag as
`tenant.id`, engine-written, immutable, on every invocation of a
tenant-bound document. It does not originate from `meta.scope` (D2) and
never from client input, which makes "tenant identity never derived from
unauthenticated client headers" true by construction on the PPE side.

## Configuration surface

### YAML shape

<!-- validate: fragment -->
```yaml
tenant:                                # NEW (issue #317): top-level, optional
  id: team-alpha                       # REQUIRED when tenant: is present; RFC 1123 subdomain
  trusted:
    issuers:                           # exact issuer strings or maps; default []
      - https://sso.example.com/realms/agents      # string form: no group ceiling
      - issuer: https://sso.example.com/realms/billing   # map form (D3)
        groups:                         #   the ceiling declaration (D3):
          claims: [groups]              #     where this issuer keeps group values
          allow: [billing-admins]       #     exact group names it may assert
    endpoints:                         # list; default []
      - https://sso.example.com        # URL form: scheme://host[:port][/path-prefix]
      - valkey.internal:6379           # authority form: host[:port] (non-URL stores)
    identifiers:                       # exact URL-shaped strings never fetched; default []
      - https://kubernetes.default.svc # e.g. an audience; satisfies the scan, grants no egress
    files:                             # list of path prefixes; default []
      - /etc/ppe/team-alpha            # opened beneath the prefix, as base_dir is;
                                       # relative entries resolve against the working
                                       # directory; deployments SHOULD use absolute
  secrets:
    allowed:                           # list of secret names; default []
      - llmd-api-key
  identity_binding:                    # optional; absent = no binding; see below
  compliance:
    profiles: []                       # list; v1 recognises: fips; default []
```

### Field table

| Field | Type | Default | Optionality | Meaning |
|---|---|---|---|---|
| `tenant.id` | string | none | REQUIRED (with `tenant:`) | designated tenant; RFC 1123 subdomain (dot-separated labels), ≤253 chars; bag key `tenant.id`; engine accessor |
| `tenant.trusted.issuers` | list[string \| map] | `[]` | optional | exact issuer strings; map form adds a group ceiling (D3); duplicate issuer entries, either form, are load errors |
| `…trusted.issuers[].issuer` | string | none | REQUIRED (per map entry) | the issuer this entry admits |
| `…trusted.issuers[].groups` | map | absent | optional | the ceiling declaration: `claims` (exact claim names carrying the issuer's group values) and `allow` (exact group names permitted), both required when present; the issuer's sources must map the declared claims into a group surface and not raw-expose them (load rules, D3) |
| `tenant.trusted.endpoints` | list[string] | `[]` | optional | permitted outbound endpoints (URL prefix or authority form); the only list that grants egress |
| `tenant.trusted.identifiers` | list[string] | `[]` | optional | exact URL-shaped strings that name something and are never fetched (audiences, namespaced claim names); satisfies the admission scan only, grants no egress |
| `tenant.trusted.files` | list[string] | `[]` | optional | permitted file-path prefixes, opened beneath as `base_dir` is |
| `tenant.secrets.allowed` | list[string] | `[]` | optional | permitted secret names, however spelled (D4) |
| `tenant.identity_binding` | map | absent | optional | reserves the binding enforcement shape (D5) |
| `…binding.claim` | string | none | REQUIRED (with binding) | default tenant-identifying claim |
| `…binding.on_absent` | `deny`\|`allow` | `deny` | optional | behaviour when the claim is absent (issuer-named sources only, D5) |
| `…binding.issuers[]` | list[map] | `[]` | optional | per-issuer overrides; one entry per issuer: duplicates are load errors |
| `…binding.issuers[].issuer` | string | none | REQUIRED (per entry) | the issuer this entry overrides |
| `…binding.issuers[].claim` | string | none | REQUIRED (per entry) | this issuer's claim name |
| `…binding.issuers[].on_absent` | `deny`\|`allow` | `deny` | optional | per-issuer absence behaviour |
| `tenant.compliance.profiles` | list[enum] | `[]` | optional | required profiles; v1: `fips` |

### Matching rules

**URLs: one grammar, both sides.** Entries and URL-shaped references
parse under one strict grammar, mirroring PPE's own OIDC surface: absolute,
ASCII, `http(s)` scheme, host present, no userinfo, no fragment, no
backslash, numeric port where one is given. An entry that fails to parse
is a load error; a reference that fails to parse is a violation.
Normalisation is pinned and applied identically to both sides: scheme and
host lowercased; default ports elided per scheme (`https://h` ≡
`https://h:443`, `http` ≡ `:80`); query and fragment ignored: containment
is decided on scheme + authority + path, so a reference carrying a query is
contained by a queryless entry, and an entry carrying a query or fragment
is a load error (the boundary does not govern queries). An entry with no
path prefix admits every path on its scheme and authority; an entry with a
path prefix admits references whose path equals it or extends it **on
segment boundaries** (a `https://host/api` entry does not admit
`https://host/apiary`), and no entry's host is extended by a suffix (a
`https://good.example.com` entry does not admit
`https://good.example.com.evil.net`). IPv6 authorities use the bracketed
literal and compare after the normalisations above.

**No checker/transport differential.** PPE's validators parse URLs with
`url::Url` while the bundled transport builds its requests with
`http::Uri`, and the two disagree exactly on the spellings the grammar
above refuses (userinfo, backslash, non-ASCII/IDNA). The contract:
admission and runtime enforcement MUST decide containment on a parse that
agrees with what the outbound request connects to: the transport's own
parser, or refusal of any spelling on which the parsers disagree. A URL that
checks as contained under one grammar and fetches elsewhere under another
is a boundary bypass, not a spelling difference.

**Paths: normal form.** Segment-prefix matching operates on the path **as
written and decoded**, and refuses anything normalization can move. The
check inspects the path before any parser can rewrite it, because the
parsers do not preserve the evidence: `url::Url` 2.5.9 (WHATWG semantics;
the repo's lockfile) *resolves* encoded dot segments during parsing
(`/api/foo/%2e%2e/admin` parses to `/api/admin`) while the transport's
`http::Uri` sends the spelling as written; a checker that read the parsed
path would approve what the wire still carries. A segment, on either
side, is therefore a load error (entry) or a violation (reference) when
it is (or percent-decodes to) `.` or `..`; when it contains, literally
or after decoding, `/` or `\` (a decoding would change segmentation);
when it contains `;` (path parameters: servlet-style containers strip
them before resolving dot segments, so `/api/..;x/admin` reaches
`/admin` there); or when it still contains `%` after the single decode
(a further encoding layer: `/api/%252e%252e/admin` decodes once to
`/api/%2e%2e/admin`, which would match the prefix while a downstream
second decode traverses); and when the path contains an **empty interior
segment** (`//` between content). A merging destination (NGINX with the
default `merge_slashes on`) serves the collapsed path, so the admitted
and served paths differ; the merge cannot leave the granted prefix, but
the contract is that the decided path equals the served path. Trailing
empty segments are dropped before matching: a trailing slash is not
significant to containment, and any number of trailing slashes equals
none. The stated cost: boundary paths cannot carry a literal `%` or `;`
after decoding, or an interior `//`. Containment then compares decoded
segments on boundaries (a `https://host/api` entry does not admit
`https://host/apiary`), and the no-differential contract above is
thereby extended from *which host the request reaches* to *which path
the destination resolves*: every spelling a decoding, parameter-
stripping, slash-merging, normalizing destination could move has
already been refused.

**Authorities.** An authority-shaped reference (Valkey endpoints) is
contained only by an exact authority-shaped entry, never by a URL entry's
host. Session-store endpoints in URL form (`redis://`/`rediss://`) never
take the http(s) grammar above: they are matched by their **authority**
against authority-form entries, and their userinfo is refused as inline
material (D4), so a tenant-bound document's store endpoints are always
authority-matched, fail-closed.

**Files.** A file reference is contained when the *resolved* path (lexical
`..` resolution plus symlink resolution, before matching) has the entry's
components as its **leading path components**: `/etc/ppe/team-alpha`
admits `/etc/ppe/team-alpha/x` but not `/etc/ppe/team-alpha-other/x`, by the
same segment-boundary rule as URLs and the same directory rule `base_dir`
enforces.

### Placement in the key model

- The document scope's accept set gains `tenant`; all other scopes are
  unchanged.
- New scopes with their own accept sets (`tenant:`, `tenant.trusted:`,
  `tenant.secrets:`, `tenant.identity_binding:`, `…issuers[]`,
  `tenant.compliance:`), and unknown keys in any of them are load errors
  naming the scope and its set.
- `tenant:` is legal under both dispatch modes: it is a frame, not a
  policy scope, so `dispatch: hooks` (which rejects `routes:`, `groups:`,
  `global:`) does not reject it.
- The assertions source grammar gains `tenant.id`; the attribute bag gains
  the `tenant.*` namespace.
- The minimum source is host-side, following the pin's channel: it is
  not a document key, and `engine_settings:` does not gain one: a key
  of that name is a load error naming the setting as host-controlled
  (D7 carries the full rule, the pin, and the reserved values).

## Reference inventory

Every reference kind a PPE document can make today, each naming the layer
that checks it. This is the graduation criterion: every row names its checking
layer. The vocabulary: **`scan`** = the admission URL scan (load time);
**`structural`** = the admission structural checks (load time); **`choke
point`** = the runtime checks at the engine's seams (Runtime); **`resolve
time`** = the identity-resolution checks (D5); **`load error
(refused)`** = the spelling is refused outright in tenant-bound
documents. The inventory is not a per-plugin declaration contract, but it
remains the completeness contract: a new reference kind added to PPE MUST
add a row here in the same change. "Declared at" names the field in the
plugin's own `config`; every row applies equally to the same field set
through a step-level `config:` or a `plugins:` override (Load time, the
effective config). This is what the epic's reference
question demands and what [admission validation][issue-366] and [runtime
enforcement][issue-367] build on.

| # | Reference kind | Declared at | Checked at | Governed by |
|---|---|---|---|---|
| 1 | JWT trusted issuer | `identity/jwt` `config.trusted_issuers[].issuer` | scan (satisfied by `trusted.issuers`); resolve time | `trusted.issuers`; `trusted.endpoints` only for what is fetched from it (#2, #3) |
| 2 | JWKS URL | `trusted_issuers[].decoding_key: {kind: jwks_url, url}` | scan; choke point | `trusted.endpoints` |
| 3 | OIDC discovery document | `decoding_key: {kind: oidc_discovery}` (+ `discovery_url`) | scan; choke point | `trusted.endpoints` |
| 4 | Discovered `jwks_uri` | runtime-resolved from the discovery document | choke point | `trusted.endpoints` |
| 5 | PEM key file | `trusted_issuers[].decoding_key: {kind: pem_file, path}` | structural; choke point | `trusted.files` |
| 6 | Inline decoding keys | `trusted_issuers[].decoding_key: {kind: pem \| jwk}` | structural | permitted: public verification keys only, parsed at load (a JWK with `d`/`k`/`p` or any private member refused, a PEM must parse as a `SubjectPublicKeyInfo`); `{kind: secret}` (symmetric) refused (D4) |
| 7 | API-key validation service | `identity/api-key` `provider: {kind: http, url}` | scan; choke point | `trusted.endpoints` |
| 8 | API-key file directory | `identity/api-key` `provider: {kind: file, path}` | structural; choke point | `trusted.files` |
| 9 | Basic directory file | `identity/basic` `provider: {kind: user_file \| htpasswd, path}` | structural; choke point | `trusted.files` |
| 10 | Basic HTTP verification service | `identity/basic` `provider: {kind: http, url}` | scan; choke point | `trusted.endpoints` |
| 11 | Basic service-auth secret | `identity/basic` `provider: {kind: http, service_auth: {secret}}` | structural | `secrets.allowed` (+ its `read_secret:` grant) |
| 12 | Token-exchange / client-credentials endpoint | `delegator/oauth` `config.token_endpoint` | scan; choke point | `trusted.endpoints` |
| 13 | OAuth-family client credential | `client_secret: <values-name>` (NEW, #366) on `delegator/oauth` | structural | `secrets.allowed` (a values name); the direct form `client_secret_source: {kind: env_var \| file \| literal}` is a load error in tenant-bound documents (D4) |
| 14 | CIBA backchannel + token endpoints | `elicitation/ciba` `backchannel_endpoint`, `token_endpoint` | scan; choke point | `trusted.endpoints` |
| 15 | CIBA client credential | `elicitation/ciba` `client_secret: <values-name>` (NEW, #366) | structural | as #13 |
| 16 | CIBA correlation store | `elicitation/ciba` `store: {kind: valkey, connection: session_store}` (shared) or standalone `endpoint` + `password` + `key_prefix` | structural; choke point | `trusted.endpoints`; password as the session store (#30); the prefix is the canonical `ciba:{tenant.id}:v1`, never the default `ciba:v1`; any other explicit value is a load error (Load time, Valkey key prefixes) |
| 17 | Introspection issuer | `oauth/introspection` `config.issuer` | scan (satisfied by `trusted.issuers`); resolve time | `trusted.issuers` |
| 18 | Introspection endpoint | `oauth/introspection` `introspection_endpoint` | scan; choke point | `trusted.endpoints` |
| 19 | Introspection client credential | `oauth/introspection` `client_secret: <values-name>` (NEW, #366) | structural | as #13 |
| 20 | Kubernetes TokenReview API server | `identity/kubernetes-token-review` `config.api_server.url` + `config.api_server.reviewer_token` (`{kind: env, name}` \| `{kind: file, path}`) | scan; structural; choke point | `trusted.endpoints`; env name → `secrets.allowed`, path → `trusted.files` |
| 21 | In-process PDP policy (inline) | `global.pdp[]` `kind: cel` (block accepts only `kind`/`on_error`: policy lives in route-step expressions); `cedar-direct` `policy_text`/`schema_text`; `opa` inline `modules:`/`data:` | none (no external reference; row for totality) | none |
| 22 | In-process PDP policy files (cedar-direct) | `global.pdp[]` `kind: cedar-direct` `policy_file` / `schema_file` | structural; choke point | `trusted.files` |
| 23 | In-process PDP modules/data (opa) | `global.pdp[]` `kind: opa` `module_files[]` / `data_files[]` | structural; choke point | `trusted.files` |
| 24 | Remote PDP (kubernetes-sar) | `global.pdp[]` `kind: kubernetes-sar` `api_server.url` + `api_server.reviewer_token` | scan; structural; choke point (the checked engine transport: the PDP calls `PdpHostServices.http` directly, not `HostServices`) | as #20 |
| 25 | Remote PDP (host-wired dialects: `authzen`, `nemo`) | host-registered resolver; endpoints live in host code | choke point (the checked engine transport) | governed when the resolver uses the transport the engine hands to PDP factories (Runtime); a resolver that brings its own transport is host policy (honesty row) |
| 26 | Quota service endpoint | `plugins[]` `kind: quota` `config.endpoint` (`experimental-quota` feature; governed when present) | scan; choke point | `trusted.endpoints` |
| 27 | Metadata PIP endpoint | `metadata/http` `config.request.url` (+ `path_segments`/`query` templates) | scan; choke point (rendered path, the matching rules' normal form) | `trusted.endpoints` |
| 28 | Metadata PIP auth secret | `metadata/http` `config.auth: {kind: shared_secret, secret}` | structural | `secrets.allowed` |
| 29 | Static attribute files | `global.attribute_files[]` | structural; choke point | `trusted.files` |
| 30 | Session store | `global.session_store: {kind: valkey, endpoint, tls, username, password, key_prefix}` | structural; choke point | `trusted.endpoints` (authority or URL form; credentials in a URL endpoint's userinfo are inline → refused, D4); `password: {env: NAME}` → `secrets.allowed`, `{file: PATH}` → `trusted.files`, bare string refused (D4); the prefix is the canonical `taint:{tenant.id}:v1`, never the default `taint:v1`; any other explicit value is a load error (Load time, Valkey key prefixes) |
| 31 | Vault secret provider | `secrets.providers.<n>: {kind: vault, address}` | scan; choke point | `trusted.endpoints` |
| 32 | Vault provider dev literal | `secrets.providers.<n>` auth `secret_id: {literal: …}` (+ `allow_insecure_literal`) | load error (refused) | D4: no override |
| 33 | File secret provider `base_dir` | `secrets.providers.<n>: {kind: file, base_dir}` | structural; choke point | `trusted.files` |
| 34 | Secrets values (the reachable set) | `secrets.values.<name>` | structural | `secrets.allowed`: declared ⊆ allowed |
| 35 | Content-provenance key | `engine_settings.content_provenance_key` (name of a `secrets.values` entry; required when `capture_content_provenance` is on) | structural | `secrets.allowed`: MUST hold, transitively via #34; the `plain` sentinel selects unkeyed SHA-256, names nothing, and is exempt (the engine itself refuses a values entry spelled `plain`, so the sentinel cannot shadow a name) |
| 36 | Effect log | `engine_settings.effect_log_path` (a declared *write* path) | structural; choke point (re-checked at open/create) | `trusted.files` |
| 37 | Plugin secret grant | `plugins[].capabilities: [read_secret:<name>]` | structural | `secrets.allowed` |
| 38 | Secret assertion source | `assertions.*.headers[].from: secret.<name>` | structural | `secrets.allowed` |
| 39 | Vault delegation address | `delegator/vault` `config.vault_addr` | scan; choke point | `trusted.endpoints` |
| 40 | Vault delegation AppRole credentials | `delegator/vault` `role_id: / secret_id: <values-name>` (NEW, #366) | structural | `secrets.allowed`; the direct `role_id_source`/`secret_id_source` forms are load errors in tenant-bound documents (D4) |
| 41 | `perform_http` on host-registered plugins | capability in `plugins[].capabilities`; targets live in plugin code | choke point | governed at the checked engine transport: every call's full URL is checked against `trusted.endpoints` before the fetch (Runtime), covering plugins whose targets never appear in config, including initialization-time calls; plugins that bring their own transport or touch the filesystem directly remain host policy |
| 42 | Delegation targets | `delegate(name, target:)` / `restrict`: steps that name a host-router backend by label; the destination is resolved host-side and the label is also a cache key | none (the destination is host-resolved) | honesty row: the label is document-visible, the address is not |
| 43 | TLS client certificates | not document-representable: `ca_bundle`, `client_cert` and `client_key` are refused at load by design, because TLS trust roots and client certificates belong to the host transport | none (not document-representable) | honesty row: the refusal *is* the control |
| 44 | Vault provider Kubernetes-auth token | `secrets.providers.<n>` `auth: {method: kubernetes, token_path}` (defaults to the projected service-account path) | structural; choke point (re-read at login) | `trusted.files`, checked at the effective value with the default resolved (load time); the bootstrap carve-out (D4) |
| 45 | Vault provider AppRole `secret_id` | `secrets.providers.<n>` `auth: {method: approle, secret_id: {env: NAME} \| {file: PATH}}` | structural; choke point | env name → `secrets.allowed`, file path → `trusted.files`, `{literal}` refused; the bootstrap carve-out (D4) |
| 46 | Metadata PIP OAuth token endpoint | `metadata/http` `config.auth: {kind: oauth2_client_credentials, token_endpoint}` | scan; choke point | `trusted.endpoints` |
| 47 | Metadata PIP OAuth client secret | `metadata/http` `config.auth.client_secret` (a `secrets.values` name, with its `read_secret:` grant) | structural | `secrets.allowed` |

On the honesty rows: #25 and #41 are **upgraded, not exempt**. Every outbound
HTTP call made with the transport the engine hands out carries its full URL
past a seam the engine owns (the checked transport, Runtime), so
host-registered resolvers and custom plugins are governed regardless of what
their config declares. The honesty narrows to code that brings its own
transport or touches the filesystem directly, which is host policy by
construction: layer 4's code discipline keeps the builtins on the engine's
seams, and a host-granted bypass is outside the engine's sight. #42 remains
the epic's "dynamic delegation targets" case: PPE sees the label, the host
router owns the address, so the requirement that the intended provider
receives the correct authorization for the calling tenant is evidenced at the
host router, not in PPE, and the isolation evidence (#370) must know where to
look. #43 closes the inventory against the issue's "client certificates"
bullet: PPE refuses them in plugin config precisely because they are
host-transport material, so nothing a tenant document can spell reaches them.

## Semantics

### Load time

When a `tenant:` section is present, the document is **tenant-bound** and
the load MUST fail, naming the offending reference, its value, where it is
declared, and the allowlist field that rejected it, in the same style as
PPE's existing errors. Illustrative shapes, final wording is the
validator's:

```text
tenant boundary violation: issuer `https://evil.example.com` (plugin `jwt-user`,
trusted_issuers[1]) is not within `tenant.trusted.issuers`
tenant boundary violation: secret `other-tenant-key` (secrets.values) is not within
`tenant.secrets.allowed`
tenant boundary violation: file `/etc/other-tenant/keys.yaml` (plugin `maas-keys`,
provider.path) is not within `tenant.trusted.files`
```

**The effective config.** Every load-time check below runs over the
config each plugin instance will actually be built from, not only the
plugin's own `config:`. The engine builds a separate instance for an
`authentication:`, `revocation:` or `rate_limits:` step that carries its
own `config:` (merged key by key over the plugin's config, at `global`,
`global.defaults`, group and route level), and for a `plugins:` override
whose `config` replaces the plugin's. A step can therefore set
`introspection_endpoint`, `provider.path` or `client_secret_source` that
the plugin entry never mentions. The walk covers each such merged
config before the instance is built (proposal decision). The engine
already computes these merges in `ppe-core`, so the walk needs no
builtin type knowledge to find them.

**The admission scan.** At load, walk the effective plugin configs,
`secrets.providers`, `global.session_store` and `global.pdp` (not APL
expressions) and fail the load on any `http(s)://` or `redis(s)://`
string that none of three lists accepts:

- `trusted.endpoints`, by the URL matching rules. This is the only list
  that grants egress at the choke point.
- `trusted.issuers`, by exact string. An issuer is a name; it needs a
  `trusted.endpoints` entry only for what is fetched from it (discovery,
  JWKS).
- `trusted.identifiers`, by exact string: URL-shaped values that are
  never fetched, such as an audience (`https://kubernetes.default.svc`)
  or an Auth0 namespaced claim path in a `claim_map`
  (`https://my-app/roles`).

The scan is deliberately **over-approximated**: it does not know which
fields are fetched, so it flags every URL-shaped string. Separating the
non-fetch lists keeps that over-approximation from widening egress
(proposal decision): satisfying the scan with an identifier or issuer
grants no fetch, and an identifier that is in fact fetched is still
refused at the choke point. The scan does not decide issuer trust;
that is the resolve-time check (D5) and the structural check on
issuer-bearing fields. What the scan adds is surfacing latent references
the choke points would only see at first use (the trade is stated under
Runtime).

The same walk refuses the per-plugin direct secret sources by key name,
anywhere in an effective plugin config: `client_secret_source`,
`role_id_source` and `secret_id_source` are load errors in tenant-bound
documents (D4). A key-name refusal needs no type knowledge, so a step
override cannot reintroduce a direct source.

**Validate before construct; a rejected reference is never read.** The
scan and the structural checks are config walks: they complete before any
plugin constructor or session-store build runs, so a rejected reference
is never fetched, read or resolved. The OAuth constructors read client
secrets and PEM construction reads files, which is exactly why the
ordering is the invariant. The validation plan carries the negative test:
a fixture whose OAuth client secret resolves through a file provider with
an out-of-boundary `base_dir` fails the load with the file never opened,
asserted via a marker file or a counting provider.

**Where per-kind knowledge lives.** The scan and the key-name refusal
are generic. The structural checks are not all generic: knowing that
`provider.path` is a file, or that the Vault provider's `token_path`
defaults to the projected service-account path, takes knowledge of each
kind's config, and `ppe-core` cannot know builtin config types. The
proposal splits the checks by owner (proposal decision):

- **Engine-owned fields** are checked in `ppe-core` from types it
  already has: `secrets.values` and providers, `global.session_store`,
  `global.attribute_files`, `engine_settings.effect_log_path`, capability
  grants and assertion sources.
- **Builtin kinds** check their own path-bearing fields and defaulted
  references against the boundary in builtins-side validation that the
  factory runs on the effective config before construction. #366 picks
  the Rust shape (a factory method given the parsed config and the
  boundary, or the existing typed parse returning the references it
  saw).
- **Host plugins** may implement the same validation; they are not
  required to.

This is not the withdrawn `references()` contract, because no load-time
check is the boundary's last line. Every file read goes through the
engine file service and every fetch through the checked transport
(Runtime), including reads that happen during construction, and those
are authoritative. A builtin validator that misses a field, or a host
plugin with none, makes the failure surface at the choke point instead
of at load; it does not open a bypass.

**Defaults are references.** A reference field with a default is checked
at its **effective** value, not only when explicitly written. The
load-bearing example is the Vault provider's Kubernetes-auth `token_path`,
which defaults to the projected service-account path; a document relying
on the default is checked against that path (row #44). For builtin kinds
the check runs in the builtins-side validation above; the file service
refuses the read whatever the load saw.

**Structural checks.** `secrets.values` ⊆ `secrets.allowed`, with
env-provider `ref`s governed and declared collisions load errors (D4);
file-prefix containment per the matching rules; the Valkey stores
(endpoint, password form, and the key prefix below); the decoding-key
rules (inline public verification keys parsed to public fields only;
symmetric and private material refused, D4); claim coverage and claim
visibility when `identity_binding` is present, and the ceiling rules when
a `groups:` declaration is set (D3, D5); profile attestation (D6).

**Valkey key prefixes.** A tenant-bound engine derives the key prefix of
every Valkey-backed store the document configures from the tenant id.
The session store uses `taint:{tenant.id}:v1` and the CIBA correlation
store uses `ciba:{tenant.id}:v1` (to which it appends `{plugin}:`, as
today). The `:` delimiter is unambiguous because the tenant-id charset
(the RFC 1123 subdomain, D9) excludes it: tenants `a` and `b` get
`taint:a:v1` and `taint:b:v1`, distinct by construction, with no
substring-containment reading. When `key_prefix` is unset, a
tenant-bound engine uses the canonical form, never the unbound default
(`taint:v1`, `ciba:v1`). An explicit `key_prefix` MUST equal the
canonical form, so operators can assert and predict the keys but not
choose them; any other value, the unbound defaults spelled out included,
is a load error. This matters for CIBA in particular because its store drops
the inherited session-store prefix even when it shares that connection.
A Valkey-backed store added to PPE later takes the same rule in the same
change. Stores the host builds itself, such as the DPoP replay guard
(constructed with a host-owned pool and prefix), are outside the document
and fall under the D8 host requirement. Unbound engines are unchanged:
configured prefix or default. Cross-tenant key collision on a shared
Valkey becomes unrepresentable for document-configured stores rather than
deployment-disciplined.

Gateway-vs-gateway collision *within* one tenant is deliberately not
prevented: same tenant, same key space, and shared session state across
a tenant's gateways may be wanted. The store's own access rules remain
the store's layer. A compromised gateway reading another tenant's prefix
directly is store-ACL territory, and shared-store-with-prefixes vs
separate stores is the control plane's deployment decision (the
control-plane agreement carries the note).

**Reload rules.** `PolicyEngine::reload_secrets` accepts secret
declarations without replacing policy, so a replacement `SecretsConfig`
presented to a tenant-bound engine MUST satisfy the loaded document's
`secrets.allowed` and `trusted.files`/`trusted.endpoints` constraints,
else the reload is refused. This names both secrets-reload entry points
(`reload_secrets` and `reload_secrets_with_key`), including the latter's
pre-`initialize()` window, where the replacement is resolved and validated
before any plugin initializes: the check applies from the moment a
tenant-bound document is loaded. The allowlist lives in the document, and
a secrets-only reload MUST NOT widen the boundary. A replacement
*document* presented to `load_config()` is bound by the same rules plus
one: **the engine's tenant is fixed at first load**. A replacement
that changes `tenant.id`, that drops the `tenant:` section of a bound
engine, or that adds one to an engine that started unbound, is refused;
bound stays bound to the same tenant, unbound stays unbound, and any
change requires a new engine, regardless of whether a pin or minimum
is set. This closes the authenticate-under-A-continue-under-B reload
window the same way the secrets rules close theirs: a secrets-only reload
cannot widen the boundary; a config reload cannot move it.

There is no operator-visible fail-open knob for the boundary. The only
relaxations are `identity_binding.on_absent` (default deny, issuer-scoped)
and the section's own absence. With no `tenant:` section, none of this
applies: the document loads exactly as today and the validator is inert.

### Runtime: the four-layer enforcement design

Enforcement is layered: two admission layers (load time) and two runtime
layers, each catching what the previous misses.

- **Layer 1, admission: the scan** (load time). Over-approximated by
  design; catches latent and never-exercised references at load,
  including endpoints no request ever exercises.
- **Layer 2, admission: the structural checks** (load time). Names,
  file prefixes, store shape, decoding keys, mapping rules; exact where
  the scan over-approximates.
- **Layer 3, runtime: the choke points.** The hot-path enforcement, each
  an engine-owned seam:
  - **The checked transport.** A tenant-bound engine wraps the
    transport once, where the host installs it (`set_http_transport`),
    and hands only the wrapped one to every consumer: the plugin
    services behind `HostServices::http_request` (including calls during
    `initialize`), the `PdpHostServices.http` transport PDP factories
    receive (the `kubernetes-sar` resolver calls it directly, not through
    `HostServices`), and any future raw-transport consumer. The wrapper
    checks each request's scheme, authority and path against
    `trusted.endpoints` (the matching rules and path normal form) before
    calling the inner transport (proposal decision). One wrapper at the
    slot covers every path that obtains the transport from the engine,
    so a new consumer cannot forget the check.
  - **Connections that do not use the engine transport.** The Valkey
    stores (plain TCP) check their endpoint at connect against
    `trusted.endpoints`. The Vault secret provider receives its transport
    when the host registers it (`secrets/vault/mod.rs`); a tenant-bound
    engine requires that transport to be the engine's checked one, and
    #367 decides whether the engine wraps it at registration or the host
    passes the engine's.
  - **The engine file service** for governed reads (re-verification
    below), reachable from the factory context so construction-time
    reads use it too.
  - **The values map** for secrets.
  - **Issuer-at-resolve**, next to the per-identity binding check (D5).

  The choke points are exact where the scan over-approximates and
  authoritative for the dynamic class: the discovered `jwks_uri` (#4),
  PIP path interpolation (#27), defaults the load could not see, and
  references only a step override spells. They also govern host-wired
  PDPs and custom plugins whose targets never appear in config (rows
  #25, #41): every call through the engine's transport is checked; code
  that brings its own transport or touches the filesystem directly
  remains host policy.
- **Layer 4: code discipline.** Clippy `disallowed_methods` keeps
  `std::fs` and `std::env::var` out of `crates/builtins` (15 files use
  them today), making the choke points the only path. CI-enforced;
  implementation in #366 and #367, the seam recorded here.

**The trade, stated.** Latent references surface in the scan (at load);
exercised ones at the choke point (at first use); the never-exercised
reference surfaces only in the scan, which is why the scan stays although
the choke points are the enforcement.

**Engine refusal, not plugin error.** A tenant-boundary violation is an
engine refusal: `on_error` never applies. `fail`, `ignore` and `disable`
govern plugin *failures*, not engine *refusals* of a plugin's request, so
the deny carries the `tenant.*` code regardless of plugin settings. The
same holds for nested plugin invocations: a `run(name)` step inside
another plugin's execution hits the same engine-level refusal. Tested
with direct and nested calls under `on_error: ignore`.

**Redirects.** A transport that follows redirects would let a contained
URL fetch from an uncontained one, and the checked transport cannot see
the hops. `HttpTransport` has a single `execute` method and declares
nothing about redirects, so no-redirect is a **host attestation**, not a
property PPE can check. A tenant-bound engine requires the host to make
that attestation when it installs the transport (the API is #367's, for
example an argument to `set_http_transport` or a marker trait), and
refuses an unattested transport. The bundled hyper transport does not
follow redirects and attests. A transport that wants to follow redirects
would instead have to surface each hop to the checked transport, which
V1 does not support.

**Read-time file re-verification, descriptor-bound.** The check and the
open are one operation, bound to the descriptor. The engine opens the
path beneath an allowed prefix (the `base_dir` mechanism: `openat2` with
`RESOLVE_BENEATH` on Linux, a component-by-component walk with symlink
checks elsewhere) and reads only from that descriptor, so a symlink
swapped after the open cannot redirect the read. The type check is part of
the beneath-open rule and comes before any open for I/O, because opening a
device (`/dev/watchdog`, a tape drive) or a FIFO can act or block on the
open itself, and a later `fstat` is too late. The engine first obtains a
descriptor that does no I/O on the target, an `O_PATH` handle on Linux, or
elsewhere `fstatat` with `AT_SYMLINK_NOFOLLOW` relative to the verified
parent directory handle, and checks that it is a regular file. Only then
does it open for reading (relative to the same handle, `O_NOFOLLOW`,
`O_NONBLOCK`, `O_NOCTTY`) and confirm with `fstat` that device and inode
match what it checked; a mismatch is a refusal. A regular file whose link
count is above one is refused too, for reads and writes alike: a hard link
inside an allowed directory can name an inode outside `trusted.files`, and
the path, descriptor and inode checks all pass for it. FIFOs, devices and
sockets are refused without being opened for I/O. The
mechanism belongs to runtime enforcement (#367); the requirement here is
the binding, with no check-then-open window. This covers the Vault login
re-reads, any provider without its own `base_dir` discipline, and mounts
arriving after load: what matters is where the opened descriptor
actually lives. Output files, `effect_log_path` and the other declared
writes (#36), are checked at load as declared paths (they need not exist
yet). At create or open, **containment holds before any create or
truncate side effect**: a write open fires its `create`/`truncate` at
open time, and the effect-log compaction is the in-tree case, opening
its recovery temp with `create+truncate`. So the write open is performed
relative to an allowed directory descriptor (or component-wise with
symlink refusal), and a file is only ever created or truncated at a path
already verified inside the boundary. The same holds for the rename that
ends a compaction: today it re-resolves both path strings
(`std::fs::rename` in `effect.rs`), so a parent component swapped after
the temp open could make it replace a file outside the boundary. A
tenant-bound engine renames with `renameat` (or `renameat2`) relative to
the directory handle it opened the temp file under, for both source and
destination, and syncs that same handle. Where no descriptor-relative
rename exists (Windows), a tenant-bound engine does not compact: the log
keeps growing and the load raises an alarm saying so (proposal
decision). The regression tests: swap a path component, before the temp
open and before the rename, and verify that no outside file is created,
truncated or replaced; and hard-link an outside file into an allowed
directory, and verify that reading or writing it is refused.

**The PIP's rendered paths.** The choke-point check applies the path
normal form to the rendered path, and an interpolated segment value that
contains `/` or `\`, a `.`/`..` segment, or any percent-encoding that
decodes to any of those, is refused before the fetch, because an interpolated
value is one segment, not a path.

**Delegation targets.** `delegate(name, target:)` names a symbolic
backend label; the destination is resolved by the host router and is
document-visible only as the label. This is honesty row #42, the one surface no
layer sees (the router, not PPE, makes the call).

The contract: a runtime-resolved reference that falls outside the
boundary MUST be refused (deny, not silently follow), with a violation
code in a `tenant.*` namespace distinct from policy denies; the exact
code is the runtime issue's. Whether an out-of-boundary JWKS refresh
leaves held keys verifying mirrors the existing egress precedent (tokens
that verify against the keys already held keep passing); the runtime
issue decides, and this proposal fixes only that the fetch itself is
refused. Hot-path cost in 3.7: the choke-point checks (one containment
comparison per outbound call, one path re-resolution per governed read),
plus the bag-key write; the admission layers are load-time.

### The tenant in the attribute bag

A typed tenant extension (one field in v1: the designated tenant id) is
bridged into the bag as `tenant.id`, following the fourteen-slot pattern:
**engine-written only** (no plugin write capability exists for it, so no
plugin and no client input can establish tenant identity), and
**immutable**. Access is unrestricted like `meta.*`: tenant attribution is
what every downstream filter should see, and it carries no credential. When
the document is not tenant-bound, the slot is absent and no `tenant.*` keys
exist; the implementation adds the key to the checked key catalog in the
same change.

The asserted claim value remains visible as `claim.<name>` per the
existing claims surface; no new key duplicates it. `tenant.id` is the
authoritative designated tenant; `claim.<name>` is what the identity
asserted; with binding enabled and the request allowed, they agree. v1
carries exactly one `tenant.*` key: attribution downstream (metering,
quotas, logs, traces, metrics) needs the canonical id and nothing else, and
a binding-state or issuer key would duplicate what `claim.iss` and the deny
already say.

### The wire

`tenant.id` becomes a legal `assertions:` source in both directions
(`from: tenant.id`), engine-originated like `secret.<name>`, so the request
direction's trust model holds unchanged. Client-supplied
tenant-attribution headers MUST NOT survive under a name the gateway
asserts: every header an entry targets is removed from the corresponding
wire map before injection, whether or not the source resolved, so absence
never leaves a wire value in place. Legacy spellings no entry targets are
removed by operator `strip:` entries, which union across levels; omission
at a subordinate level cannot narrow them, but an explicit
`replace_inherited: true` can: it reaches operator-authored `headers:`
and `strip:` content, and nothing else. That is why asserting `tenant.id`
onto the attribution header, not strip alone, is the primary protection:
the unconditional removal behind an entry's target is outside every flag.
For tenant-bound documents the strip layer is pinned: **a level that sets
`replace_inherited: true` must keep every inherited `strip:` entry in
force**: the effective strip set at each level MUST be a superset of what
it inherited, and a narrowing is a load error naming the level and the
dropped entries. A route that legitimately rewrites its inherited headers
re-declares the strips it would otherwise drop.

A tenant-bound document SHOULD assert `tenant.id` onto its upstream
attribution header and SHOULD strip other tenant-attribution spellings;
whether to alarm at load for documents that do neither is the binding
issue's call.

## Identity binding

Enforcement is [identity binding (#368)][issue-368]'s; this section fixes
the reserved shape and the v1 semantics. The binding is opt-in: an absent
`identity_binding` enforces nothing.

<!-- validate: fragment -->
```yaml
tenant:
  id: team-alpha
  identity_binding:        # absent = no binding enforced (opt-in)
    claim: tenant_id       # REQUIRED when identity_binding is present
    on_absent: deny        # deny (default) | allow
    issuers:               # per-issuer overrides (one entry per issuer)
      - issuer: https://sso.example.com/realms/partners
        claim: org_id
        on_absent: deny
```

- `claim` MUST be explicit (no default claim name), following PPE's
  precedent for security-critical validation inputs (the engine refuses to
  load without an audience decision). A silent default is how a typo'd
  claim name quietly matches nothing. `issuers[]` overrides it per trusted
  issuer, so one issuer may use `org_id` while another uses `tenant_id`;
  two entries naming the same issuer are a load error, not last-one-wins.
  The claim source is **per role**: `claim.<name>` for user identities,
  `client.claim.<name>` for client identities. The same per-issuer
  override table applies to both, since both namespaces come from the
  same issuer's tokens.
- **Per-identity checking.** The binding check runs on each verified
  identity at resolution time, before that identity participates in the
  merged subject: a user token from tenant A and a client credential from
  tenant B are each checked independently, and either failing denies.
  This also fixes the `raw_claims` mutability concern: the check reads
  the identity's claims when that identity is verified, not from a record
  a later resolver can replace.
- **Coverage: which sources the load walks.** When `identity_binding` is
  present, the load MUST walk every plugin instance participating in
  identity resolution, keyed on the **identity hooks**, not the
  `authentication:` chain, so `dispatch: hooks` (which has no
  `authentication:`) is covered the same way: any plugin registering on
  `identity.resolve` is an identity source for the walk. Exhaustively:
  `identity/jwt` (every `trusted_issuers[].issuer`);
  `oauth/introspection` when used as an identity resolver (it is one
  under `authentication:`, and its `issuer` counts); `identity/api-key`
  and `identity/basic` (directory sources); and
  `identity/kubernetes-token-review` (also a directory source: the
  TokenReview `status.user` record mapped by `record_map`, with no issuer
  of its own). Issuer-named sources MUST have each of their issuers
  covered by a claim (the top-level `claim` or that issuer's `issuers[]`
  override), else the load fails: an unconfigured issuer would silently
  skip the check, a fail-open hole. Directory sources read the top-level
  `claim` from their mapped record fields; `identity/kubernetes-token-review`
  with the default `on_absent: deny` therefore denies every
  service-account identity that carries no mapped claim, a documented
  consequence, not a surprise. Per-source overrides for directories are
  an open question.
- **Fail-closed on uncheckable sources.** When the binding (or a ceiling)
  is enabled, an identity source the engine cannot check (a custom
  plugin that does not expose its claims to the check surface, or a
  workload identity with no mappable claim) is a **load error** unless
  the document maps a checkable claim for it. Workload identity sources
  under binding therefore need a mapped tenant claim or they do not load;
  a documented consequence, not a surprise.
- **Claim visibility.** The binding reads the *mapped* claims bag (the
  same surface policy addresses as `claim.<name>`), never the raw token,
  so policy and binding see one identity surface. It follows that the
  document's mapping must keep the bound claim reachable: a
  `claims: {include:}` / `{exclude:}`, a preset, or a `record_map` that
  leaves the bound claim out of a source's claims bag is a **load error**
  naming the plugin and the claim. Without this check a mis-mapping still
  fails closed (every identity from that source denies on the absent
  claim), but indistinguishably from enforcement working, which is a
  support trap, not a signal.
- **Present but mismatched → deny. Always. No knob.** A token minted by a
  trusted issuer but asserting a different tenant is rejected; that is the
  defence this layer exists to provide.
- **Absent → deny by default.** `on_absent: allow` (top level or per
  issuer) is the explicit, scoped relaxation for issuers whose tokens carry
  no tenant claim: a trusted issuer dedicated to a single tenant, where
  issuer-trust already settles the binding. It is not fail-open in the
  dangerous direction: identities that *do* carry the claim are still
  matched, and mismatch still denies.
- **Absent means absent.** "Absent" is the mapped claim key not being
  present on the identity. A claim that is present but is not a JSON
  string (`null`, an array, an object, a number, a boolean) is a
  **mismatch**: it denies, and no `on_absent` relaxation applies (the
  relaxation exists for issuers that do not mint the claim, not for
  issuers that mint it with the wrong shape). The check reads the typed
  value before any string conversion (not `claim_str()`'s coercion,
  which would vanish `null` into absence and stringify a number), on the
  mapped record, per role.
- **`on_absent: allow` is issuer-scoped in v1.** The relaxation exists for
  the issuer case above, so it applies to issuer-named sources only.
  Directory-sourced identities (API-key, basic, kubernetes-token-review)
  always deny on an absent claim in v1: a directory record either carries
  the tenant field or it does not, and binding claim-less directory
  identities by trust alone is a wider relaxation than the fallback names.
  The load SHOULD warn when a top-level `on_absent: allow` coexists with
  directory-sourced authentication steps, saying the directories still
  deny.

### Answers to the questions on #317

The maintainer comment on [issue 317][issue-317] asks four questions;
each is answered by a part of this proposal.

- *Per-issuer claim mapping*: yes, `tenant.identity_binding.issuers[]`
  overrides the default claim per trusted issuer, and every issuer-named
  source must be covered or the load fails.
- *Canonical ID downstream*: the bag carries `tenant.id` whenever a
  `tenant:` section is present, binding or not: one canonical value for
  metering, quotas, and downstream filters, and a legal assertions source
  for the upstream attribution header.
- *Translation in the first version*: exact match is enough; v1 checks
  the verified claim value against `tenant.id` by exact match, and a
  translation table (another trust root; a wrong row silently re-binds
  tenants) remains an open question, not a v1 knob.
- *One tenant per gateway*: it is the deployment model for 3.7, not a
  requirement for isolation of the declared surface: declared-surface
  enforcement is what PPE provides regardless, one tenant per gateway is
  what makes the non-declared surface safe, and the `tenants:` map
  evolution keeps the shared-gateway path open; see [the honesty limit
  and phasing](#the-37-honesty-limit-and-phasing).

## Control-plane agreement

3.7 has no `Tenant` resource: the operator writes the tenant-bound
document directly. A later control plane that adds one would lower it
into the same document. The mapping below follows the AI Gateway
control-plane API draft, which is not public, so its field names are
illustrative; the PPE side of each row is what this proposal fixes.

| `Tenant` CRD | PPE document | Notes |
|---|---|---|
| the canonical tenant id | `tenant.id` | also the `tenant.id` bag key and the engine accessor; cluster-scoped Tenants: `metadata.name`; namespaced Tenants: an estate-unique form (see the canonical-id note below) |
| `spec.identity.issuers[].oidc.issuerURL` | `tenant.trusted.issuers` entry **and** the generated `identity/jwt` `trusted_issuers[].issuer` | boundary and operational declaration lowered from one source |
| `spec.identity.issuers[].oidc.audiences` | generated `trusted_issuers[].audiences` | operational; not a boundary concern |
| `spec.isolation.namespace` | no direct lowering | realised by deployment topology (one gateway per tenant); PPE is host-agnostic and knows no namespaces |
| `spec.authorizedCredentials[].secretRef.name` | a `secrets.values` entry of that name **and** a `tenant.secrets.allowed` entry | Tenant-Admin-authored: the controller lowers it into this tenant's `secrets.allowed` only, so the self-widening D7 allows cannot cross tenants; declared ⊆ allowed is the lowering invariant |
| `spec.revocation.store` (a store kind + `failClosed`) | the future Valkey-backed revocation checker ([#205][issue-205]); its store endpoint is governed by `trusted.endpoints` like any other reference | 3.7's lowering target is the store-backed checker, not introspection, because the CRD field carries a store, not an issuer or endpoint; introspection-based revocation stays a separate PPE-side choice, governed like any other reference (rows #17/#18/#19) |
| `governance.authentication` (AI Gateway level) | `authentication:` steps in the document | every issuer used must be within `tenant.trusted.issuers` |

The allowlist contract is what makes the lowering checkable: the CRD's
trusted sets lower to allowlist entries while the controller generates the
operational plugin configs, and a mis-generated lowering that points an
operational config outside the allowlist fails the load rather than
silently widening the boundary. `proxyRef` escape-hatch deployments hand
the document to an operator; the boundary travels with that document
unchanged, by the facade rule that an escape replaces, never layers.

**The canonical id and the Tenant CRD's scoping.** The control-plane
draft does not pin whether `Tenant` is cluster- or namespace-scoped.
Its example is namespaced (a management namespace, with the isolation
namespace a separate field), and `authorizedCredentials[].secretRef`
referencing namespaced secrets pulls the same way. So the lowering keys
on the canonical tenant id rather than the object's `metadata.name`: for
cluster-scoped Tenants the name is the canonical id; for namespaced
Tenants the controller must lower a form unique within the operator's
estate, either the qualified `name.namespace` (admitted by the subdomain
charset, D9) or an explicit canonical-id field on the CRD. Homonymous
namespaced tenants lowering their bare names would collide twice:
`tenant.id` is the canonical metering and attribution key, so the two
tenants' usage streams merge; and under an issuer shared by both (the
binding's load-bearing case), exact match against identical ids
false-accepts the cross-tenant replay the binding exists to stop. The
engine cannot detect the collision by construction (one document per
gateway sees only its own tenant), so estate uniqueness is a lowering
invariant this section carries, not an engine check. Where a binding runs
against a shared issuer, the canonical id must equal the claim values that
issuer mints (exact match, no translation in v1); there the issuer's
claim-value space is the real uniqueness authority, a further argument for
an explicit canonical-id field over derivation from object coordinates.
The same holds across clusters under AI Grid, whose scope is the estate,
not the cluster; the scoping question itself belongs to the control-plane
owners, and this row only has to hold under either outcome.

**Provenance, the pin, and the session store.** Where the control plane
is deployed it is the provenance layer (D7): the controller authors the
document *and* sets the expected-tenant pin at deployment, so the
engine's pin check (the wrong document on the wrong gateway, the
mis-generated lowering) is inherited for free. On the session store:
PPE owns the key prefixes (canonical, derived from the tenant id, load
time);
the store's own access rules remain the store's layer, and
shared-store-with-prefixes vs separate stores is this plane's deployment
decision. The controller predicts the canonical prefixes
`taint:<tenant-id>:v1` and `ciba:<tenant-id>:v1` alongside the store
endpoint, and the store's
ACLs are configured to match: PPE owns what the engine addresses; the
store owns access control.

## Backward compatibility and the trust anchor

- The `tenant:` section is optional. Existing documents keep loading
  byte-for-byte; with no section there are no `tenant.*` bag keys, the
  validator is inert, and the only new behaviour is opt-in via the
  host-side minimum source or the expected-tenant pin.
- When present, the document is tenant-bound and the load-time checks
  apply.
- Honest caveat, per D7: optionality means the boundary holds only as
  strongly as the config channel's authorship control.
  `tenant_source_minimum: embedded` and the expected-tenant pin are the
  opt-ins for hosts that need the binding mandatory; the general-purpose
  engine imposes neither.
- Adopting the section is not a hot reload. The engine's tenant is fixed
  at first load (Reload rules), so an engine that started unbound refuses
  a replacement document that adds `tenant:`. A deployment adopts it with
  a new engine, which for the Praxis host means a restart or a new
  engine instance.
- Before adoption, convert the plugin secrets that use direct sources
  (`client_secret_source`, `role_id_source`, `secret_id_source` with
  `kind: env_var | file | literal`) to `secrets.values` entries and the
  values-name forms (D4), and set every Valkey `key_prefix` to its
  canonical form or leave it unset. A missed conversion is a load error
  in a tenant-bound document, so it fails the load rather than leaving
  the document half-converted.

## The 3.7 honesty limit and phasing

The boundary's declared surface (the reference inventory) is enforced by
PPE regardless of deployment shape, and is the part that extends to shared
gateways. The non-declared per-process surface (D8) is what
one-tenant-per-gateway makes safe: per-process resources serve exactly one
tenant. Extending the boundary to those non-declared runtime resources
needs changes in core Praxis beyond PPE, and phase 1 does not make them.

The evolution, when the shared-gateway phase arrives (an explicit AI Grid
request), keeps today's shape as the degenerate case:

<!-- validate: fragment -->
```yaml
# 3.7 (this proposal): one tenant, bound by the document
tenant:
  id: team-alpha
  trusted: { ... }

# future shared gateway: the same section under a `tenants:` map; the host
# resolves the request's tenant (delivered like scope) and the boundary
# check keys by the resolved entry. `tenant.id` carries the resolved id;
# per-entry trusted sets are checked exactly as the singular one today.
tenants:
  team-alpha: { trusted: { ... } }
  team-beta:  { trusted: { ... } }
```

Phase 2 then needs core-Praxis work this configuration must not pretend to
cover: tenant-keyed caches and counters (every cache D8 lists), per-tenant or
tenant-blind connection pools, tenant-attributed log outputs (the
observability issue carries the log dimension). The metadata cache already
partitions by scope, which is the shape to generalise. The `tenants:` map
details (keyed by tenant id or by scope value, how the host delivers the
resolved tenant) are parked until the per-request isolation prerequisite
lands.

## Worked example

The fixture below is the artifact, not an illustration of one: its
path-bearing references are relative to the integration suite's working
directory (`fixtures/team-alpha/…` under `tests/integration`), resolved
the way PPE resolves them, and its `trusted.files` entries match,
so the boundary arithmetic is exercised, not gestured at. A deployment
lowers the same entries onto its own tree (e.g. `/etc/ppe/team-alpha`);
only the prefix differs, not the arithmetic. Every spelling not marked
NEW is loadable against today's PPE; where it lands and how it is loaded
is the [validation plan](#validation-plan).

<!-- validate: fragment -->
```yaml
# Worked example: a tenant-bound document for gateway team-alpha-gw.
# Paths are relative to tests/integration so the fixture loads cold (plan below); a
# deployment lowers the same entries onto its own tree (e.g. /etc/ppe/team-alpha);
# only the prefix differs, not the arithmetic.
engine_settings:
  dispatch: policy                   # the minimum source and the expected-tenant pin are
                                      # host-side (D7), never document keys: the test host
                                      # sets tenant_source_minimum: embedded

tenant:                           # NEW (issue #317): the boundary (D1-D4)
  id: team-alpha
  trusted:
    issuers:
      - https://sso.example.com/realms/agents   # string form: trusted, no ceiling
      - issuer: https://sso.example.com/realms/partners   # map form (D3)
        groups:                   # NEW (D3): the ceiling declaration
          claims: [groups]        #   where this issuer keeps its group values; the
                                  #   ceiling still checks every value on the group
                                  #   surfaces, whichever claim filled them (the
                                  #   standard mapper reads `teams` before `groups`)
          allow:                  #   exact role and group names it may assert
            - partner-support
            - partner-billing
    endpoints:
      - https://sso.example.com            # jwks / token / introspection endpoints
      - https://maas-api.example.com       # API-key validation service
      - https://vault.example.com:8200     # vault secret provider
      - https://metadata.example.com       # metadata PIP
      - valkey.internal:6379               # session store (authority form)
    files:
      - fixtures/team-alpha           # attribute files, directories, secret files
  secrets:
    allowed:                               # names however spelled (D4)
      - llmd_api_key                       #   a secrets.values name
      - account-api-token                  #   a secrets.values name
      - introspect_secret                  #   a secrets.values name (NEW form below)
      - idp_client_secret                  #   a secrets.values name (NEW form below)
      - PPE_INTROSPECT_SECRET              #   the env provider's ref (both names, D4)
      - PPE_TAINT_VALKEY_PASSWORD          #   the session store's env password name
  identity_binding:                        # NEW (D5): enforcement is 6.4's
    claim: tenant_id
    on_absent: deny
    issuers:
      - issuer: https://sso.example.com/realms/partners
        claim: org_id
        on_absent: deny                    # explicit, matching the default (D5)
  compliance:
    profiles: []                           # e.g. [fips] on a FIPS build (D6)

secrets:
  providers:
    local: { kind: file, base_dir: fixtures/team-alpha/secrets }   # base_dir ⊆ trusted.files (inventory #33)
    shell: { kind: env }                    # the env provider, for the values-name forms
    vault-prod:
      kind: vault
      address: https://vault.example.com:8200                      # address ⊆ trusted.endpoints
      auth:
        method: kubernetes                                     # bootstrap carve-out (D4): the
        role: ppe                                              # provider's own auth stays direct
        token_path: fixtures/team-alpha/sa-token          # NEW rule (load time): the default is the
                                                               # projected SA path, outside the
                                                               # allowed prefix, so the effective
                                                               # value is set explicitly; checked at
                                                               # the default-resolved value either way
  values:                                  # declared ⊆ secrets.allowed (D4)
    llmd_api_key: { provider: local, ref: llmd-api.key }
    account-api-token: { provider: vault-prod, ref: secret/team-alpha/account-api#token }
    introspect_secret: { provider: shell, ref: PPE_INTROSPECT_SECRET }   # NEW (D4): values-name
    idp_client_secret: { provider: local, ref: idp-client.secret }       # NEW (D4): values-name

plugins:
  - name: jwt-user
    kind: identity/jwt
    hooks: [identity.resolve]
    capabilities: [read_headers, perform_http]
    config:
      role: user
      credential: { kind: header, name: Authorization }
      claims:
        include: [iss, tenant_id, org_id]   # binding claims must stay visible (D5):
                                            # a mapping that drops one fails the load
      trusted_issuers:
        - issuer: https://sso.example.com/realms/agents
          audiences: [ppe-gateway]
          decoding_key: { kind: oidc_discovery }   # jwks_uri runtime-resolved: 6.3 re-checks
        - issuer: https://sso.example.com/realms/partners
          audiences: [ppe-gateway]
          decoding_key:
            kind: jwks_url
            url: https://sso.example.com/realms/partners/protocol/openid-connect/certs

  - name: maas-keys
    kind: identity/api-key
    hooks: [identity.resolve]
    capabilities: [perform_http]
    config:
      credential: { kind: header, name: X-API-Key }
      provider: { kind: http, url: "https://maas-api.example.com/internal/v1/api-keys/validate" }
      record_map:
        subject: { id: username }           # the record's tenant_id field lands in
                                            # the claims bag by default (claim.tenant_id)
                                            # as the binding's directory-sourced claim;
                                            # a record without it denies (on_absent: deny)

  - name: workday-oauth
    kind: delegator/oauth
    hooks: [token.delegate]
    capabilities: [perform_http, read_inbound_credentials, write_delegated_tokens]
    config:
      token_endpoint: https://sso.example.com/realms/agents/protocol/openid-connect/token
      client_id: ppe-gateway
      client_secret: idp_client_secret       # NEW (D4, #366): values-name form; the direct
                                              # client_secret_source forms are load errors in
                                              # tenant-bound documents; the secret is named,
                                              # resolved through the values map

  - name: kc-introspect
    kind: oauth/introspection
    hooks: [revocation.check]
    capabilities: [perform_http, read_inbound_credentials]
    config:
      issuer: https://sso.example.com/realms/agents
      introspection_endpoint: https://sso.example.com/realms/agents/protocol/openid-connect/token/introspect
      client_id: ppe-introspect
      client_secret: introspect_secret       # NEW (D4, #366): values-name form (the value is
                                              # env-backed: provider shell, ref PPE_INTROSPECT_SECRET,
                                              # both names in secrets.allowed per D4)
      cache_ttl_seconds: 10

  - name: account_status
    kind: metadata/http
    hooks: [metadata.fetch]
    mode: sequential
    on_error: fail
    capabilities: [perform_http, read_subject, read_secret:account-api-token]
                                          # read_subject: require_authenticated demands a
                                          # subject-exposing capability; read_secret:<name>
                                          # alone unlocks nothing (metadata_http config)
    config:
      require_authenticated: true
      request:
        method: GET
        url: https://metadata.example.com
        path_segments: [v1, accounts, "{meta.entity_name}"]
      response: { type: json }
      auth:
        kind: shared_secret
        scheme: bearer
        secret: account-api-token          # auth.secret ⊆ secrets.allowed

global:
  authentication: [jwt-user, maas-keys]
  revocation: [kc-introspect]
  pdp:
    - kind: cel                             # in-process PDP: inline policy (inventory #21)
  session_store:
    kind: valkey
    endpoint: valkey.internal:6379          # authority form ⊆ trusted.endpoints
    tls: true                               # TLS is mandatory off localhost; a rediss://
                                            # URL would force credentials into userinfo,
                                            # inline material D4 refuses, so bare endpoint
                                            # + tls + referenced password shows all three
                                            # rules at once
    username: ppe-taint                     # the tenant-isolated ACL shape (elicitation docs)
    password: { env: PPE_TAINT_VALKEY_PASSWORD }   # env name ⊆ secrets.allowed (D4)
    key_prefix: taint:team-alpha:v1         # NEW rule (load time): the canonical engine-derived
                                              # prefix, also used when unset; any other value
                                              # is a load error; the ':' delimiter is
                                              # unambiguous (the id charset excludes it), so a
                                              # shared Valkey's key spaces stay disjoint
                                              # across tenants by construction
  attribute_files:
    - fixtures/team-alpha/attributes/tenants.yaml   # ⊆ trusted.files
  assertions:
    request:
      headers:
        - name: x-auth-tenant-id
          from: tenant.id                   # NEW source (D5/D9): engine-originated
          on_missing: deny                  # tenant attribution is load-bearing
        - name: x-auth-user-id
          from: subject.id
          on_missing: deny
        - name: X-API-Key                   # provider credential, by name (D4)
          from: secret.llmd_api_key
      strip:
        - x-auth-*                          # unconditional removal backs the entries above
        - x-tenant-id                       # legacy client-controlled spellings
        - x-user-id
    response:
      strip:
        - x-auth-*                          # the upstream must not echo what we assert

routes:
  - http:
      path_prefix: /v1
    meta:
      scope: team-alpha-edge                # host grouping only, NOT read by the boundary (D2)
    authorization:
      pre_invocation:
        - "require(authenticated)"
        - "fetch(account_status)"
        - "require(metadata.account_status.active)"
        - "delegate(workday-oauth, target: workday-api, audience: workday-api)"
```

The fixture demonstrates both authentication paths for the binding (JWT
claims and the API-key record's mapped field), the ingress-protection
pattern (`from: tenant.id` onto `x-auth-tenant-id`, plus `strip:` for
legacy spellings), and every name- and path-shaped secret reference class
the allowlist governs.

## Security analysis

Properties of the design:

| Property | How it holds |
|---|---|
| allowlist contract | exists ⊄ permitted at load; every allowlist defaults empty and empty permits nothing; no "absent = unconstrained" spelling |
| fail-closed defaults | absent claim denies; mismatch (including a non-string claim) denies with no knob; a runtime reference outside the boundary is refused, not followed; a secrets-only reload cannot widen the boundary; the tenant is fixed for an engine's lifetime |
| layered enforcement | the admission scan over-approximates without granting egress (only `trusted.endpoints` does) and runs over every effective config, step overrides included; the structural checks are exact; the run-time choke points are authoritative for the dynamic class; code discipline keeps the builtins on the choke points; a violation is an engine refusal no `on_error` setting touches |
| engine-written bag key | no plugin write capability exists for `tenant.*`; client input cannot establish tenant identity; the id is never derived from `meta.scope` |
| document-level binding | the boundary is a property of the document, not a route attribute; scope cannot narrow, replace, or opt out of it |
| ingress auto-removal | every header an assertion entry targets is removed from the wire map before injection, whether or not the source resolved; the strip layer is pinned against narrowing |
| declaration-checkable controls | the group-ceiling declaration and the binding claim each carry load rules: a mapping that leaves a declared claim unmapped or raw-exposed, or drops the bound claim, fails the load instead of silently voiding the control |
| canonicalisation soundness | one grammar for entries and references, normalisation applied identically to both sides; no checker/transport differential: containment is decided on a parse that agrees with what the outbound request connects to; segment boundaries and the path normal form for prefixes; authority-form stores never matched by a URL entry's host |
| total inventory | 47 rows covering every reference kind, each naming its checking layer, with the not-checkable kinds named as honesty rows rather than omitted |

Residual limits, stated rather than papered over: the non-declared
per-process surface is outside this boundary and is what the
one-tenant-per-gateway deployment model covers (D8); within-Vault path
isolation remains Vault policy's job; an out-of-tenant Vault `ref` passes
both checks and is stopped by Vault policy at read time, which stops
startup, i.e. fail-closed at initialization, not rejection at admission;
the ceiling's declaration can name the wrong claims, the same trust level
as the ceiling list itself (D3); and the trust anchor is the config
channel's provenance, which `tenant_source_minimum` and the
expected-tenant pin raise the bar on but cannot close (D7).

## Alternatives considered

### Context extension only

Rejected. Tenant-ness carried purely as metadata buys no admission check
and no allowlist anchor; agentgateway runs this shape, and it is the
"don't" end of the field. The document needs a declared boundary for
load-time validation to exist at all.

### `global.tenant:`

Rejected. `global:` is the top of a four-level inheritance stack; nesting
the tenant there would let a route or group narrow, `replace_inherited`,
or opt out of the boundary the way it can every other `global:` key. A
frame is neither a default nor wiring.

### Re-declaring the trusted set in two places

Rejected. The operational declarations (`trusted_issuers:` on the plugin)
and a boundary copy would drift; LiteLLM's issuer list is documented as
routing configuration rather than an allowlist, with unmatched issuers
falling back to global settings, and re-declaration without checking is
worse than none. The allowlist contract instead gives the control plane a
clean lowering target whose failures are loud.

### Namespace or naming-convention secret ownership

Rejected. PPE is host-agnostic: it sees file, env, and vault references,
not Kubernetes objects. A naming convention is a soft boundary
enforceable only by discipline: Kong's decK `_workspace:` field and
LiteLLM's caller-controlled `user` field are the field's own evidence
that conventions drift. Referenced-only checking was also rejected: a
declared-but-unreferenced value is still reachable, so only declaration
checking makes the reachable set equal the allowlist.

### Issuer-value translation tables

Rejected for v1. Mapping issuer-specific claim values to the canonical id
is another trust root to own and audit, and a wrong row silently re-binds
tenants. Per-issuer claim *names* plus exact match is already ahead of
the field: LiteLLM resolves claims to pre-provisioned record IDs via
database lookups, agentgateway flattens claims with no per-issuer
mapping, and Kong 2.x allows a single OIDC issuer per gateway.
Translation stays an open question.

## Implementation breakdown under #316

| Sub-task | Issue | Owns |
|---|---|---|
| 6.2 admission-time boundary validation | [#366][issue-366] | the admission layers: the effective-config walk (step and `plugins:` overrides), the scan with its three lists, the structural checks for every inventory row naming them, the builtins-side validation shape, the D3–D6 MUSTs, ceiling and claim visibility, error shapes, the strip superset rule, and the values-name config forms |
| 6.3 runtime boundary enforcement | [#367][issue-367] | the run-time layers: the choke points (the checked transport at the engine's transport slot, the Valkey and Vault connections, the file service, the values map, issuer-at-resolve), the no-redirect attestation, read-time re-verification, the `tenant.*` violation code, and the code-discipline lint |
| 6.4 identity binding | [#368][issue-368] | binding enforcement and spoofed-header handling: per-identity checks at resolution, coverage-walk enforcement, the `tenant.id` assertions source, ingress protection |
| 6.5 tenant-enriched observability | [#369][issue-369] | canonical tenant attribution on logs, traces, metrics, audit |
| 6.6 isolation evidence | [#370][issue-370] | the test harness proving the boundary, including the negative fixtures (out-of-tenant file path fails the load; out-of-tenant Vault `ref` fails startup) |

The future-capability seam (6.7, [#371][issue-371]) keeps a documented,
stable place to read tenant facts without building the out-of-scope
capabilities on them.

## Validation plan

Two tiers, following the repository's existing conventions. When
implemented, the fixture lands at
`tests/integration/fixtures/tenant-boundary.yaml`, beside the ported demo
policies the reference host in `tests/utils` embeds, with its companion
tree `tests/integration/fixtures/team-alpha/` (the attribute file, the
client-secret file, the `sa-token` projected-token stand-in, the secrets
directory). One file, loaded, never transcribed. It cannot live in
`crates/ppe-core/tests/fixtures/`: `ppe-core` does not depend on
`builtins`, so a test there cannot construct `identity/jwt`,
`delegator/oauth`, `metadata/http`, the Valkey stores or the Vault
provider.

- **Cold load** (default test pass; no network, no `initialize()`): the
  integration suite loads the fixture through the reference host in this
  order: document parse; the effective-config walk (the admission scan
  and the structural checks, over every plugin's own config and every
  step and `plugins:` override); and only then plugin construction and
  the session-store build. The boundary checks finish before anything is
  constructed, as Load time requires. The tier includes the matching
  rules' negative cases: encoded-traversal references
  (`/api/%2e%2e/admin` and its double-encoded spelling
  `/api/%252e%252e/admin`), the path-parameter spelling
  `/api/..;x/admin`, and the repeated-separator spelling `/api//admin`
  all fail the load. The cold tier needs the path-bearing files present
  in-repo (the attribute file, the client-secret file, the `sa-token`
  stand-in); the test setting the two environment variables the fixture
  names (`PPE_TAINT_VALKEY_PASSWORD`, because the store password
  resolves during the config walk, and `PPE_INTROSPECT_SECRET`, the
  env-backed `introspect_secret` value's ref, read at `initialize()`);
  and the reference host registering the Vault provider behind the
  `secrets-vault` feature. Nothing else touches the network at load:
  JWKS and discovery fetches happen at plugin `initialize_with()` (an
  unreachable IdP still loads the plugin), the Valkey store connects
  lazily, and secret values are read at `initialize()`. Shape is checked
  at load without contacting a backend.

  The negative fixtures the cold tier carries, beyond the matching rules:
  - **never-read**: a variant whose OAuth client secret resolves through
    a file provider with an out-of-boundary `base_dir` fails the load
    with the file never opened, asserted via a marker file or a counting
    provider;
  - **step override**: a variant whose route `revocation:` step overrides
    `introspection_endpoint` with an out-of-boundary URL, and one whose
    step sets `client_secret_source`, each fail the load;
  - **group ceiling**: a token from the ceilinged issuer carrying an
    undeclared `teams: [platform-admin]` claim is denied;
  - **scan lists**: an audience listed in `trusted.identifiers` loads,
    and a fetch to that same URL is refused at the checked transport;
  - **key prefixes**: the same store endpoint under two tenants yields
    the canonical `taint:{id}:v1` and `ciba:{id}:v1` prefixes, and a
    differing explicit prefix is refused;
  - **output containment**: a swapped path component creates or
    truncates no file outside `trusted.files`.
- **Request path, scripted** (default test pass, scripted transport):
  **engine refusal vs `on_error`** (direct and nested plugin calls
  denied with the `tenant.*` code under `on_error: ignore`), and a
  `kubernetes-sar` PDP whose `api_server.url` is reached only through
  the checked transport.
- **Live-gated** (`#[ignore]` + env vars, the Valkey/Keycloak/Vault suite
  convention): `initialize()` and request-path exercises against real
  backends (`VALKEY_TEST_URL`, `PPE_KEYCLOAK_URL`, `VAULT_*`), including
  the out-of-boundary JWKS refusal, the negative fixtures for the epic's
  secret-isolation evidence (an out-of-tenant file path fails the load;
  an out-of-tenant Vault `ref` fails startup), and the two-tenant
  key-space disjointness check on one shared Valkey.

## Open questions

None blocks admission validation or runtime enforcement starting from the
reference inventory.

1. **Issuer-value translation** (rejected for v1 in D5): if issuers assert
   tenant-unstable values (renamed organisations, merged tenants), exact
   match forces re-issuance. A future `translation` table would be a new
   trust root (author, scope, audit); if added it should live under
   `identity_binding`, be per-issuer, and fail closed on an unmapped
   value.
2. **Directory-sourced per-source claim overrides**: the binding keys
   overrides by issuer; an API-key/basic directory needing its own claim
   name would want a per-plugin-instance override. Deferred until a real
   deployment asks. The same deferral carries v1's two directory-side
   simplifications: per-source `on_absent` relaxation (v1 directories
   always deny on an absent claim) and per-source group ceilings (v1
   directories have none, D3).
3. **Tenant-attribution header hygiene at load**: should the load alarm
   when a tenant-bound document neither asserts nor strips common
   tenant-attribution header names? A curated list would itself be a soft
   boundary; the tension is the point.
4. **`tenants:` map details** (D2): keyed by tenant id or by scope value;
   how the host delivers the resolved tenant. Parked until the
   per-request isolation prerequisite lands.
5. **Canonical-id values outside DNS shapes**: where a binding must equal
   a shared issuer's claim values, those values may not be DNS-shaped at
   all (for example `ns-a/team-alpha`, with a slash). The v1 charset is a
   rendering-safety rule (no whitespace or control characters, bounded
   length), expressed as the RFC 1123 subdomain shape; if a real
   deployment needs claim-shaped ids beyond it, revisit defining the
   charset directly by the rendering rule rather than by the DNS shape
   (D9).
6. **Engines per Praxis process**: does the Praxis host run more than one
   PPE engine per process today, for example one per listener? The D8
   host requirement (one tenant per process) needs a tracking issue in
   the proxy repository either way.
7. **The 3.7 framing** (D7): boundary or consistency check. Wording
   only; needs a maintainer decision.

## Verified repository foundations

The design rests on these current repository seams:

| Concern | Location |
|---|---|
| six-key document model, per-scope accept sets, "every key is known", `require_revocation` refusal precedent | `docs/content/reference/configuration.md`, `crates/ppe-core/src/config.rs` |
| values-map containment and the `base_dir` directory rule | `docs/content/reference/configuration.md`, `crates/ppe-core/src/secrets/backends.rs` |
| `RouteMeta.scope` host-defined grouping and scope fallback semantics | `crates/ppe-core/src/config.rs`, `crates/ppe-core/src/engine.rs` |
| assertion strip mechanics: per-entry target removal, strip union across levels, `replace_inherited` reach | `crates/ppe-core/src/assertions/config.rs`, `docs/content/reference/assertions.md` |
| standard claim-mapping presets (`roles` → `subject.roles`, `groups`/`teams` → `subject.teams`); introspection `record_map` defaulting to the standard map | `crates/builtins/src/plugins/identity_jwt/claim_map.rs`, `crates/builtins/src/plugins/oauth_introspection/config.rs` |
| Valkey password forms (inline / `{env}` / `{file}`; URL-endpoint credential rejection) | `crates/builtins/src/session/valkey/config.rs` |
| opa `module_files[]`/`data_files[]`, cedar-direct `policy_file`/`schema_file`, cel block's `kind`/`on_error`-only accept set | `crates/builtins/src/pdps/opa/resolver.rs`, `crates/builtins/src/pdps/cedar_direct/resolver.rs`, `crates/builtins/src/pdps/cel/resolver.rs` |
| validator/transport parser pair (`url::Url` vs `http::Uri`) and the no-redirect default transport | `crates/builtins/src/validation/https.rs`, `crates/ppe/src/http_hyper.rs` |
| the plugin HTTP seam (`HostServices::http_request`) and the PDP transport handed out separately (`PdpHostServices.http`, used directly by `kubernetes-sar`) | `crates/ppe-core/src/host.rs`, `crates/ppe-apl-runtime/src/pdp_factory.rs`, `crates/builtins/src/pdps/kubernetes_sar/factory.rs` |
| step-level `config:` merged key by key into a separate instance; `plugins:` overrides replacing `config` | `crates/ppe-core/src/engine.rs` (`merge_override_config`, `build_override_entries`), `docs/content/reference/configuration.md` |
| standard mapper's `teams`-before-`groups` fallback into `subject.teams` | `crates/builtins/src/plugins/identity_jwt/claim_map.rs` |
| CIBA store prefix `ciba:v1`, dropping the inherited session-store prefix | `crates/builtins/src/plugins/elicitation_ciba/valkey_store.rs` |
| `metadata/http` OAuth client credentials (`auth.token_endpoint`, `auth.client_secret`) | `crates/builtins/src/plugins/metadata_common/auth.rs`, `crates/builtins/src/plugins/metadata_http/config.rs` |
| file provider opening beneath `base_dir` (`openat2`/`RESOLVE_BENEATH`, absolute links refused) | `crates/ppe-core/src/secrets/backends.rs`, `docs/content/reference/configuration.md` |
| Vault provider auth forms: Kubernetes `token_path` with its projected-SA default; AppRole `secret_id` | `crates/builtins/src/secrets/vault/config.rs` |
| host-injectable transport and engine accessors (`set_http_transport`, `secrets_last_success`, `reload_secrets*`) | `crates/ppe-core/src/engine.rs` |
| `content_provenance_key` values-name rule, `plain` sentinel refusal, `effect_log_path` as a declared write reference | `crates/ppe-core/src/config.rs` |
| startup FIPS attestation | `crates/ppe/src/lib.rs`, `docs/content/guides/fips.md` |
| scope-partitioned metadata cache (the Phase 2 shape to generalise) | [proposal 00215](00215_http-external-metadata-pip.md) |

This proposal is the design deliverable for [issue 317][issue-317],
sub-task 6.1 of [epic 316][issue-316], and follows the configuration
surface conventions of [proposal 00215](00215_http-external-metadata-pip.md).

[issue-205]: https://github.com/praxis-proxy/policy/issues/205
[issue-316]: https://github.com/praxis-proxy/policy/issues/316
[issue-317]: https://github.com/praxis-proxy/policy/issues/317
[issue-366]: https://github.com/praxis-proxy/policy/issues/366
[issue-367]: https://github.com/praxis-proxy/policy/issues/367
[issue-368]: https://github.com/praxis-proxy/policy/issues/368
[issue-369]: https://github.com/praxis-proxy/policy/issues/369
[issue-370]: https://github.com/praxis-proxy/policy/issues/370
[issue-371]: https://github.com/praxis-proxy/policy/issues/371
