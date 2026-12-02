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
  - The worked fixture loads cold in `crates/ppe-core/tests/fixtures/`
    through the real config walk, and its live-gated tier exercises the
    boundary against real backends.
  - Every row of the reference inventory has a load-time check owned by
    admission validation (#366) or a runtime check owned by runtime
    enforcement (#367), with the honesty rows documented as host-side
    seams.
  - The boundary has no fail-open path — every relaxation is named, and the
    group ceiling and the binding claim survive an authored claim mapping.
  - The representation and `meta.scope` decision is recorded with
    rationale, and the shared-gateway evolution keeps today's shape as the
    degenerate one-entry case.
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
the designated tenant on every invocation of a tenant-bound document. An
`engine_settings.require_tenant` switch for hosts that refuse unbound
documents. And a 43-row reference inventory — every reference kind a PPE
document can make today — that [admission validation][issue-366] checks at
load and [runtime enforcement][issue-367] re-checks for dynamically
resolved references.

The configuration in this proposal is a design, not a surface the current
loader accepts. The sibling issues under [epic 316][issue-316] build the
enforcement; this document fixes the contract they check against.

## Why?

Every AI Gateway deployment on the Praxis proxy belongs to a tenant. At
the control-plane altitude the tenant is a first-class kind and the
isolation boundary; the 3.7 contract is that each gateway belongs to
exactly one tenant — a tenant may own several, none is shared — governed
by the Tenant Standard: one authoritative tenant identity carried
consistently across authentication, policy evaluation, rate limits,
metering, credentials, routing, logs and traces, never derived from
unauthenticated client headers.

A tenant gathers the organisation-level constraints that define its
boundary: trusted sources of identity, authorised PIPs, authorised
secrets, and compliance constraints. The load-bearing rule: every
reference a policy makes must be validated as contained within the
tenant's boundary — at admission time and, for dynamically resolved
references, at runtime. A policy must not delegate API-key validation to
an external validator the tenant does not trust; PPE must refuse such a
policy at load and such a call at runtime.

This matters even for single-tenant gateways. With one tenant per
gateway, enforcement is admission control on the policy document itself:
a tenant admin — or a mis-generated control-plane lowering — pointing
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
  issuer per 2.x gateway, and its decK `_workspace:` field — one mis-set
  field lands config in the wrong tenant — is the cautionary tale for
  naming conventions as boundaries.

## Decisions

### D1 — Representation: a top-level `tenant:` section plus a typed context extension

Both, split by question. A new top-level `tenant:` section — a seventh
top-level key — declares the boundary: *what is permitted*. A new typed
context extension, bridged into the attribute bag as `tenant.id`, carries
the resolved tenant identity at runtime: *who this is*.

The tenant is the frame of the document: everything in it is inside the
boundary, the section is never inherited (no level exists above the
document) and never scoped narrower than the document. `global:` cannot
host it — it is the top of a four-level inheritance stack and the home of
process-global wiring, and nesting there would promise exactly the
semantics a frame must not have: that a route or group could narrow,
`replace_inherited`, or opt out. Admission validation also needs a
declared boundary *in the document*, and the every-key-is-known contract
makes a new top-level key deliberate and reviewable.

Rejected: `global.tenant:` (frame semantics do not survive nesting);
context extension only (no admission check — agentgateway's shape);
section only (no runtime identity for the binding to match or
observability to attribute).

### D2 — Relationship to `meta.scope`: separate, with the evolution documented

Keep separate. The tenant is never derived from `meta.scope`; routes may
carry scopes freely; the boundary check does not read scope; documents
exercising scope values `tenant-a`/`tenant-b` today are unaffected. Scope
is host-supplied route grouping whose matching semantics are routing
conveniences — a scoped request falls back to unscoped routes — and that
fallback is a deny-shaped hole if scope values become security
assertions: overloading a routing mechanism with security meaning turns
every host bug in scope assignment into a tenant-confusion bug. The
boundary is a document property, not a route attribute. The
shared-gateway evolution stays open through a future `tenants:` map
([phasing](#the-37-honesty-limit-and-phasing)); whenever it lands,
per-request tenant resolution MUST be fail-closed — an unresolved tenant
denies, never falls back to a default entry.

### D3 — Trusted-set shape: an allowlist contract, not a re-declaration

The `tenant:` section carries what is *permitted*; the existing sections
carry what *exists*; admission validation fails the load when
exists ⊄ permitted. `tenant.trusted.issuers` holds exact issuer strings or
maps carrying an optional group ceiling; `tenant.trusted.endpoints` holds
permitted outbound endpoints; `tenant.trusted.files` holds permitted
file-path prefixes; `tenant.secrets.allowed` holds permitted secret names
(D4). Each allowlist defaults to empty, and empty means *nothing
permitted*: there is no "absent allowlist = unconstrained" spelling — the
boundary is fail-closed and non-negotiable.

The group dimension: an issuer may be trusted for `team-x` groups and not
for `platform-admin`. A map entry names the issuer in `issuer:` and MAY
carry `groups:`, an allowlist of exact group strings; an identity resolved
from that issuer whose mapped group attributes (`subject.roles` /
`subject.teams`) contain a value outside the ceiling denies. Omitted
`groups` means no ceiling, `groups: []` means none; the ceiling keys by
issuer string, whichever surface resolved the identity (JWT or
introspection). Duplicate issuer entries — across either form — are a
load error, not last-one-wins: a coexisting string and map entry for one
issuer leaves the ceiling ambiguous, and a mis-generated lowering must
fail at the seam, not silently drop it. And the ceiling is only as real
as the mapping that feeds it: the load requires curated mappers, both
group surfaces populated, and no raw-claim exposure of the mapper's
group-source claims (three rules, [Semantics](#semantics)).

Rejected: re-declaring the trusted set in two places (the copies drift,
and an issuer list that falls back is not a boundary); replacing the
declarations (breaking, and plugin configs carry operational detail the
boundary has no business owning).

### D4 — Unit of secret ownership: an allowlist of names, strongest rule

The unit is the `secrets.values` name — the logical unit; the physical
units are the existing containments (the file provider's `base_dir` rule;
the values map as the reachable set). When a `tenant:` section is present,
the document MUST satisfy declared ⊆ allowed: every *declared* value name
— not only referenced ones — must be within `tenant.secrets.allowed`;
permitted-but-unused entries are fine. One flat namespace by design: a
granted name authorizes every mechanism that spells it — a `values` key,
an env provider `ref`, a `read_secret:<name>` grant, an assertion
`secret.<name>`, a legacy `env_var` source, a Valkey `password: {env:}`
name — and an env-backed value needs both its value name and its `ref`
allowed; a name that is both a `values` key and an env-var name is
permitted wholesale by one entry, and the load SHOULD warn on the
collision. Path-shaped secret references are governed by `trusted.files`:
the resolved path MUST fall inside an allowed prefix, symlinks followed,
so Kubernetes Secret volumes and CSI projections keep working.
Vault-backed secrets are governed at the address level only
(`trusted.endpoints`); within-Vault path isolation remains Vault policy's
job, which PPE cannot inspect or repair — an out-of-tenant Vault `ref`
passes both checks and is stopped by Vault policy at read time, which
stops startup: fail-closed at initialization, not rejection at admission.

Inline secret material is refused outright in tenant-bound documents —
the `kind: literal` credential sources, a bare string `password:` on the
Valkey stores, credentials in a `redis://`/`rediss://` endpoint's
userinfo, the Vault provider's dev-only `literal` auth, and inline
decoding keys (`pem` / `jwk` / `secret`) — and the load fails with no
override: `allow_insecure_literal` buys nothing here. Referenced, never
copied into config, made mechanical.

Rejected: the Kubernetes namespace — PPE is host-agnostic and runs
embedded anywhere. A naming convention — a soft boundary enforceable only
by discipline; Kong's `_workspace:` field and LiteLLM's caller-controlled
`user` field are the drift tales. Referenced-only checking — a
declared-but-unreferenced value is still reachable, so only declaration
checking makes the reachable set equal the allowlist.

### D5 — Identity binding: reserved config shape, exact match in v1

Enforcement is [identity binding (#368)][issue-368]'s; this proposal fixes
the shape and the v1 semantics — the mechanics are what is deferred, not
the behaviour. The claim is named per trusted issuer; the verified claim
value is checked against the gateway's configured tenant by exact match;
a present-but-mismatched claim always denies, with no knob; an absent
claim denies by default, with an explicit issuer-scoped relaxation; and
the bag carries `tenant.id` whenever a `tenant:` section is present,
binding or not. Shape and semantics: [Identity binding](#identity-binding).

Rejected for v1: a translation table mapping issuer-specific values to
the canonical id. It is another trust root to own and audit, and a wrong
row silently re-binds tenants. It stays an open question, not a knob.

### D6 — Compliance: require a profile, attest it, refuse what breaks it

`tenant.compliance.profiles` is a list; v1 recognises exactly one value,
`fips`; unknown values are load errors. When a profile is required, the
engine MUST fail the load if it cannot attest the profile from its
build-time crypto posture — the same report hosts already consult at
startup — and plugin kinds that break the profile are refused by the
existing machinery (HMAC/EdDSA under `jwt-openssl-fips`; keyed content
provenance under `fips`; `identity/basic`, whose password verification is
not attestable on any build). The declaration's value: the load fails even
when no crypto-touching config would otherwise trip — a document with no
JWT plugins on a non-FIPS build loads fine today; with `profiles: [fips]`
it must not.

Honesty: PPE can enforce at load (crypto-backend attestation, algorithm
policy, plugin-kind/profile compatibility); can check only with the
host's help (that the OpenSSL FIPS provider was loaded before
`initialize()`); cannot check at all (the supply chain, host posture —
the FIPS documentation says so explicitly). No free-text compliance
strings: if PPE cannot check it, the document cannot assert it — an
unchecked `compliance: [pci-dss]` string is audit theatre. A future seam,
named not built: per-plugin profile attestation at registration.

### D7 — Trust anchor: the document, and the config channel that authors it

The boundary definition comes from the document itself: whoever can
author and load the document defines the boundary. In 3.7 that is the
platform operator or the AI Gateway control plane lowering the `Tenant`
CRD. The isolation property is *cross-tenant*: no tenant-bound document's
references may reach another tenant's secrets, files, endpoints or
issuers, because the allowlists are what the platform lowers and the
resources a tenant can name are the ones materialised inside its own
deployment. A tenant admin widening their *own* boundary is self-inflicted
and within their own authority: the Tenant Admin owns their `Tenant`'s
authorized-credentials list, which the controller lowers into that
tenant's `secrets.allowed` and nothing else, so the widening cannot cross
tenants; the identity, endpoint, file and compliance dimensions carry no
Tenant-Admin surface in the CRD. PPE's contribution: the boundary is
explicit (one section), total (every reference kind inventoried), and
fail-closed. Authorship is enforced outside PPE, by the provenance of the
config channel — file permissions in a hand-operated deployment;
controller ownership of the generated document in the control-plane
deployment. Control-plane-signed config is a future seam; no shape is
reserved.

`engine_settings.require_tenant` (boolean, default `false`) closes the
"delete the section to escape the boundary" hole for hosts that opt in:
when `true`, a document without a `tenant:` section fails the load.
Honestly: it raises the bar from "remove one section" to "also rewrite
`engine_settings:`"; an attacker who can write the config channel can
write both. The hole itself is a config-channel-provenance matter, not
something a knob inside the document can close.

### D8 — Non-declared runtime resources: the hard honesty limit

The 3.7 PPE tenant boundary ends at the **declared surface of the policy
document** — the references inventoried below — plus the runtime-resolved
references the runtime enforcement re-checks. Non-declared per-process
resources are shared and outside this boundary: the single host
`HttpTransport` and its connection pool, in-process caches (the PDP
decision cache, the `metadata/http` response cache, the CIBA `memory`
correlation store), rate-limit counters, and log outputs. The effect log
is *not* in this category: `engine_settings.effect_log_path` is a declared
reference, and a tenant-bound document may point that write only inside
`trusted.files`. No `tenant:` section isolates the non-declared surface,
and this proposal must not be read as claiming it does. One tenant per
gateway is the deployment model that makes the non-declared surface safe;
declared-surface enforcement exists independent of it and is the part that
extends to shared gateways — see [the honesty limit and
phasing](#the-37-honesty-limit-and-phasing).

### D9 — Origin of the designated tenant

The designated tenant is the document's `tenant.id`. The host binds the
gateway to its tenant by loading that document; runtime enforcement checks
references against it; the binding matches claims against it. It is a
non-empty string constrained at load to the lowercase RFC 1123 subdomain
shape — dot-separated segments, each a lowercase label
(`[a-z0-9]([a-z0-9-]*[a-z0-9])?`, 1–63 characters), at most 253 characters
in total — which is the shape a Kubernetes `metadata.name` accepts for a
custom resource, so header, metric, log and CRD rendering are safe by
construction rather than by auditing each consumer: the shape excludes
whitespace and control characters outright, and dots are safe in every one
of those consumers. A single label remains the common case, and the dot is
what admits the qualified `name.namespace` spelling a namespaced `Tenant`
CRD lowers from (see [control-plane
agreement](#control-plane-agreement)) — a label-only charset would block
exactly that. It SHOULD be a stable identifier unique within the
operator's estate; for the control plane, the Tenant's canonical id —
`metadata.name` where Tenants are cluster-scoped, a qualified or explicit
estate-unique form where they are namespaced. Exposed to the host through
an accessor in
the style of the existing engine accessors, `PolicyEngine::tenant_id() ->
Option<&str>`, `None` when the loaded document carries no `tenant:`
section; exposed to the bag as `tenant.id`, engine-written, immutable, on
every invocation of a tenant-bound document. It does not originate from
`meta.scope` (D2) and never from client input — which makes "tenant
identity never derived from unauthenticated client headers" true by
construction on the PPE side.

## Configuration surface

### YAML shape

<!-- validate: fragment -->
```yaml
tenant:                                # NEW (issue #317) — top-level, optional
  id: team-alpha                       # REQUIRED when tenant: is present; RFC 1123 subdomain
  trusted:
    issuers:                           # exact issuer strings or maps; default []
      - https://sso.example.com/realms/agents      # string form: no group ceiling
      - issuer: https://sso.example.com/realms/billing   # map form (D3)
        groups: [billing-admins]       #   exact group names this issuer may assert
    endpoints:                         # list; default []
      - https://sso.example.com        # URL form: scheme://host[:port][/path-prefix]
      - valkey.internal:6379           # authority form: host[:port] (non-URL stores)
    files:                             # list of path prefixes; default []
      - /etc/ppe/team-alpha            # resolved as PPE resolves paths (working
                                        # directory for relative entries), symlinks
                                        # followed; deployments SHOULD use absolute
  secrets:
    allowed:                           # list of secret names; default []
      - llmd-api-key
  identity_binding:                    # optional; absent = no binding — see below
  compliance:
    profiles: []                       # list; v1 recognises: fips; default []
```

### Field table

| Field | Type | Default | Optionality | Meaning |
|---|---|---|---|---|
| `tenant.id` | string | — | REQUIRED (with `tenant:`) | designated tenant; RFC 1123 subdomain (dot-separated labels), ≤253 chars; bag key `tenant.id`; engine accessor |
| `tenant.trusted.issuers` | list[string \| map] | `[]` | optional | exact issuer strings; map form adds a group ceiling (D3); duplicate issuer entries, either form, are load errors |
| `…trusted.issuers[].issuer` | string | — | REQUIRED (per map entry) | the issuer this entry admits |
| `…trusted.issuers[].groups` | list[string] | absent | optional | exact group names that issuer may assert; absent = no ceiling, `[]` = none; the issuer's identity sources must use curated mappers, keep both group surfaces mapped, and not expose the mapper's group-source claims raw (three load checks, D3) |
| `tenant.trusted.endpoints` | list[string] | `[]` | optional | permitted outbound endpoints (URL prefix or authority form) |
| `tenant.trusted.files` | list[string] | `[]` | optional | permitted file-path prefixes (symlinks followed) |
| `tenant.secrets.allowed` | list[string] | `[]` | optional | permitted secret names, however spelled (D4) |
| `tenant.identity_binding` | map | absent | optional | reserves the binding enforcement shape (D5) |
| `…binding.claim` | string | — | REQUIRED (with binding) | default tenant-identifying claim |
| `…binding.on_absent` | `deny`\|`allow` | `deny` | optional | behaviour when the claim is absent (issuer-named sources only, D5) |
| `…binding.issuers[]` | list[map] | `[]` | optional | per-issuer overrides; one entry per issuer — duplicates are load errors |
| `…binding.issuers[].issuer` | string | — | REQUIRED (per entry) | the issuer this entry overrides |
| `…binding.issuers[].claim` | string | — | REQUIRED (per entry) | this issuer's claim name |
| `…binding.issuers[].on_absent` | `deny`\|`allow` | `deny` | optional | per-issuer absence behaviour |
| `tenant.compliance.profiles` | list[enum] | `[]` | optional | required profiles; v1: `fips` |
| `engine_settings.require_tenant` | bool | `false` | optional | NEW — fail the load when no `tenant:` section |

### Matching rules

**URLs — one grammar, both sides.** Entries and URL-shaped references
parse under one strict grammar, mirroring PPE's own OIDC surface: absolute,
ASCII, `http(s)` scheme, host present, no userinfo, no fragment, no
backslash, numeric port where one is given. An entry that fails to parse
is a load error; a reference that fails to parse is a violation.
Normalisation is pinned and applied identically to both sides: scheme and
host lowercased; default ports elided per scheme (`https://h` ≡
`https://h:443`, `http` ≡ `:80`); query and fragment ignored — containment
is decided on scheme + authority + path, so a reference carrying a query is
contained by a queryless entry, and an entry carrying a query or fragment
is a load error (the boundary does not govern queries). An entry with no
path prefix admits every path on its scheme and authority; an entry with a
path prefix admits references whose path equals it or extends it **on
segment boundaries** — a `https://host/api` entry does not admit
`https://host/apiary` — and no entry's host is extended by a suffix (a
`https://good.example.com` entry does not admit
`https://good.example.com.evil.net`). IPv6 authorities use the bracketed
literal and compare after the normalisations above.

**No checker/transport differential.** PPE's validators parse URLs with
`url::Url` while the bundled transport builds its requests with
`http::Uri`, and the two disagree exactly on the spellings the grammar
above refuses (userinfo, backslash, non-ASCII/IDNA). The contract:
admission and runtime enforcement MUST decide containment on a parse that
agrees with what the outbound request connects to — the same parser the
transport uses, or a spelling rejected as parser-dependent. A URL that
checks as contained under one grammar and fetches elsewhere under another
is a boundary bypass, not a spelling difference.

**Paths — normal form.** Segment-prefix matching operates on the path **as
written and decoded**, and refuses anything normalization can move. The
check inspects the path before any parser can rewrite it, because the
parsers do not preserve the evidence: `url::Url` 2.5.9 (WHATWG semantics;
the repo's lockfile) *resolves* encoded dot segments during parsing —
`/api/foo/%2e%2e/admin` parses to `/api/admin` — while the transport's
`http::Uri` sends the spelling as written; a checker that read the parsed
path would approve what the wire still carries. A segment, on either
side, is therefore a load error (entry) or a violation (reference) when
it is — or percent-decodes to — `.` or `..`; when it contains, literally
or after decoding, `/` or `\` (a decoding would change segmentation);
when it contains `;` (path parameters: servlet-style containers strip
them before resolving dot segments, so `/api/..;x/admin` reaches
`/admin` there); or when it still contains `%` after the single decode
(a further encoding layer: `/api/%252e%252e/admin` decodes once to
`/api/%2e%2e/admin`, which would match the prefix while a downstream
second decode traverses); and when the path contains an **empty interior
segment** — `//` between content: a merging destination (NGINX with the
default `merge_slashes on`) serves the collapsed path, so the admitted
and served paths differ — the merge cannot leave the granted prefix, but
the contract is that the decided path equals the served path. Trailing
empty segments are dropped before matching: a trailing slash is not
significant to containment, and any number of trailing slashes equals
none. The stated cost: boundary paths cannot carry a literal `%` or `;`
after decoding, or an interior `//`. Containment then compares decoded
segments on boundaries — a `https://host/api` entry does not admit
`https://host/apiary` — and the no-differential contract above is
thereby extended from *which host the request reaches* to *which path
the destination resolves*: every spelling a decoding, parameter-
stripping, slash-merging, normalizing destination could move has
already been refused.

**Authorities.** An authority-shaped reference (Valkey endpoints) is
contained only by an exact authority-shaped entry — never by a URL entry's
host. Session-store endpoints in URL form (`redis://`/`rediss://`) never
take the http(s) grammar above: they are matched by their **authority**
against authority-form entries, and their userinfo is refused as inline
material (D4) — so a tenant-bound document's store endpoints are always
authority-matched, fail-closed.

**Files.** A file reference is contained when the *resolved* path (lexical
`..` resolution plus symlink resolution, before matching) has the entry's
components as its **leading path components**: `/etc/ppe/team-alpha`
admits `/etc/ppe/team-alpha/x` but not `/etc/ppe/team-alpha-other/x` — the
same segment-boundary rule as URLs and the same directory rule `base_dir`
enforces.

### Placement in the key model

- The document scope's accept set gains `tenant`; all other scopes are
  unchanged.
- New scopes with their own accept sets — `tenant:`, `tenant.trusted:`,
  `tenant.secrets:`, `tenant.identity_binding:`, `…issuers[]`,
  `tenant.compliance:` — and unknown keys in any of them are load errors
  naming the scope and its set.
- `tenant:` is legal under both dispatch modes: it is a frame, not a
  policy scope, so `dispatch: hooks` (which rejects `routes:`, `groups:`,
  `global:`) does not reject it.
- The assertions source grammar gains `tenant.id`; the attribute bag gains
  the `tenant.*` namespace.
- `engine_settings.require_tenant` follows `require_revocation`: boolean,
  default `false`; when `true`, loading a document with no `tenant:`
  section fails, naming the setting.

## Reference inventory

Every reference kind a PPE document can make today. "Load" = statically
checkable at config load; "runtime" = resolvable only at use time,
re-checked at runtime. A new reference kind added to PPE MUST add a row
here in the same change. This is the contract that [admission
validation][issue-366] and [runtime enforcement][issue-367] build on.

| # | Reference kind | Declared at | Check | Governed by |
|---|---|---|---|---|
| 1 | JWT trusted issuer | `identity/jwt` `config.trusted_issuers[].issuer` | load | `trusted.issuers` |
| 2 | JWKS URL | `trusted_issuers[].decoding_key: {kind: jwks_url, url}` | load | `trusted.endpoints` |
| 3 | OIDC discovery document | `decoding_key: {kind: oidc_discovery}` (+ `discovery_url`) | load | `trusted.endpoints` |
| 4 | Discovered `jwks_uri` | runtime-resolved from the discovery document | **runtime** | `trusted.endpoints` |
| 5 | PEM key file | `trusted_issuers[].decoding_key: {kind: pem_file, path}` | load | `trusted.files` |
| 6 | Inline decoding key material | `decoding_key: {kind: pem \| jwk \| secret}` | load | refused in tenant-bound documents (D4) |
| 7 | API-key validation service | `identity/api-key` `provider: {kind: http, url}` | load | `trusted.endpoints` |
| 8 | API-key file directory | `identity/api-key` `provider: {kind: file, path}` | load | `trusted.files` |
| 9 | Basic directory file | `identity/basic` `provider: {kind: user_file \| htpasswd, path}` | load | `trusted.files` |
| 10 | Basic HTTP verification service | `identity/basic` `provider: {kind: http, url}` | load | `trusted.endpoints` |
| 11 | Basic service-auth secret | `identity/basic` `provider: {kind: http, service_auth: {secret}}` | load | `secrets.allowed` (+ its `read_secret:` grant) |
| 12 | Token-exchange / client-credentials endpoint | `delegator/oauth` `config.token_endpoint` | load | `trusted.endpoints` |
| 13 | Credential source (shared shape) | `client_secret_source` / `role_id_source` / `secret_id_source`: `{kind: env_var, name}` \| `{kind: file, path}` \| `{kind: literal, secret}` | load | env name → `secrets.allowed`; path → `trusted.files`; `literal` refused (D4) |
| 14 | CIBA backchannel + token endpoints | `elicitation/ciba` `backchannel_endpoint`, `token_endpoint` | load | `trusted.endpoints` |
| 15 | CIBA client credential | `elicitation/ciba` `client_secret_source` | load | as #13 |
| 16 | CIBA correlation store | `elicitation/ciba` `store: {kind: valkey, connection: session_store}` (shared) or standalone `endpoint` + `password` | load | `trusted.endpoints`; password as the session store (#30) |
| 17 | Introspection issuer | `oauth/introspection` `config.issuer` | load | `trusted.issuers` |
| 18 | Introspection endpoint | `oauth/introspection` `introspection_endpoint` | load | `trusted.endpoints` |
| 19 | Introspection client credential | `oauth/introspection` `client_secret_source` | load | as #13 |
| 20 | Kubernetes TokenReview API server | `identity/kubernetes-token-review` `config.api_server.url` + `config.api_server.reviewer_token` (`{kind: env, name}` \| `{kind: file, path}`) | load | `trusted.endpoints`; env name → `secrets.allowed`, path → `trusted.files` |
| 21 | In-process PDP policy (inline) | `global.pdp[]` `kind: cel` (block accepts only `kind`/`on_error` — policy lives in route-step expressions); `cedar-direct` `policy_text`/`schema_text`; `opa` inline `modules:`/`data:` | load | no external reference (row for totality) |
| 22 | In-process PDP policy files (cedar-direct) | `global.pdp[]` `kind: cedar-direct` `policy_file` / `schema_file` | load | `trusted.files` |
| 23 | In-process PDP modules/data (opa) | `global.pdp[]` `kind: opa` `module_files[]` / `data_files[]` | load | `trusted.files` |
| 24 | Remote PDP (kubernetes-sar) | `global.pdp[]` `kind: kubernetes-sar` `api_server.url` + `api_server.reviewer_token` | load | as #20 |
| 25 | Remote PDP (host-wired dialects: `authzen`, `nemo`) | host-registered resolver; endpoints live in host code | not document-visible | honesty row — see Open questions |
| 26 | Quota service endpoint | `plugins[]` `kind: quota` `config.endpoint` (`experimental-quota` feature; governed when present) | load | `trusted.endpoints` |
| 27 | Metadata PIP endpoint | `metadata/http` `config.request.url` (+ `path_segments`/`query` templates) | load (origin); rendered path interpolates request attributes at runtime | `trusted.endpoints` |
| 28 | Metadata PIP auth secret | `metadata/http` `config.auth.secret` | load | `secrets.allowed` |
| 29 | Static attribute files | `global.attribute_files[]` | load | `trusted.files` |
| 30 | Session store | `global.session_store: {kind: valkey, endpoint, tls, username, password}` | load | `trusted.endpoints` (authority or URL form; credentials in a URL endpoint's userinfo are inline → refused, D4); `password: {env: NAME}` → `secrets.allowed`, `{file: PATH}` → `trusted.files`, bare string refused (D4) |
| 31 | Vault secret provider | `secrets.providers.<n>: {kind: vault, address}` | load | `trusted.endpoints` |
| 32 | Vault provider dev literal | `secrets.providers.<n>` auth `{kind: literal}` (+ `allow_insecure_literal`) | load | refused in tenant-bound documents (D4) — no override |
| 33 | File secret provider `base_dir` | `secrets.providers.<n>: {kind: file, base_dir}` | load | `trusted.files` |
| 34 | Secrets values (the reachable set) | `secrets.values.<name>` | load | `secrets.allowed` — declared ⊆ allowed |
| 35 | Content-provenance key | `engine_settings.content_provenance_key` (name of a `secrets.values` entry; required when `capture_content_provenance` is on) | load | `secrets.allowed` — MUST hold, transitively via #34; the `plain` sentinel selects unkeyed SHA-256, names nothing, and is exempt (the engine itself refuses a values entry spelled `plain`, so the sentinel cannot shadow a name) |
| 36 | Effect log | `engine_settings.effect_log_path` (a declared *write* path) | load | `trusted.files` |
| 37 | Plugin secret grant | `plugins[].capabilities: [read_secret:<name>]` | load | `secrets.allowed` |
| 38 | Secret assertion source | `assertions.*.headers[].from: secret.<name>` | load | `secrets.allowed` |
| 39 | Vault delegation address | `delegator/vault` `config.vault_addr` | load | `trusted.endpoints` |
| 40 | Vault AppRole credential sources | `delegator/vault` `role_id_source` / `secret_id_source` | load | as #13 |
| 41 | `perform_http` on host-registered plugins | capability in `plugins[].capabilities`; targets live in plugin code | not document-visible | honesty row — see Open questions |
| 42 | Delegation targets | `delegate(name, target:)` / `restrict` — steps that name a host-router backend by label; the destination is resolved host-side and the label is also a cache key | label document-visible, destination not | honesty row — see Open questions |
| 43 | TLS client certificates | not document-representable: `ca_bundle`, `client_cert`, `client_key` are refused at load by design — TLS trust roots and client certificates belong to the host transport | not document-visible | honesty row — the refusal *is* the control |

On the honesty rows (#25, #41, #42, #43): a host-registered resolver or
custom plugin holds its endpoints in code, where the document cannot see or
allowlist them. `perform_http` already gates the *action* of reaching
outside the process — withholding it stops the call rather than degrading
it — and the host's egress policy bounds destinations; those are today's
controls, and per-plugin target attestation is the seam named in D6.
Delegation targets are the epic's "dynamic delegation targets" case: PPE
sees the label, the host router owns the address, so the one-pager's "the
intended provider receives the correct authorization for the calling
tenant" is evidenced at the host router, not in PPE — the isolation
evidence (#370) must know where to look. TLS client certificates close the
inventory against the issue's "client certificates" bullet: PPE refuses
them in plugin config precisely because they are host-transport material,
so nothing a tenant document can spell reaches them. The proposal does not
pretend the tenant section governs what it cannot see.

## Semantics

### Load time

When a `tenant:` section is present, the document is **tenant-bound** and
the load MUST fail, naming the offending reference, its value, where it is
declared, and the allowlist field that rejected it — the same style as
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

Specific MUSTs beyond the inventory: every rule of D3–D6 — declared ⊆
allowed; `base_dir` and env-ref containment; claim coverage and claim
visibility when `identity_binding` is present; profile attestation — and
ceiling visibility. The ceiling's check surface is populated by curated
mapping knowledge: the standard claim mapper routes `roles` →
`subject.roles` and `groups`/`teams` → `subject.teams`, and the
introspection resolver's `record_map` defaults to the same standard map.
An authored map replaces that knowledge, and a presence-only check is not
enough against it: an authored map can name harmless claims for both
surfaces while the issuer's group values stay in another claim, still
policy-addressable as `claim.<name>`; the ceiling checks only
`subject.roles`/`subject.teams`, so the groups bypass it and the document
still loads. When a `trusted.issuers` entry carries `groups:`, three load
rules therefore hold for every identity source that resolves that
issuer's identities. First, curated mapping only: the source MUST use the
default mapper or a shipped preset, and an authored `claim_map`/
`record_map` on it is a load error — curated presets are the only
artifact that asserts which paths carry which IdP's groups (each preset's
description names what it omits and why), while a hand-authored map names
paths without semantics, leaving its author — not the ceiling — to decide
what the ceiling sees; an issuer needing a custom map has no ceiling in
v1 (open question 9). Second, both surfaces populated: the chosen
mapper's compiled map MUST map both group surfaces, its `roles` and
`teams` sections each non-empty, else the load fails naming the plugin
and the surface — applied to a curated map, the presence check is
meaningful, because a preset without group coverage cannot silently back
a ceiling. Third, no second, unchecked path: the source's raw-claim
exposure MUST NOT expose the mapper's group-source claims to policy —
whatever exposes unmapped claims (`claims: {include:}` on JWT sources;
the record-field exposure on introspection sources) must be disjoint from
the paths the mapper draws `roles`/`teams` from, which for the standard
mapper are `roles`, `groups` and `teams` — so group values reach policy
only through the ceiling-checked surfaces. The honest residual: an issuer
that mints group-like values in claims outside the curated mapper's
knowledge (say `entitlements`) is not policed in those spellings — the
engine cannot know where an IdP keeps its groups. The three rules make
the ceiling cover every policy-visible location the document can be shown
to have for that issuer's group values, which is the strongest checkable
form; the per-issuer group-claim declaration that would close the
residual is open question 9.

Additionally, `PolicyEngine::reload_secrets` accepts secret declarations
without replacing policy, so a replacement `SecretsConfig` presented to a
tenant-bound engine MUST satisfy the loaded document's `secrets.allowed`
and `trusted.files`/`trusted.endpoints` constraints, else the reload is
refused. This names both secrets-reload entry points — `reload_secrets`
and `reload_secrets_with_key` — including the latter's pre-`initialize()`
window, where the replacement is resolved and validated before any plugin
initializes: the check applies from the moment a tenant-bound document is
loaded. The allowlist lives in the document, and a secrets-only reload
MUST NOT widen the boundary.

There is no operator-visible fail-open knob for the boundary. The only
relaxations are `identity_binding.on_absent` (default deny, issuer-scoped)
and the section's own absence. With no `tenant:` section, none of this
applies: the document loads exactly as today and the validator is inert.

### Runtime

The runtime-resolved references are the discovered `jwks_uri` (#4) and
request-interpolated PIP paths (#27, which stay within a load-checked
origin), plus two host-side classes the enumeration names to be honest.
For the PIP's rendered paths, the runtime re-check applies the path
normal form above to the rendered path, and an interpolated segment value
that contains `/` or `\`, a `.`/`..` segment, or any percent-encoding
that decodes to any of those, is refused before the fetch — an
interpolated value is one segment, not a path:

- **Redirect chains.** The bundled transport does not follow redirects, but
  the transport is host-injectable, so "no redirects" is a property of the
  default transport, not of PPE. The contract: outbound fetches from a
  tenant-bound engine MUST NOT follow redirects. A host transport that
  follows them makes every load-checked URL a runtime-resolved reference,
  and a followed 3xx whose `Location` falls outside `trusted.endpoints`
  MUST be refused **before the hop** — the runtime re-check point.
- **Delegation targets.** `delegate(name, target:)` names a symbolic
  backend label; the destination is resolved by the host router and is
  document-visible only as the label — honesty row #42.

A runtime-resolved reference that falls outside the boundary MUST be
refused — deny, not silently follow — with a violation code in a `tenant.*`
namespace distinct from policy denies; the exact code is the runtime
issue's. Whether an out-of-boundary JWKS refresh leaves held keys verifying
mirrors the existing egress precedent (tokens that verify against the keys
already held keep passing); the runtime issue decides, and this proposal
fixes only that the fetch itself is refused. Hot-path cost in 3.7: none
beyond one bag-key write — the boundary is enforced at load; runtime checks
are re-validations of dynamic references.

### The tenant in the attribute bag

A typed tenant extension (one field in v1: the designated tenant id) is
bridged into the bag as `tenant.id`, following the fourteen-slot pattern:
**engine-written only** — no plugin write capability exists for it, so no
plugin and no client input can establish tenant identity — and
**immutable**. Access is unrestricted like `meta.*`: tenant attribution is
what every downstream filter should see, and it carries no credential. When
the document is not tenant-bound, the slot is absent and no `tenant.*` keys
exist; the implementation adds the key to the checked key catalog in the
same change.

The asserted claim value remains visible as `claim.<name>` per the
existing claims surface; no new key duplicates it. `tenant.id` is the
authoritative designated tenant; `claim.<name>` is what the identity
asserted — with binding enabled and the request allowed, they agree. v1
carries exactly one `tenant.*` key: attribution downstream (metering,
quotas, logs, traces, metrics) needs the canonical id and nothing else, and
a binding-state or issuer key would duplicate what `claim.iss` and the deny
already say.

### The wire

`tenant.id` becomes a legal `assertions:` source in both directions
(`from: tenant.id`), engine-originated like `secret.<name>` — the request
direction's trust model holds unchanged. Client-supplied
tenant-attribution headers MUST NOT survive under a name the gateway
asserts: every header an entry targets is removed from the corresponding
wire map before injection, whether or not the source resolved, so absence
never leaves a wire value in place. Legacy spellings no entry targets are
removed by operator `strip:` entries, which union across levels; omission
at a subordinate level cannot narrow them, but an explicit
`replace_inherited: true` can — it reaches operator-authored `headers:`
and `strip:` content, and nothing else. That is why asserting `tenant.id`
onto the attribution header, not strip alone, is the primary protection:
the unconditional removal behind an entry's target is outside every flag.
For tenant-bound documents the strip layer is pinned: **a level that sets
`replace_inherited: true` must keep every inherited `strip:` entry in
force** — the effective strip set at each level MUST be a superset of what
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

- `claim` MUST be explicit — no default claim name — following PPE's
  precedent for security-critical validation inputs (the engine refuses to
  load without an audience decision). A silent default is how a typo'd
  claim name quietly matches nothing. `issuers[]` overrides it per trusted
  issuer, so one issuer may use `org_id` while another uses `tenant_id`;
  two entries naming the same issuer are a load error, not last-one-wins.
- **Coverage — which sources the load walks.** When `identity_binding` is
  present, the load MUST walk every plugin instance participating in
  identity resolution in the document's `authentication:` chains — not only
  `identity/*` kinds, which is the hole an `oauth/introspection` step under
  `authentication:` would otherwise slip through. Exhaustively:
  `identity/jwt` (every `trusted_issuers[].issuer`);
  `oauth/introspection` when used as an authentication step (it is an
  identity resolver there, and its `issuer` counts); `identity/api-key`
  and `identity/basic` (directory sources); and
  `identity/kubernetes-token-review` (also a directory source: the
  TokenReview `status.user` record mapped by `record_map`, with no issuer
  of its own). Issuer-named sources MUST have each of their issuers covered
  by a claim — the top-level `claim` or that issuer's `issuers[]` override
  — else the load fails: an unconfigured issuer would silently skip the
  check, a fail-open hole. Directory sources read the top-level `claim`
  from their mapped record fields; `identity/kubernetes-token-review` with
  the default `on_absent: deny` therefore denies every service-account
  identity that carries no mapped claim — a documented consequence, not a
  surprise. Per-source overrides for directories are an open question.
- **Claim visibility.** The binding reads the *mapped* claims bag — the
  same surface policy addresses as `claim.<name>` — never the raw token,
  so policy and binding see one identity surface. It follows that the
  document's mapping must keep the bound claim reachable: a
  `claims: {include:}` / `{exclude:}`, a preset, or a `record_map` that
  leaves the bound claim out of a source's claims bag is a **load error**
  naming the plugin and the claim. Without this check a mis-mapping still
  fails closed — every identity from that source denies on the absent
  claim — but indistinguishably from enforcement working, which is a
  support trap, not a signal.
- **Present but mismatched → deny. Always. No knob.** A token minted by a
  trusted issuer but asserting a different tenant is rejected — the defence
  this layer exists to provide.
- **Absent → deny by default.** `on_absent: allow` (top level or per
  issuer) is the explicit, scoped relaxation for issuers whose tokens carry
  no tenant claim — a trusted issuer dedicated to a single tenant, where
  issuer-trust already settles the binding. It is not fail-open in the
  dangerous direction: identities that *do* carry the claim are still
  matched, and mismatch still denies.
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

- *Per-issuer claim mapping* — yes: `tenant.identity_binding.issuers[]`
  overrides the default claim per trusted issuer, and every issuer-named
  source must be covered or the load fails.
- *Canonical ID downstream* — the bag carries `tenant.id` whenever a
  `tenant:` section is present, binding or not: one canonical value for
  metering, quotas, and downstream filters, and a legal assertions source
  for the upstream attribution header.
- *Translation in the first version* — exact match is enough: v1 checks
  the verified claim value against `tenant.id` by exact match, and a
  translation table (another trust root; a wrong row silently re-binds
  tenants) remains an open question, not a v1 knob.
- *One tenant per gateway* — it is the deployment model for 3.7, not a
  requirement for isolation of the declared surface: declared-surface
  enforcement is what PPE provides regardless, one tenant per gateway is
  what makes the non-declared surface safe, and the `tenants:` map
  evolution keeps the shared-gateway path open — see [the honesty limit
  and phasing](#the-37-honesty-limit-and-phasing).

## Control-plane agreement

The control plane lowers a `Tenant` CRD into a tenant-bound document. The
mapping, per the control-plane API proposal:

| `Tenant` CRD | PPE document | Notes |
|---|---|---|
| the canonical tenant id | `tenant.id` | also the `tenant.id` bag key and the engine accessor; cluster-scoped Tenants: `metadata.name`; namespaced Tenants: an estate-unique form — see the canonical-id note below |
| `spec.identity.issuers[].oidc.issuerURL` | `tenant.trusted.issuers` entry **and** the generated `identity/jwt` `trusted_issuers[].issuer` | boundary and operational declaration lowered from one source |
| `spec.identity.issuers[].oidc.audiences` | generated `trusted_issuers[].audiences` | operational; not a boundary concern |
| `spec.isolation.namespace` | no direct lowering | realised by deployment topology (one gateway per tenant); PPE is host-agnostic and knows no namespaces |
| `spec.authorizedCredentials[].secretRef.name` | a `secrets.values` entry of that name **and** a `tenant.secrets.allowed` entry | Tenant-Admin-authored: the controller lowers it into this tenant's `secrets.allowed` only, so the self-widening D7 allows cannot cross tenants; declared ⊆ allowed is the lowering invariant |
| `spec.revocation.store` (a store kind + `failClosed`) | the future Valkey-backed revocation checker ([#205][issue-205]); its store endpoint is governed by `trusted.endpoints` like any other reference | 3.7's lowering target is the store-backed checker, not introspection — the CRD field carries a store, not an issuer or endpoint; introspection-based revocation stays a separate PPE-side choice, governed like any other reference (rows #17/#18/#19) |
| `governance.authentication` (AI Gateway level) | `authentication:` steps in the document | every issuer used must be within `tenant.trusted.issuers` |

The allowlist contract is what makes the lowering checkable: the CRD's
trusted sets lower to allowlist entries while the controller generates the
operational plugin configs, and a mis-generated lowering that points an
operational config outside the allowlist fails the load rather than
silently widening the boundary. `proxyRef` escape-hatch deployments hand
the document to an operator; the boundary travels with that document
unchanged — the facade rule that an escape replaces, never layers.

**The canonical id and the Tenant CRD's scoping.** The control-plane
proposal does not pin whether `Tenant` is cluster- or namespace-scoped —
its §5.1 example is namespaced (a management namespace, with the isolation
namespace a separate field), and `authorizedCredentials[].secretRef`
referencing namespaced secrets pulls the same way — so the lowering keys
on the canonical tenant id rather than the object's `metadata.name`: for
cluster-scoped Tenants the name is the canonical id; for namespaced
Tenants the controller must lower a form unique within the operator's
estate, either the qualified `name.namespace` (admitted by the subdomain
charset, D9) or an explicit canonical-id field on the CRD. Homonymous
namespaced tenants lowering their bare names would collide twice:
`tenant.id` is the canonical metering and attribution key, so the two
tenants' usage streams merge; and under an issuer shared by both — the
binding's load-bearing case — exact match against identical ids
false-accepts the cross-tenant replay the binding exists to stop. The
engine cannot detect the collision by construction (one document per
gateway sees only its own tenant), so estate uniqueness is a lowering
invariant this section carries, not an engine check. Where a binding runs
against a shared issuer, the canonical id must equal the claim values that
issuer mints (exact match, no translation in v1) — there the issuer's
claim-value space is the real uniqueness authority, a further argument for
an explicit canonical-id field over derivation from object coordinates.
The same holds across clusters under AI Grid, whose scope is the estate,
not the cluster; the scoping question itself belongs to the control-plane
owners, and this row only has to hold under either outcome.

## Backward compatibility and the trust anchor

- The `tenant:` section is optional. Existing documents keep loading
  byte-for-byte; with no section there are no `tenant.*` bag keys, the
  validator is inert, and the only new behaviour is opt-in via
  `engine_settings.require_tenant`.
- When present, the document is tenant-bound and the load-time checks
  apply.
- Honest caveat, per D7: optionality means the boundary holds only as
  strongly as the config channel's authorship control. `require_tenant` is
  the opt-in for hosts that need the binding mandatory; the general-purpose
  engine does not impose it.

## The 3.7 honesty limit and phasing

The boundary's declared surface — the reference inventory — is enforced by
PPE regardless of deployment shape, and is the part that extends to shared
gateways. The non-declared per-process surface (D8) is what
one-tenant-per-gateway makes safe: per-process resources serve exactly one
tenant. The human definition says the boundary "spans to the non-declared
resources instantiated by the runtime as well … [which] implies changes in
the core Praxis repo beyond the PPE only. We are not doing that in Phase
1."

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
cover: tenant-keyed caches and counters, per-tenant or tenant-blind
connection pools, tenant-attributed log outputs (the observability issue
carries the log dimension). The metadata cache already partitions by
scope, which is the shape to generalise. The `tenants:` map details — keyed
by tenant id or by scope value, how the host delivers the resolved tenant
— are parked until the per-request isolation prerequisite lands.

## Worked example

The fixture below is the artifact, not an illustration of one: its
path-bearing references are repo-relative (`tests/fixtures/team-alpha/…`),
resolved the way PPE resolves them, and its `trusted.files` entries match,
so the boundary arithmetic is exercised, not gestured at. A deployment
lowers the same entries onto its own tree (e.g. `/etc/ppe/team-alpha`);
only the prefix differs, not the arithmetic. Every spelling not marked
NEW is loadable against today's PPE; where it lands and how it is loaded
is the [validation plan](#validation-plan).

<!-- validate: fragment -->
```yaml
# Worked example: a tenant-bound document for gateway team-alpha-gw.
# Paths are repo-relative so the fixture loads cold in tests (plan below); a
# deployment lowers the same entries onto its own tree (e.g. /etc/ppe/team-alpha)
# — only the prefix differs, not the arithmetic.
engine_settings:
  dispatch: policy
  require_tenant: true            # NEW (D7) — this host refuses unbound documents

tenant:                           # NEW (issue #317) — the boundary (D1–D4)
  id: team-alpha
  trusted:
    issuers:
      - https://sso.example.com/realms/agents   # string form: trusted, no ceiling
      - issuer: https://sso.example.com/realms/partners   # map form (D3)
        groups:                   # exact names; checked on subject.roles/.teams,
                                  # which the default mapper populates (D3)
          - partner-support
          - partner-billing
    endpoints:
      - https://sso.example.com            # jwks / token / introspection endpoints
      - https://maas-api.example.com       # API-key validation service
      - https://vault.example.com:8200     # vault secret provider
      - https://metadata.example.com       # metadata PIP
      - valkey.internal:6379               # session store (authority form)
    files:
      - tests/fixtures/team-alpha           # attribute files, directories, secret files
  secrets:
    allowed:                               # names however spelled (D4)
      - llmd_api_key                       #   a secrets.values name
      - account-api-token                  #   a secrets.values name
      - PPE_INTROSPECT_SECRET              #   a legacy env_var secret source name
      - PPE_TAINT_VALKEY_PASSWORD          #   the session store's env password name
  identity_binding:                        # NEW (D5) — enforcement is 6.4's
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
    local: { kind: file, base_dir: tests/fixtures/team-alpha/secrets }   # base_dir ⊆ trusted.files (inventory #33)
    vault-prod:
      kind: vault
      address: https://vault.example.com:8200                      # address ⊆ trusted.endpoints
      auth: { method: kubernetes, role: ppe }
  values:                                  # declared ⊆ secrets.allowed (D4)
    llmd_api_key: { provider: local, ref: llmd-api.key }
    account-api-token: { provider: vault-prod, ref: secret/team-alpha/account-api#token }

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
                                            # — the binding's directory-sourced claim;
                                            # a record without it denies (on_absent: deny)

  - name: workday-oauth
    kind: delegator/oauth
    hooks: [token.delegate]
    capabilities: [perform_http, read_inbound_credentials, write_delegated_tokens]
    config:
      token_endpoint: https://sso.example.com/realms/agents/protocol/openid-connect/token
      client_id: ppe-gateway
      client_secret_source:                          # file form: governed by trusted.files
        kind: file
        path: tests/fixtures/team-alpha/secrets/idp-client.secret

  - name: kc-introspect
    kind: oauth/introspection
    hooks: [revocation.check]
    capabilities: [perform_http, read_inbound_credentials]
    config:
      issuer: https://sso.example.com/realms/agents
      introspection_endpoint: https://sso.example.com/realms/agents/protocol/openid-connect/token/introspect
      client_id: ppe-introspect
      client_secret_source: { kind: env_var, name: PPE_INTROSPECT_SECRET }  # env name ⊆ secrets.allowed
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
                                            # URL would force credentials into userinfo —
                                            # inline material D4 refuses — so bare endpoint
                                            # + tls + referenced password shows all three
                                            # rules at once
    username: ppe-taint                     # the tenant-isolated ACL shape (elicitation docs)
    password: { env: PPE_TAINT_VALKEY_PASSWORD }   # env name ⊆ secrets.allowed (D4)
  attribute_files:
    - tests/fixtures/team-alpha/attributes/tenants.yaml   # ⊆ trusted.files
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
      scope: team-alpha-edge                # host grouping only — NOT read by the boundary (D2)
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

Properties of the design, established by two review passes over the
design and the repository:

| Property | How it holds |
|---|---|
| allowlist contract | exists ⊄ permitted at load; every allowlist defaults empty and empty permits nothing; no "absent = unconstrained" spelling |
| fail-closed defaults | absent claim denies; mismatch denies with no knob; a runtime reference outside the boundary is refused, not followed; a secrets-only reload cannot widen the boundary |
| engine-written bag key | no plugin write capability exists for `tenant.*`; client input cannot establish tenant identity; the id is never derived from `meta.scope` |
| document-level binding | the boundary is a property of the document, not a route attribute; scope cannot narrow, replace, or opt out of it |
| ingress auto-removal | every header an assertion entry targets is removed from the wire map before injection, whether or not the source resolved; the strip layer is pinned against narrowing |
| mapping-proof controls | the group ceiling and the binding claim each carry a visibility load check: an authored `claim_map`/`record_map` that blinds the check surface fails the load instead of silently voiding the control |
| canonicalisation soundness | one grammar for entries and references, normalisation applied identically to both sides; no checker/transport differential — containment is decided on a parse that agrees with what the outbound request connects to; segment boundaries for paths and URL prefixes; authority-form stores never matched by a URL entry's host |
| total inventory | 43 rows covering every reference kind, with the not-document-visible kinds named as honesty rows rather than omitted |

Residual limits, stated rather than papered over: the non-declared
per-process surface is outside this boundary and is what the
one-tenant-per-gateway deployment model covers (D8); within-Vault path
isolation remains Vault policy's job — an out-of-tenant Vault `ref` passes
both checks and is stopped by Vault policy at read time, which stops
startup, i.e. fail-closed at initialization, not rejection at admission;
and the trust anchor is the config channel's provenance, which
`require_tenant` raises the bar on but cannot close (D7).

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
falling back to global settings — re-declaration without checking is
worse than none. The allowlist contract instead gives the control plane a
clean lowering target whose failures are loud.

### Namespace or naming-convention secret ownership

Rejected. PPE is host-agnostic: it sees file, env, and vault references,
not Kubernetes objects. A naming convention is a soft boundary
enforceable only by discipline — Kong's decK `_workspace:` field and
LiteLLM's caller-controlled `user` field are the field's own evidence
that conventions drift. Referenced-only checking was also rejected: a
declared-but-unreferenced value is still reachable, so only declaration
checking makes the reachable set equal the allowlist.

### Issuer-value translation tables

Rejected for v1. Mapping issuer-specific claim values to the canonical id
is another trust root to own and audit, and a wrong row silently re-binds
tenants. Per-issuer claim *names* plus exact match is already ahead of
the field — LiteLLM resolves claims to pre-provisioned record IDs via
database lookups, agentgateway flattens claims with no per-issuer
mapping, and Kong 2.x allows a single OIDC issuer per gateway.
Translation stays an open question.

## Implementation breakdown under #316

| Sub-task | Issue | Owns |
|---|---|---|
| 6.2 admission-time boundary validation | [#366][issue-366] | the load-time checks: every inventory row with a load check, the D3–D6 MUSTs, ceiling and claim visibility, error shapes, the strip superset rule |
| 6.3 runtime boundary enforcement | [#367][issue-367] | the runtime re-checks: discovered `jwks_uri`, redirect refusal before the hop, the `tenant.*` violation code |
| 6.4 identity binding | [#368][issue-368] | binding enforcement and spoofed-header handling: coverage walk enforcement, the `tenant.id` assertions source, ingress protection |
| 6.5 tenant-enriched observability | [#369][issue-369] | canonical tenant attribution on logs, traces, metrics, audit |
| 6.6 isolation evidence | [#370][issue-370] | the test harness proving the boundary, including the negative fixtures (out-of-tenant file path fails the load; out-of-tenant Vault `ref` fails startup) |

The future-capability seam (6.7, [#371][issue-371]) keeps a documented,
stable place to read tenant facts without building the out-of-scope
capabilities on them.

## Validation plan

Two tiers, following the repository's existing conventions. When
implemented, the fixture lands at `crates/ppe-core/tests/fixtures/` beside
`assertions_worked_example.yaml` — which unit tests load with
`include_str!` and zero external dependencies — with its companion tree
`crates/ppe-core/tests/fixtures/team-alpha/` (the attribute file, the
client-secret file, the secrets directory). One file, loaded, never
transcribed.

- **Cold load** (default test pass; no network, no `initialize()`): the
  loader test runs the fixture through the real config walk — document
  parse, plugin construction, session-store build, boundary validation,
  including the matching rules' negative cases (encoded-traversal
  references — `/api/%2e%2e/admin` and its double-encoded spelling
  `/api/%252e%252e/admin` — the path-parameter spelling
  `/api/..;x/admin`, and the repeated-separator spelling `/api//admin`
  — fail the load).
  The cold tier needs the two path-bearing files present in-repo; the
  test setting the two environment variables the fixture names
  (`PPE_TAINT_VALKEY_PASSWORD` — the store password resolves during the
  config walk — and `PPE_INTROSPECT_SECRET`); and a test host that
  registers the Vault provider behind the `secrets-vault` feature.
  Nothing else touches the network at load: JWKS and discovery fetches
  happen at plugin `initialize_with()` (an unreachable IdP still loads
  the plugin), the Valkey store connects lazily, and secret values are
  read at `initialize()` — shape is checked at load without contacting a
  backend.
- **Live-gated** (`#[ignore]` + env vars, the Valkey/Keycloak/Vault suite
  convention): `initialize()` and request-path exercises against real
  backends (`VALKEY_TEST_URL`, `PPE_KEYCLOAK_URL`, `VAULT_*`), including
  the out-of-boundary JWKS refusal and the negative fixtures for the
  epic's secret-isolation evidence — an out-of-tenant file path fails the
  load; an out-of-tenant Vault `ref` fails startup.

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
   overrides by issuer; an API-key or basic directory needing its own
   claim name would want a per-plugin-instance override. Deferred until a
   real deployment asks. The same deferral carries v1's two
   directory-side simplifications: per-source `on_absent` relaxation and
   per-source group ceilings.
3. **Host-wired PDP and custom-plugin targets** (inventory rows #25/#41,
   and the delegation-target seam #42): candidate seam, deliberately not
   designed here — plugin-declared target inventories at registration,
   checked against the tenant allowlists by the host; the same seam as
   D6's profile attestation.
4. **Tenant-attribution header hygiene at load**: should the load alarm
   when a tenant-bound document neither asserts nor strips common
   tenant-attribution header names? A curated list would itself be a soft
   boundary — the tension is the point.
5. **`tenants:` map details** (D2): keyed by tenant id or by scope value;
   how the host delivers the resolved tenant. Parked until the
   per-request isolation prerequisite lands.
6. **Control-plane-signed config** (D7): a load-time
   signature-verification seam; affects hosts more than the document
   model.
7. **Canonical-id values outside DNS shapes**: where a binding must equal
   a shared issuer's claim values, those values may not be DNS-shaped at
   all (for example `ns-a/team-alpha`, with a slash). The v1 charset is a
   rendering-safety rule — no whitespace or control characters, bounded
   length — expressed as the RFC 1123 subdomain shape; if a real
   deployment needs claim-shaped ids beyond it, revisit defining the
   charset directly by the rendering rule rather than by the DNS shape.
8. **Cross-document tenant agreement in one process**: one Praxis config
   can carry several `policy` filters, each with its own PPE document,
   and a tenant may own several gateways; v1 expects every document in
   one process to declare the same `tenant.id`, but each engine is
   isolated and cannot see the others. The seam exists
   (`PolicyEngine::tenant_id()`, D9); the open decision is whether the
   host should refuse to run documents with differing tenant ids in one
   process — D8's shared non-declared surface (transport, pools, caches)
   is exactly what a mixed-tenant process would violate — or whether
   that stays deployment discipline. Hand-authored multi-gateway tenants
   face the same consistency question across processes, where the engine
   has no cross-document visibility at all; composition by include was
   deliberately not designed (D1: no level above the document; D7: an
   imported boundary would extend the trust anchor to the imported
   artifact) and shares its seam with signed config (open question 6) if
   ever revisited.
9. **Per-issuer group-claim declaration (ceiling residual)**: the ceiling
   polices the mapped group surfaces, and the load rules (D3) block the
   second path through the mapper's own group-source claims; an issuer
   minting group-like values in claims outside the curated mapper's
   knowledge is not policed in those spellings. A per-issuer declaration
   of group-bearing claims on the ceiling entry would close the residual
   — the mapping and exposure rules would key on the declared claims
   instead of preset knowledge — at the cost of moving IdP claim
   knowledge into the boundary section. The conservative alternative,
   designed here rather than chosen: block all non-pinned raw-claim
   exposure for ceilinged issuers — policy would see only the curated
   mapper's surfaces plus claims whose values other boundary checks
   already pin (the verified `iss`, exact-matched against
   `trusted.issuers`; the binding claim, exact-matched against
   `tenant.id`) — closing the residual without any declaration, at the
   cost of claim-based policy gating beyond the mapped surfaces for
   those issuers. It is recorded rather than adopted because it trades
   real functionality for coverage of a case whose only author is the
   operator's own exposure list, and no input has shown it exploitable
   beyond that; the choice between declaration and conservative blocking
   belongs to the maintainers. v1 requires curated mappers; revisit when
   a real issuer's group claims sit outside preset coverage.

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
