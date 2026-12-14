---
date: 2026-12-03
topic: routed-provider-credential-injection
issue: https://github.com/praxis-proxy/policy/issues/380
---

# Routed provider credential injection

## Summary

PPE becomes the single place that selects, presents and audits the provider
credential for a routed call. Praxis core gains a typed, write-once routing
decision that the praxis-ai routers publish and the `policy` filter reads. PPE
authorizes once in the body pre-read, then binds the credential the router chose
against a finite declared set. Rotated mounted-file secrets reach the wire for
requests binding after that secret is successfully refreshed, without a
restart, and praxis-ai's `credential_inject` is retired behind a migration note.

---

## Problem Frame

AI Gateway deployments authenticate to model providers with credentials the
caller never sees. Today that job is split across three components that do not
share a trust model:

- `intelligent_route` (edge) or `provider_route` (provider gateway) picks a
  candidate and writes a credential locator into four flat string metadata keys
  (`intelligent_route.credential.{strategy,name,namespace,key}`).
- praxis-ai's `credential_inject` reads those keys, looks the triple up in its
  own credential list, strips caller credentials and sets one header. It is the
  only component that rotates a mounted-file credential without a restart.
- PPE authorizes the request and can inject a `secret.<name>`, but the secret
  is fixed when the config loads. It cannot follow the routing decision, has no
  `Bearer` presentation, and its rotation reaches the wire only if the host
  calls `refresh_secrets()`, which Praxis never does (praxis#1597). Praxis also
  registers only the `env` provider (praxis#1409).

Credential handling therefore lives outside the policy engine that is meant to
own authentication, audit and the tenancy boundary (#316). It also rests on a
weak contract:

- Any filter can write the credential keys. The core `json_body` filter can
  extract a body field into any metadata key an operator names, so a
  configuration mistake lets the caller choose the injected credential.
- The cluster and the credential reference are written separately and can
  diverge, sending one provider's key to another.
- "No keys" means both "this route needs no credential" and "the router never
  ran or its write was rejected".
- The Praxis core `policy` filter would have to hard-code praxis-ai string
  constants to read them.

There is also an ordering constraint. On `llm:` policies the `policy` filter
evaluates in the StreamBuffer body pre-read, which runs before any filter's
`on_request`. Routing decides in `on_request`. So PPE decides before the
provider is known.

Intelligent routing (ranking, admission, session affinity, failover, two-tier
edge to provider hops) must be preserved. The edge never forwards a credential
reference to a provider gateway, so the credential is always bound by the
gateway that makes the final provider hop.

---

## Actors

- A1. Provider Admin: declares provider secrets, mounts them, rotates them.
- A2. Tenant Admin / policy author: decides which callers and routes may use
  which declared credentials.
- A3. Routing filter (`intelligent_route`, `provider_route`): chooses the
  candidate and publishes the routing decision.
- A4. Praxis `policy` filter: holds the PPE decision, reads the routing
  decision, calls bind, applies header changes, drives secret refresh.
- A5. PPE: authorizes, produces the credential plan, binds, audits.
- A6. Caller: sends a request with its own credential, which must never reach
  the provider.

---

## Key Flows

Two independent axes describe a credential:

- **Selection:** static when the matched PPE route names the secret (F2),
  dynamic when a router picks the provider after the decision (F1).
- **Variance:** fixed when a route always yields the same credential, per
  caller when request attributes beyond the route (identity, subscription,
  other metadata) choose among credentials.

This work covers three of the four combinations. Static and fixed is F2.
Dynamic and fixed is F1. Dynamic and per caller is F1 plus narrowing among
rows that share a reference (R7, R10, AE15). Static and per caller is
expressed today only by separate routes, and is out of scope here.

- F1. Routed credential (primary)
  - **Trigger:** an `llm:` request on a chain with a router and a `policy`
    filter placed after it.
  - **Actors:** A6, A4, A5, A3
  - **Steps:**
    1. Body pre-read: `policy` evaluates. PPE authorizes and, on allow,
       returns a sealed credential plan (the declared secrets this request may
       bind, their presentation, the strip set).
    2. Request phase: the router selects a candidate and publishes the routing
       decision (cluster, candidate, credential requirement, decided by,
       overlay revision). In a pipeline using upstream binding, the same
       publication also creates `BoundUpstream` for that cluster; the executor
       freezes it before branches or later filters run.
    3. `policy.on_request` checks that the decision, `ctx.cluster` and any
       `BoundUpstream` name the same cluster, then hands the credential
       reference and the plan to PPE bind. A mismatch rejects before injection.
    4. PPE matches the reference against the plan and checks the router's
       strategy claim. It then dispatches the `credential.bind` hook, whose
       plugins see the reference and the mapped secret name, never the plan's
       handles, and may deny. Finally it reads the current secret bytes and
       returns the header changes, or a denial.
    5. `policy` strips caller credentials and sets exactly one provider
       credential header, or rejects.
  - **Outcome:** the upstream sees only the provider credential the router
    chose, from the declared set, presented as policy configured.
  - **Covered by:** R1-R11, R13-R18

- F2. Static credential (no dynamic routing)
  - **Trigger:** a model-matched PPE route names its secret directly.
  - **Steps:** PPE injects at decision time, as `secret.<name>` does today,
    with the same presentation, strip and secrecy rules. No bind step.
  - **Covered by:** R8, R11, R12, R18

- F3. Rotation
  - **Trigger:** the kubelet swaps a projected secret file.
  - **Steps:** the Praxis host observes the change (file watch) or its refresh
    interval fires, calls `refresh_secrets()` off the request path. Binds after
    that secret is successfully refreshed read the new bytes. Before that
    refresh, binds may use the last good value; already-bound requests keep
    their bytes.
  - **Covered by:** R15, R19

```text
 pre-read            request phase (chain order)
 --------            -----------------------------------------------------
 policy              router                         policy.on_request
   PPE decide  --->    select candidate      --->     read RouteDecision
   = allow + plan      publish RouteDecision          PPE bind(plan, ref)
   (single-use, in     (write-once, sets              -> strip + 1 header
    filter_state)      cluster and optional binding) -> or deny
```

---

## Requirements

**Routing decision contract (Praxis core, published by praxis-ai)**

- R1. Praxis core defines a typed routing decision record that carries the
  narrow, trust-relevant set: selected cluster, candidate identifier,
  credential requirement, which router decided, and the overlay revision when
  one exists. It is extensible without breaking existing writers.
- R2. The record is write-once per pipeline run, and publishing it also sets
  the selected cluster, so the upstream and its credential come from one
  record. A request is one run, except that each step of an
  `iterative_request_router` is its own run and starts without a decision.
  It is not addressable by name through generic filter metadata, so no
  config-driven filter can write or overwrite it. In a pipeline using upstream
  binding, one core publication API also publishes `BoundUpstream` for the
  same cluster with catalog-resolved application metadata. All validation
  precedes mutation: a duplicate decision or conflicting existing binding
  rejects without changing either record or `ctx.cluster`. The executor
  freezes the binding immediately after publication, before branches or later
  filters. Before credential injection, Praxis verifies that the decision,
  `ctx.cluster` and any `BoundUpstream` agree; a mismatch rejects.
- R3. The credential requirement distinguishes "this route needs no
  credential" from "no routing decision exists". When a decision requires a
  credential on a route whose policy did not opt in, the `policy` filter
  strips caller credentials and rejects with `credential.route_not_enabled`
  (503), so a caller credential never reaches the provider there.
- R4. The credential reference is a typed value whose only variant today is a
  Kubernetes secret locator (name, namespace, key). The publisher validates it
  once, with bounded lengths and the respective Kubernetes rules for Secret
  names, namespaces and Secret data keys. Valid keys such as `API_KEY` must be
  accepted.
- R5. Pipeline validation refuses, at config load, a chain with more than one
  routing-decision publisher, or a chain whose credential bind point runs
  before its publisher. When the chain also uses upstream binding, the same
  router must publish both records and participate in the existing freeze and
  no-rebind checks; a separate upstream-binding publisher is refused. Pipelines
  that do not use upstream binding require only `RouteDecision`.
- R6. `intelligent_route` and `provider_route` publish the record. Until
  `credential_inject` is removed they also keep writing the legacy string
  keys; afterwards the keys become a read-only projection for logs (locators
  only, never values).

**PPE credential entry**

- R7. A request assertion can declare one routed provider credential: an
  explicit table mapping credential references to declared `secrets.values`
  names. The selectable set is exactly that table. A reference is never
  resolved as a provider path. The pairing of a reference with a secret is the
  operator's assertion, and PPE does not verify it: a row that pairs the
  OpenAI reference with the Anthropic key sends that key to OpenAI. The audit
  record therefore carries the reference, the secret's provider kind and,
  for the bundled `env`, `file` and `vault` kinds, its provider ref, so a
  mispairing is visible afterwards. A custom provider's ref is opaque and can
  embed a token, so for other kinds the record carries a SHA-256 fingerprint
  of the ref instead, which still shows a mispairing by comparison. For
  `file` secrets, load warns when the provider ref does not end in
  `<name>/<key>`. Each row also lists the clusters its credential may be sent
  to, and bind denies any other destination. A reference may appear in
  more than one row, each with its own secret and the same presentation, so
  that per-caller narrowing (R10) chooses between them. Bind proceeds only
  when narrowing leaves exactly one of those rows.
- R8. PPE configuration owns presentation: `Authorization: Bearer <secret>`,
  or the raw secret in a named header (default `x-api-key`). Bearer always
  targets `authorization`. Transport-controlled and hop-by-hop names, and
  `authorization` as an API-key header, are refused at PPE load. Each host
  refuses its own reserved prefixes (Praxis: `x-praxis-`, `x-mcp-`) when it
  builds the filter, since PPE cannot know every host's prefixes.
- R9. The router's strategy is a checked claim. When it disagrees with the
  configured presentation, bind denies.
- R10. Policy can narrow the selectable set per route or per caller, never
  widen it. This is the hook for #316's authorised-secrets boundary. Caller
  facts include what the metadata phase fetched before authorization, such as
  a subscription resolved from an API key, so a subscription can limit which
  provider credentials its callers reach.
- R11. Caller credential headers (a configured strip set, any header a
  presentation targets, and `authorization` and `x-api-key` always) are
  removed before
  injection, whether bind succeeds, denies, or the decision itself denied.
  The upstream request carries exactly one provider credential header, or
  none when the route allows uncredentialed candidates and the router picks one
  (off by default).
- R12. A model-matched route can name its secret directly (static mode), with
  the same presentation, strip and secrecy rules, and no bind step.

**Decide then bind**

- R13. An allow decision whose route declares a routed credential yields a
  sealed credential plan. Only the host that received it can bind it; plugins
  and other filters cannot read, copy or forge it. Binding consumes it.
- R14. Bind takes the plan and a host-supplied credential selector and returns
  either the header changes or a denial. It dispatches a `credential.bind`
  hook, whose built-in step does the binding. That step does no I/O: it reads
  the secret's current bytes from memory at bind time. Plugins attached to the
  hook see the selector and the mapped secret name, never the plan or its
  handles, and can deny through the usual violation path. Which plugins run is
  a `credential_bind:` step list on `global`, groups and routes, layered like
  `revocation:`, so they run in policy dispatch mode. The steps carry no
  `when:` conditions. Steps run only in modes that cannot modify the payload
  (`concurrent`, `audit`, `fire_and_forget`), and load refuses `sequential`
  and `transform`: a serial chain hands a modification to the next plugin
  before bind could reject it. Only `concurrent` steps can deny: each must
  set `on_error: fail`, so a plugin that faults denies rather than lets the
  bind through. `audit` and `fire_and_forget` steps observe only; the
  executor does not enforce their violations, so a plugin meant to deny must
  run as `concurrent`. No APL phase runs on the hook.
- R15. A plan binds against the policy snapshot it was decided on, including
  its `credential_bind:` steps, even if the policy or secret declarations
  reload between decide and bind.
- R16. A host that already knows the reference when it evaluates (plain HTTP
  routes, other hosts) can bind in the same call.
- R17. Bind denials carry documented codes that separate configuration faults
  from authorization denials: reference not declared, reference outside the
  caller's allowed set, reference ambiguous after narrowing, destination
  cluster not allowed for the credential, strategy mismatch, routing decision
  missing when a credential is required, secret unavailable, a
  `credential.bind` plugin's denial, and a blocking `credential.bind` plugin
  that failed or did not run. Nothing is forwarded on denial.

**Rotation, secrecy, migration**

- R18. Secret values never appear in metadata, traces, error bodies, audit
  records or the effective-policy artifact. The decision log records the
  declared secret name and the bind outcome. The artifact shows the selectable
  set and each presentation.
- R19. With the Praxis host, a rotated mounted-file credential is used by
  requests binding after a successful refresh of that secret in the engine
  that binds, without restart or disruption of already-bound requests. The
  guarantee covers the handle a plan holds: after `reload_secrets` repoints a
  secret, a plan decided before the reload keeps the old handle (R15) and
  binds its bytes, and only plans decided after the reload see the new
  source. A host
  that runs more than one engine refreshes each one, and a refresh in one
  engine says nothing about another's copy (#420). Binds between the file swap and
  that refresh may use the last good value. The host registers the `file`
  provider and calls `refresh_secrets()` on an interval and on file change,
  off the request path.
- R20. A migration note maps every `credential_inject` field to its PPE and
  Praxis equivalent or records why it is not carried over. `credential_inject`
  is removed from the example chains, except those that resolve references
  from a projected mount, which keep it until PPE can onboard a reference
  without a reload, and an iterative router step that cannot run `policy`. Its
  source also stays until the praxis-ai FIPS build, which excludes the
  `policy` filter, has a replacement.

---

## Acceptance Examples

- AE1. **Covers R1, R7, R8, R11, R14.** Given one route serving two candidates
  that reference `openai-provider/token` (bearer) and
  `anthropic-provider/api-key` (`x-api-key`), when the router selects each in
  turn, the upstream receives `Authorization: Bearer <openai>` in the first
  case and only `x-api-key: <anthropic>` in the second. The caller's
  `Authorization` never reaches the upstream.
- AE2. **Covers R7, R17.** Given a reference that maps to no entry in the
  table, bind denies with the "reference not declared" code and nothing is
  forwarded.
- AE3. **Covers R10, R17.** Given a route that narrows the set to
  `anthropic_provider`, when the router selects the OpenAI candidate, bind
  denies with the "outside allowed set" code, even though the reference is
  declared globally.
- AE4. **Covers R9.** Given a declared bearer presentation, when the router
  claims `apikey`, bind denies.
- AE5. **Covers R3, R17.** Given a route that declares a routed credential,
  when no routing decision is published, the request is denied. Given a route
  with no credential entry, the request proceeds unchanged unless the router
  publishes a decision that requires a credential, which is rejected with
  `credential.route_not_enabled` after caller credentials are stripped.
- AE6. **Covers R2, R6.** Given a `json_body` filter configured to extract a
  body field into `intelligent_route.credential.name`, the bound credential
  is unaffected: bind reads only the typed record.
- AE7. **Covers R5.** Given a chain with two routers that both publish, or
  with `policy` placed before the router, the configuration fails to load.
- AE8. **Covers R11.** Given a policy deny, caller credentials are still
  stripped and no provider credential is injected.
- AE9. **Covers R15, R19.** Given a projected file swapped mid-flight, a
  request already bound keeps its bytes. A bind before that secret's successful
  refresh may use the old bytes; binds after it use the new bytes, with no
  restart.
- AE10. **Covers R12.** Given a static route naming `openai_provider` with
  bearer presentation and no router, the upstream receives the bearer header
  from the decision alone.
- AE11. **Covers R2, R5, R14.** Given a routed credential chain that also uses
  upstream binding, publication sets `RouteDecision`, `ctx.cluster` and
  `BoundUpstream` to the same cluster, and freezes the binding before branches
  run. A conflicting publication leaves all three unchanged. Any later
  disagreement is rejected with `credential.cluster_mismatch` before PPE bind
  or credential injection; nothing is forwarded.
- AE12. **Covers R10.** Given a caller whose API key resolves, in the metadata
  phase, to a subscription that APL narrows to `anthropic_provider`, when the
  router selects the OpenAI candidate, bind denies with the "outside allowed
  set" code. A caller on another subscription binds the OpenAI credential.
- AE13. **Covers R14.** Given a `concurrent` plugin on `credential.bind`
  that denies one mapped secret name, bind returns that plugin's violation and nothing is
  injected. The plugin's payload carries no secret bytes or handles. A
  `credential_bind:` step in `sequential` or `transform` mode, or a
  `concurrent` step without `on_error: fail`, fails to load.
- AE14. **Covers R7.** Given a row whose reference is
  `openai-provider/token` and whose `file` secret ref is
  `anthropic-provider/api-key`, load warns naming the row, and each bind's
  audit record shows both the reference and the provider ref.
- AE15. **Covers R7, R10, R17.** Given two rows for `openai-provider/token`,
  mapped to `openai_basic` and `openai_premium`, and APL that narrows by the
  caller's subscription to one of them, a basic caller binds `openai_basic`
  and a premium caller binds `openai_premium` for the same router choice. A
  caller whose policy narrows to neither denies with the "outside allowed set"
  code. A caller left with both denies as ambiguous.

---

## Success Criteria

- An AI Gateway chain runs `intelligent_route` (or `provider_route`) followed
  by `policy`, with no `credential_inject`, and meets the #380 acceptance
  criteria, including no-restart rotation with the Praxis host.
- A security reviewer can read one PPE document and enumerate every
  credential the gateway can inject, for which routes and callers, and in
  which header.
- No configuration of a generic filter can change which credential is bound.
- `ce-plan` can split the work across PPE, Praxis core and praxis-ai without
  inventing product behavior, deny semantics or migration rules.

---

## Scope Boundaries

- Verifying that the selected candidate satisfies PPE's routing constraints
  (`CandidateConstraintExtension`). The typed record makes it possible using
  only the candidate identifier; document it as an optional extension.
- Bounded staleness for refreshed secrets (#375).
- A typed praxis-ai route attribution record for metering and observability.
- Non-Kubernetes credential reference variants.
- Fixing #302 itself (a dependency, tracked there).
- Presentation scheme for delegated tokens (#139).
- AWS SigV4 (#381) and cloud-provider access tokens (#382). See "Room for
  cloud provider credentials" under Key Decisions for how they attach later.
- More than one provider credential per pipeline run, including a filter that
  calls several destinations in one request, such as the MCP broker's
  `tools/list` fan-out (praxis-proxy/ai#2191). See Outstanding Questions.
- Retiring or reshaping `provider_route`.
- Onboarding a new provider credential without restart (rotation of existing
  ones is in scope).

---

## Key Decisions

- **Decide then bind, not a second evaluation.** PPE authorizes once, before
  any provider is chosen, and binding is a narrow check over a finite set.
  A second post-routing evaluation would double hot-path cost and split the
  decision log; reordering routing before policy would authorize after a
  provider is chosen; letting PPE choose the provider duplicates the router.
- **Bind is a hook with a built-in step, not a separate entry point.** Bind is
  the first moment PPE learns which provider the router chose. Running it as
  the `credential.bind` hook, the way `revocation.check` is a hook with a
  built-in checker, lets plugins (audit, per-provider quota, revocation) act
  on the real choice through the existing deny and audit paths. The hook is
  unphased, so it is not a wire boundary and assertions do not run on it.
  With no plugin attached, the cost is the built-in step alone.
- **Policy conditions belong before routing, not at bind.** A rule that
  combines a caller fact with the credential ("tenant acme may not use the
  OpenAI provider") is a `when:` plus `restrict` narrowing in
  `pre_invocation`, and bind refuses anything outside the narrowed set. That
  form can also steer a router that reads the constraint, instead of refusing
  its choice afterwards. So `credential_bind:` steps take no `when:`, and no
  `post_routing:` APL phase is planned. Add one only for a real case that
  narrowing before routing cannot express.
- **Room for cloud provider credentials.** SigV4 (#381) and cloud access
  tokens (#382) are out of scope, but the shapes here must admit them
  without a second mechanism:
  - A mapping row names its credential through a tagged source. `secret:` is
    the only variant now. A minted access token (GCP ADC, Entra ID client
    credentials) is a later variant: a token source refreshed and cached off
    the request path, read from memory at bind, and presented as bearer.
  - `present:` is an enum. SigV4 is a later variant, but it differs in kind:
    it signs the final request (method, path after rewrites, query, `Host`,
    body hash) and sets several headers. It needs the final request at bind
    time, which the `credential.bind` hook payload can carry and a plan
    decided before routing cannot. R11's "exactly one provider credential
    header" then reads as "exactly one provider credential presentation".
- **A subscription selects a credential by narrowing.** The router knows
  the provider, not the caller's subscription, and PPE knows the
  subscription after the metadata phase. So two rows may share a reference,
  and per-caller narrowing picks the row: the router never needs to see
  subscriptions, and the selectable set stays the finite table. When more
  than one row survives narrowing, bind denies rather than guess.
- **Bind in the `policy` filter's own `on_request`.** The same filter instance
  already runs in the pre-read and in the request phase, and `on_request`
  after the router is exactly where `credential_inject` works today. No new
  Praxis phase is needed.
- **Typed routing decision instead of string metadata keys.**

  | | String metadata keys | Typed routing decision |
  |---|---|---|
  | Who can write | Any filter, including config-driven `json_body` extraction | Only the declared publisher, once |
  | Cluster and credential | Written separately, can diverge | One record sets both |
  | No credential vs no decision | Indistinguishable | Explicit |
  | Validation | Every reader re-parses four strings | Writer validates once |
  | Dependency direction | Core reads praxis-ai constants | praxis-ai writes a core type; PPE gets its own selector |
  | Misordering | Request-time 503 | Config-load error |

  The credential is a security boundary; its source must be unforgeable and
  checked before traffic flows. PPE stays host-neutral: it receives a
  credential selector, so another host can feed it from anywhere.
- **Narrow record.** A field belongs if a wrong value causes security harm or
  breaks audit (cluster, candidate, credential, decided by, overlay revision).
  Ranking, admission, session and attribution data stay in praxis-ai, which
  owns AI routing semantics. Starting narrow keeps the core type stable and
  adding fields later is non-breaking.
- **One publication for both routing records.** `RouteDecision` carries the
  selected candidate and credential requirement; `BoundUpstream` carries the
  logical cluster and its configured application metadata. When a pipeline
  uses both, one core API publishes them from the same routing event and
  reuses the executor's existing binding freeze. The policy filter checks
  agreement before calling PPE bind. This preserves the existing binding
  lifecycle while adding credential-specific routing facts.
- **Kubernetes triple as the only reference variant (A4).** No producer or
  overlay change, keeps the namespace dimension for tenancy, and PPE sees a
  generic kind plus fields. An explicit mapping table beats matching against
  provider locators: it is auditable on its own, and moving a secret between
  stores is a one-line PPE change.
- **PPE owns presentation (B1).** Which header carries a credential is a
  security property; it lives with the policy. The router's strategy is a
  claim PPE checks.
- **Missing decision denies when a credential is required.** This changes
  `credential_inject`'s skip-on-absence behavior deliberately; absence can no
  longer silently forward a request without its provider credential.
- **Inline credential values are not carried over.** Config would hold the
  bytes. The migration note records this.

---

## Dependencies / Assumptions

| Repo | Work |
|---|---|
| praxis-policy | Credential entry, presentation prefix, plan and bind, deny codes, hop-by-hop refusal, audit and artifact output, static mode |
| praxis (core) | Typed routing decision and publish API, pipeline validation, `policy` filter bind in `on_request`, `file` provider registration (praxis#1409), refresh driver (praxis#1597) |
| praxis-ai | Routers publish the typed record and dual-write legacy keys; `credential_inject` retirement; example chains |

- #302 (`file` provider symlink-swap containment) must land before Praxis
  registers the `file` provider.
- #291 now lets secret declarations reload without replacing policy. R15
  assumes a plan survives that; the interaction with the mapping table is a
  planning question below.
- #384 (plugins reading granted secrets) is independent; routed credentials
  grant nothing to plugins.

---

## Outstanding Questions

### Deferred to Planning

- [Affects R17][Technical] Map each deny code to an HTTP status. Proposal:
  configuration faults (not declared, strategy mismatch, decision missing,
  secret unavailable) as 503; authorization denial (outside allowed set) as
  403.
- [Affects R13, R14][Needs research] Confirm `ctx.extensions` values survive
  from the StreamBuffer pre-read to `on_request`, and that the `policy` filter's
  `on_request` runs on `llm:` routes.
- [Affects R2, R5][Technical] How Praxis declares a routing-decision publisher
  and validates ordering, including branch chains.
- [Affects R15][Technical] Behavior when `reload_secrets` (#291) removes or
  repoints a secret the mapping table names: refuse the reload, or deny bind.
- [Affects R13][Technical] How the sealed plan is exposed through the facade so
  only the receiving host can bind it.
- [Affects R6, R20][Technical] How long routers dual-write legacy keys, and
  which consumers read them besides `credential_inject`.
- [Affects R16][Technical] Bind for plain HTTP requests that never enter the
  pre-read.

### Still Open

- [Affects R13, R14][Technical] **One bind per destination.** The MCP broker
  calls several servers in one request, during the body pre-read, each with
  its own credential (praxis-proxy/ai#2191). Not needed for this work, but the
  API must not rule it out:
  - the selector stays `#[non_exhaustive]`, so a destination can be added;
  - bind stays an engine method that takes the plan, so a per-destination
    form (bind once per destination, each destination at most once) is
    additive and keeps single use per destination;
  - the callout filter asks the `policy` filter to bind through a core API;
    it never holds the plan, so R13 holds;
  - the plan must exist before the first callout, so `policy` decides in
    the pre-read ahead of the broker, and pipeline validation (R5) checks
    that order.

  On the Praxis side, `RouteDecision` stays write-once, one per pipeline run
  (R2).
  A filter with several callouts publishes one per-destination decision per
  callout, never a second `RouteDecision`.
- [Affects R11][Technical] **Pre-read removals are pending.** In Praxis,
  header removals made in the pre-read apply when it ends. A later filter's
  pre-read hook still sees the caller's credential in `ctx.request.headers`
  (only `pending_header_value` shows the removal). It never reaches the
  provider upstream, but in-process filters can read it, and a pre-read
  callout that copies request headers could send it to its destination.
  Tracked in praxis-proxy/praxis#1794: apply pre-read removals immediately,
  or have callouts read the pending view. Until it is fixed, document that pre-read filters after `policy` must not forward the
  caller's credential headers.
