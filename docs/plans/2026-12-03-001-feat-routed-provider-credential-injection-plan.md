---
title: "feat: Routed provider credential injection"
type: feat
status: active
date: 2026-12-03
origin: docs/brainstorms/2026-12-03-routed-provider-credential-injection-requirements.md
---

# feat: Routed provider credential injection

**Target repos:** `praxis-policy` (this repo, PPE), `praxis` (Praxis core), and
`praxis-ai`. Paths are repo-relative and prefixed with the repo name when they
are not in this repo.

## Summary

The work lands in three ordered phases.

1. **PPE.** It extends assertions with a PPE-owned presentation and a routed
   credential block. An allow decision returns a sealed credential plan that
   holds live secret handles. Bind, the built-in step of a new
   `credential.bind` hook, turns it into header changes or a coded denial.
2. **Praxis core.** It adds a typed, write-once `RouteDecision`, with pipeline
   checks integrated with upstream binding. In pipelines using both records,
   one core API publishes the decision and `BoundUpstream` for the same
   cluster, then the executor freezes the binding. The `policy` filter checks
   cluster agreement and binds in its own `on_request`. Separately, the filter
   registers the `file` provider and drives `refresh_secrets()` (implemented
   ahead of this plan by praxis#1737 and praxis#1738; see U7).
3. **praxis-ai.** The routers publish the typed decision. The Anthropic
   translator moves off the string keys. `credential_inject` is deprecated
   and refused alongside a binding policy. This plan does not delete it (see
   Deferred to Follow-Up Work).

---

## Problem Frame

Provider credentials are selected by praxis-ai routers and injected by a
separate AI filter, outside the policy engine. They travel through forgeable
string metadata, and they rotate only in that filter. PPE decides in the body
pre-read, which runs before routing, so it cannot see the router's choice today.

See origin: `docs/brainstorms/2026-12-03-routed-provider-credential-injection-requirements.md`.

---

## Requirements

Requirements are carried from the origin. The IDs match the origin's.

- R1-R6. The typed routing decision contract: a narrow record, write-once,
  explicit "no credential", a typed Kubernetes reference, single publisher with
  ordering checked at load, routers publishing with a dual write of the legacy
  keys, and shared publication with `BoundUpstream` when the pipeline uses it.
- R7-R12. The PPE credential entry: an explicit mapping table, PPE-owned
  presentation with header refusal, a checked strategy claim, narrowing only,
  strip with exactly one header, and static mode.
- R13-R17. Decide then bind: a sealed single-use plan, bind as a hook with a
  built-in step that does no I/O,
  snapshot pinning, same-call bind, and documented deny codes.
- R18-R20. Secrecy and audit, no-restart rotation with the Praxis host, and a
  migration note.

**Origin actors:**
- A1 Provider Admin
- A2 Tenant Admin / policy author
- A3 Routing filter
- A4 Praxis `policy` filter
- A5 PPE
- A6 Caller

**Origin flows:** F1 (routed credential), F2 (static credential), F3 (rotation).

**Origin acceptance examples:** AE1-AE15. Each one is covered by the unit test
scenarios below.

---

## Scope Boundaries

These are carried from the origin:
- Checking the chosen route against `CandidateConstraintExtension`
- Bounded secret staleness (#375)
- A typed praxis-ai attribution record
- Non-Kubernetes reference variants
- Fixing #302
- The presentation of delegated tokens (#139, shipped as `scheme_prefix` on
  `delegator/oauth`)
- SigV4 (#381) and cloud-provider access tokens (#382). The mapping row and
  `present:` are shaped so both attach later (see Key Technical Decisions)
- Binding once per destination for a filter with several callouts in one
  request (the MCP broker, praxis-proxy/ai#2191)
- More than one credential per pipeline run (each IRR step is its own run)
- Reshaping `provider_route`
- Onboarding a new credential without a restart

### Deferred to Follow-Up Work

- **Hop-by-hop refusal for every existing assertion entry.** It changes how
  current configs load, so it needs its own issue and a CHANGELOG `Changed`
  entry.
- **Narrowing that #384 ignores on the delegate, authentication and elicitation
  dispatch paths.** Tracked from the #384 review; it is independent of this
  work.
- **`token_quota` reads non-credential `intelligent_route.*` and
  `provider_route.*` keys.** Those keys keep being written. Migrating it to
  typed data goes with the deferred praxis-ai attribution record.
- **Whether `model_to_provider` publishes a `RouteDecision`.** Until it does,
  a chain that uses it as the only cluster selector cannot declare a routed
  credential: the U5 check refuses it.
- **Deleting the `credential_inject` source.** This plan deprecates it and
  removes it from every example and guide that does not need projected mounts
  (see U9). Delete the code at least one praxis-ai release later, and only
  when both hold:
  - PPE can onboard a reference without a reload, which the projected-mount
    examples need;
  - the praxis-ai FIPS build has a replacement. It excludes the `policy`
    filter today and includes `credential_inject`.

  Until then the routers keep writing the legacy keys.
- **Credentials in a chain that shares one upstream binding with an
  `iterative_request_router` (IRR).** The parent owns the binding and a step may
  not publish one, so a step cannot publish a joint record. U5 refuses the
  combination. Support it when a real chain needs it.

---

## Context & Research

### Relevant Code and Patterns

**PPE**
- **Assertions pipeline**:
  - `crates/ppe-core/src/assertions/{config,source,resolved,render,apply,floor,artifact}.rs`
  - the driver, `PolicyEngine::apply_assertions` in `crates/ppe-core/src/engine.rs`
  - layered resolution in `crates/ppe-core/src/config.rs`: `assertions_layers`,
    `resolve_assertions_for_route`, `validate_assertions`,
    `dropped_inherited_assertions`
- **Pinned key tables**: `ASSERTIONS_*_KEYS` and `ConfigScope` in
  `crates/ppe-core/src/config.rs`, pinned by
  `crates/ppe-core/tests/config_key_sets.rs`.
- **Secrets**: `SecretRef` (an `Arc<SecretCell>` that refresh rewrites in place)
  and `SecretStore` in `crates/ppe-core/src/secrets/store.rs`.
- **Reload**: `reload_secrets` re-runs `validate_config` and retires old
  writers (#291).
- **Snapshots**: `PolicyEngine.runtime: ArcSwap<RuntimeSnapshot>`, holding the
  config and `Option<Arc<SecretStore>>`.
- **Host result**: `PipelineResult` (`#[non_exhaustive]`, builder-built) in
  `crates/ppe-core/src/executor.rs`. Secret provenance travels through
  `SecretHeaderProvenance` in `crates/ppe-core/src/extensions/http.rs`.
- **Deny pattern**: the `VIOLATION_*` constants and `deny_missing_assertion` in
  `engine.rs`. The host reads `details["http.status"]`.
- **Decision log**: `DecisionLog::record_warning` in
  `crates/ppe-core/src/decision.rs`.
- **APL candidate-constraint fold**: `restrict` folds into
  `CandidateConstraintExtension` in
  `crates/ppe-apl-runtime/src/candidate_constraint.rs`, and the route handler
  writes it to `Extensions.candidate_constraint`. Plugins holding
  `write_candidate_constraint` may also write that slot, and the host reads
  it. U2 mirrors the fold for per-caller narrowing, into a separate slot.
- **Facade**: the curated re-exports in `crates/ppe/src/lib.rs`.
- **Tests**:
  - `crates/ppe-core/tests/assertions_e2e.rs` (`mod secret_source`)
  - `tests/integration/tests/suite/scenarios/assertions.rs`
  - `tests/security/tests/suite/redaction.rs`
  - `tests/resilience/tests/suite/concurrency.rs`
  - `tests/utils/src/{host.rs,secrets.rs}` (`RefHost`, the `Planted` leak checks)
  - doc YAML fences are loaded by `crates/ppe/tests/docs_examples/main.rs`

**Praxis core** (checked at main `64ad60c4`)
- **Upstream-binding checks to mirror**:
  - single publisher: `check_no_rebind_after_binding`
  - consumer after publisher: `check_bound_upstream_requires_binding`
  - reachability: `binding_router_index` / `reachable_from`
  - these live in `praxis: crates/filter/src/pipeline/checks/binding.rs`
- **Protected publication and freeze**: `publish_bound_upstream` /
  `freeze_bound_upstream` in `praxis: crates/filter/src/context.rs`. Publication
  can replace an unfrozen binding; the executor freezes it after the first
  publisher. These methods are `pub(crate)`, so external routing filters need
  a core API for shared publication.
- **Capability-style filter trait methods**: `selects_cluster` and
  `binds_upstream` in `praxis: crates/filter/src/filter.rs`, with checks run
  from `praxis: crates/filter/src/pipeline/build.rs`.
- **Policy filter state**: per-request state lives in `ctx.filter_state`, keyed
  by filter id (`praxis: .../policy/request_state.rs`). The pre-read moves
  `extensions` and `filter_state` back to the request context
  (`praxis: crates/protocol/src/http/pingora/handler/request_filter/stream_buffer.rs`),
  so the plan survives to `on_request`.
- **`llm:` path**: `dispatch_llm_request` runs in the pre-read and marks
  admission complete. `on_request` then returns early
  (`praxis: .../policy/filter.rs`).
- **Header writes**: `request_headers::set/remove`
  (`praxis: .../policy/request_headers.rs`). Queued writes from `on_request` are
  applied after the pipeline.
- **Secret providers**: the bundled `env`, `file` and `vault` providers and
  host-registered ones are registered on every engine the filter builds
  (`praxis: .../policy/secret_providers.rs`). A per-filter refresher thread
  drives `refresh_secrets()` off the request path
  (`praxis: .../policy/secret_refresh.rs`). Both shipped as U7.
- **Watcher patterns**: `praxis: crates/tls/src/watcher.rs` (`CertWatcher`) and
  `praxis-ai: apis/src/credential_source/watch.rs` (`WatchRegistry`, joined on
  drop).
- **PPE dependency**: `ppe = { version = "0.8.0", package = "praxis-policy" }`
  from crates.io (`praxis: Cargo.toml`).
- **IRR steps** (`praxis: crates/filter/src/builtins/http/traffic_management/iterative_request_router/mod.rs`):
  - each step runs its own pipeline with fresh `filter_state`,
    `filter_metadata` and `ctx.cluster`, but `ctx.extensions` is carried from
    step to step. `clear_selected_application` drops the previous step's
    selection at each iteration boundary;
  - a step starts from `ctx.request.headers`. Headers queued in the parent's
    `on_request` do not reach it;
  - the IRR does not report `selects_cluster`, even when its steps do;
  - a step refuses a filter that needs the request-head phase, unless it
    declares `repeats_request_head`. `policy` needs that phase unless
    `context_headers` is set, and does not declare it.
- **Retry and hedge stay in one cluster**: both reselect through
  `EndpointReselector`
  (`praxis: crates/filter/src/builtins/http/traffic_management/load_balancer/reselector.rs`),
  which is built for a single cluster.

**praxis-ai** (checked at main `63f3d331`)
- **Writers of the credential keys**:
  - `praxis-ai: filters/src/routing/metadata.rs` (`set_credential_metadata`,
    via `record_ai_metadata`, which wraps `filter_metadata.insert`)
  - `intelligent_route.rs`
  - `provider_route.rs`, which validates its credential itself instead of
    calling `validate_credential`, and does not report `selected_clusters`
- **Direct PPE dependency**: `ppe` 0.8.0 (`praxis-ai: Cargo.toml`), used by
  `token_quota` to register a plugin into the Praxis policy filter. Its version
  must match the one Praxis uses.
- **Second consumer**: `validate_profile_credential` in
  `praxis-ai: apis/src/anthropic/openai_chat_completions_to_anthropic/mod.rs`.
- **Examples, tests and docs** that use `credential_inject`. The core
  `credential_injection` filter, keyed by cluster, is a different mechanism and
  is not part of this work:
  - `praxis-ai: examples/configs/provider-route.yaml`
  - `praxis-ai: examples/configs/intelligent-route-projected-credentials.yaml`
  - `praxis-ai: examples/configs/openai-selected-provider-{legacy-translation,legacy-fixture,version-fixture}.yaml`
  - `praxis-ai: examples/configs/inference/fallback-with-provider-translation.yaml`
    (inside an IRR step)
  - `praxis-ai: tests/integration/fixtures/anthropic/chat-to-anthropic-live.yaml`
  - `praxis-ai: tests/integration/tests/suite/examples/`
  - `praxis-ai: docs/filters/providers/credential_inject.md`
  - `praxis-ai: docs/architecture/routing-facts.md`

### Institutional Learnings

- **The plan holds `SecretRef` handles, not bytes.** The resolved table is
  published with the store snapshot, so a late refresh on a retired store cannot
  leak into a plan (#291 review, `.sketchpad/291_review_summary.md`).
- **#384 grant narrowing only warns and drops a widening attempt, and some
  dispatch paths skip it.** Credential narrowing is enforced at one point, bind,
  and widening is refused at load (`.sketchpad/384_review.md`).
- **Stripping happens only when an outbound credential is attached.** Pin the
  stripping in host tests: praxis#1384 notes that authentication does not strip
  (`.sketchpad/_v1_issues.md`, `.sketchpad/pr-96-praxis-credential-cleanup-issue.md`).
- **Test passes.** Keep both test passes. `make test` stays on `cargo test`
  (doctests); nextest is for iteration. Prefer adding to existing test binaries,
  because every new binary costs about 87 seconds under endpoint security.

### External References

- None. Local patterns are direct and recent.

---

## Key Technical Decisions

- **One bind API and one bind site for all request types.** The engine
  returns a plan when the matched route opts in to a routed credential. The
  Praxis policy filter stores it in its `filter_state` wherever evaluation
  ran (head, pre-read body or `on_request`) and binds in its own
  `on_request`, before the "admission complete" early return.
  - This matters on plain HTTP too. A downstream StreamBuffer filter, or the
    `admit_http_fallback` path, makes the policy evaluate in the pre-read,
    before any router's `on_request`. Binding "right after evaluating" would
    then find no decision.
  - Chain order is what U5 checks. Binding in `on_request` is what makes chain
    order the thing that matters.
  - R16 is met as "bind in the same `on_request` that evaluated, or the first
    one after it", not as a single engine call.
- **The plan rides on `PipelineResult` as a new optional field.** The type is
  `#[non_exhaustive]` and builder-built, so the change is additive for hosts.
  - The plan is not `Clone` or `Serialize`, and its `Debug` is redacted.
  - Bind consumes it.
  - It holds the resolved selectable table, the presentation and strip set, the
    `SecretRef` handles, the matched route's name, the decision's extensions,
    and the `Arc<RuntimeSnapshot>` it was decided against. `apply_assertions`
    and `finish` borrow `&RuntimeSnapshot`, so the `Arc` that the `invoke*`
    entry points capture is threaded down to where the plan is attached.
    The config generation is kept only for the audit record.
  - Only code that holds both the engine and the plan can bind. How the
    facade exposes the plan type so that holds is decided in U3 (see Deferred
    to Implementation).
- **Bind is the built-in step of an unphased `credential.bind` hook.** One
  async engine method takes the plan, the selector and the request's context
  table; nothing else comes from the host. That method is only how the host
  starts `credential.bind`, not a second way to bind. It runs on the plan's pinned
  snapshot, as `check_revocation` dispatches `revocation.check` on the
  snapshot of the dispatch it checks, so a reload between decide and bind
  changes neither the table nor the `credential_bind:` steps. It resolves
  those steps from the plan's recorded route and dispatches with the plan's
  recorded extensions. In order:
  1. map the selector against the plan: the reference, the allowed set, a
     unique surviving row, the row's `clusters:` and the strategy claim,
     raising the matching deny code;
  2. dispatch `credential.bind` with a payload naming the reference, the
     mapped secret name and the presentation. Plugins on the hook can deny;
     they never see the plan, its handles or any bytes;
  3. read the secret's current bytes through the handle and return the
     header changes. A value that is empty, or fails the CR, LF and NUL
     header check once presented, denies with
     `credential.secret_unavailable`; bind never returns removals without
     the set.

  The hook is `HookPhase::Unphased`, so `apply_assertions` treats it as no
  wire boundary and does not run on it. With no plugin attached, the cost is
  the built-in step alone.
  - **Which plugins run.** A `credential_bind:` step list on `global`, groups
    and routes, layered like `revocation:` and resolved through a new
    `StructuralList` variant, so the steps run in policy dispatch mode. Steps
    take no `when:`; layering decides which run.
  - **The payload cannot be modified.** Load refuses `credential_bind:`
    steps in `sequential` or `transform` mode, because the serial executor
    hands an accepted modification to the next plugin before dispatch returns
    (`executor.rs`, the sequential chain). Only `concurrent`, `audit` and
    `fire_and_forget` steps load, and none of them can modify. Only
    `concurrent` steps can deny, and each must set `on_error: fail`, so a
    fault denies. `audit` and `fire_and_forget` steps observe only: the
    executor does not enforce their violations. The built-in step also
    keeps its own copy of the reference and the mapped row.
  - **A selected step that does not run denies.** A host can disable a plugin
    after its step is selected, and the executor then skips it. Bind denies
    with `credential.bind_unavailable` when a selected `concurrent` step did
    not run, as `skipped_checkers` does for `revocation.check`.
  - **No APL phase.** Policy conditions on the caller go before routing, as
    a `when:` plus `restrict` narrowing (see Opt-in binding and narrowing).
    A `post_routing:` phase is added only for a real case that narrowing
    cannot express.
  - Why not a separate host API: bind is the first moment PPE knows the
    router's choice. Plugins that need it (per-provider quota, audit of the
    credential actually used) would otherwise have no place to run, and a
    hook added later would give that moment two shapes.
  - The hook payload is also where SigV4 (#381) gets the final request line
    and headers once it is added, which a plan decided before routing cannot
    carry.
- **The selector is tri-state:** no decision, decision without a credential, or
  a reference with a strategy claim and a destination cluster. PPE owns every
  deny code its built-in step raises, so those codes stay uniform across hosts;
  a `credential.bind` plugin's denial keeps the plugin's own code. The Praxis
  policy filter raises only `credential.cluster_mismatch` and
  `credential.route_not_enabled`, in the same code namespace, because only the
  host sees its own cluster state and PPE produces no plan for a route that did
  not opt in.
- **Deny codes and statuses.** Status is set only through
  `details["http.status"]`, which `deny_with_rejection` honours on both the
  HTTP and `llm:` paths. An MCP denial is a JSON-RPC error in an HTTP 200
  response, as every MCP policy denial is today: the status in the table
  appears only in `error.data`, and clients classify by the code. Bind denials
  never set `proto_error_code`: Praxis renders any violation that carries one
  as a retryable "policy pending" and echoes its details. Client-visible
  details carry only the code, `http.status` and a generic reason. The
  reference and the secret name go only to the audit record and the decision
  log. Configuration faults use 503 and the authorization denial uses 403.

  | Code | Status | Raised by |
  |---|---|---|
  | `credential.reference_undeclared` | 503 | PPE bind |
  | `credential.reference_not_allowed` | 403 | PPE bind |
  | `credential.reference_ambiguous` (more than one row for the reference survives narrowing) | 503 | PPE bind |
  | `credential.strategy_mismatch` | 503 | PPE bind |
  | `credential.decision_missing` (no decision, or a decision whose credential requirement is none on a route without `allow_uncredentialed`) | 503 | PPE bind |
  | `credential.destination_not_allowed` (the router's cluster is not in the bound row's `clusters:`) | 503 | PPE bind |
  | `credential.secret_unavailable` (the handle's current value is empty, or fails the CR, LF and NUL header check once presented) | 503 | PPE bind |
  | `credential.bind_unavailable` (a selected `concurrent` step did not run, or failed) | 503 | PPE bind |
  | The plugin's own code (a `concurrent` `credential.bind` step denies) | the plugin's `http.status` | `credential.bind` plugin; the client sees only the code, status and a generic reason, and the details go to the audit record |
  | `credential.cluster_mismatch` | 503 | Praxis policy filter |
  | `credential.route_not_enabled` (the decision requires a credential, but the matched route did not opt in, so there is no plan) | 503 | Praxis policy filter |

- The cluster-mismatch check covers `RouteDecision`, `ctx.cluster` and any
  `BoundUpstream`; it runs before PPE bind and before credential injection.
- **Strip happens twice, by design.**
  - At decision time, the strip set is applied whatever the verdict, as
    `strip:` is today. The strip set is the union of the configured `strip:`,
    `authorization`, `x-api-key` and the presentation header of every `mapping`
    entry, so a caller's key never stands next to an injected one.
    `credential_inject` strips the same two headers by default. On an opted-in
    route a caller credential in any of them never survives, even if a host
    never calls bind. A route that did not opt in strips nothing at decision
    time; if a router still requires a credential there, the Praxis policy
    filter strips and rejects (`credential.route_not_enabled`).
  - At bind time, the result removes the presentation header again before
    setting it, which guarantees exactly one credential header.
- **The routed credential is a new direction-block key, `request.credential`.**
  It is not a new `HeaderEntry` source kind, because an entry carries one
  header and one source. Static mode is a `present:` field on an existing
  `from: secret.<name>` entry. Static mode keeps today's
  `allow_credential_target` rule; the routed block is itself the explicit
  promotion and records the existing credential-target alarm.
- **Opt-in binding and narrowing.**
  - The first level to declare `credential.mapping` owns the mapping table.
    Declaring the table, at global level or anywhere, binds nothing on its
    own. The router chooses; the table only translates the router's
    reference into a declared secret and a presentation, and refuses
    anything unmapped.
  - A route or bundle opts in by declaring `request.credential` with an
    `allow:` subset of the table. Only opted-in routes produce a plan. All
    other routes, including requests the router skips (management and
    discovery paths, model-less lookups) and non-routed MCP or HTTP routes,
    are unaffected, unless a router publishes a decision that requires a
    credential on one; the binder then rejects it (see the deny-code table).
  - Least privilege is therefore the default: a new route gets no provider
    credential until it names one.
  - **Models with keyless and keyed candidates.** A route may set
    `allow_uncredentialed: true` beside `allow:`. A decision that requires no
    credential then binds as strip-only: the caller's credentials are removed
    and nothing is set. The default is `false`, which denies. A missing
    decision denies either way.
  - Per-caller narrowing comes from an APL `restrict` credential set, folded
    the way candidate constraints are. The proposed form is a new
    `allow_credentials` field on `restrict`, naming declared secrets:

    ```yaml
    authorization:
      pre_invocation:
        - "fetch(subscription)"
        - when: "metadata.subscription.tier == 'basic'"
          do:
            - restrict: { allow_credentials: [anthropic_provider] }
    ```

    `restrict`'s set fields accept a literal list or a reference to a `data.*`
    or `metadata.*` attribute today, and `allow_credentials` keeps both forms.
    `allow_credentials: metadata.subscription.credentials` reads the set
    straight from the fetched record, with no rule per tier. A reference that
    does not resolve yields the empty set, so bind denies.
  - The folded credential set travels in its own ppe-core `Extensions` slot,
    separate from `CandidateConstraintExtension`, so `allow_credentials` never
    reaches the host through the candidate constraint. Only the APL route
    handler writes the slot, through a framework-only capability no configured
    plugin can hold, and a merge only intersects. The plan reads it at decision
    time.
  - Widening, redefining the table, or `replace_inherited` on the block is a
    load error.
  - Bind intersects all the sets.
  - **Subscriptions select by narrowing.** Two rows may share a reference,
    with different secrets and the same presentation. Bind takes the rows
    for the router's reference, keeps those in the effective set, and binds
    only if exactly one remains: none is `credential.reference_not_allowed`,
    more than one is `credential.reference_ambiguous`. A subscription that
    needs its own key for a provider therefore narrows to that row, and the
    router stays unaware of subscriptions (origin AE15).
  - **Narrowing denies, it does not steer.** No router reads the allowed set.
    When one model spans providers and a caller may use only some, a pick
    outside the set is a 403, and session affinity can repeat it. Give each
    caller an allowed row for every candidate of the models they use.
  - Per-caller facts include what the metadata phase fetched before
    authorization, such as a subscription resolved from an API key, so a
    subscription can narrow the set (origin R10, AE12).
- **The reference-to-secret pairing is the operator's assertion.** A row names
  a Kubernetes reference and a `secrets.values` entry, and that entry has its
  own provider ref (a file path, an env var, a Vault path). PPE cannot prove
  they name the same credential, and a swapped row would send one provider's
  key to the other while every bind check passes. So:
  - the audit record carries the reference and the secret's provider ref, or
    its SHA-256 fingerprint for a custom provider kind, so a mispairing is
    visible afterwards;
  - for `file` secrets, load warns when the provider ref does not end in
    `<name>/<key>`. Namespace is not in the path, so this narrows the gap
    rather than closing it;
  - the guide says plainly that the pairing is unverified.
- **A credential is bound to its destination.** The routing overlay sets each
  candidate's cluster and reference together, so a bad pairing would send one
  provider's key to another's cluster. Every `mapping` row therefore requires
  a `clusters:` list. The selector carries the decision's cluster as an opaque
  destination name, and bind denies with `credential.destination_not_allowed`
  when the surviving row does not list it. PPE compares names only; the host
  still checks that the decision and its own cluster state agree.
- **Room for cloud provider credentials.** #381 and #382 stay out of scope,
  but neither should need a second mechanism:
  - A row's credential is a tagged source. `secret:` is the only variant
    here. A minted access token (#382: GCP ADC, Entra ID client credentials)
    is a later variant, refreshed and cached off the request path like a
    secret, read from memory at bind and presented as bearer.
  - `present:` is a closed enum. SigV4 (#381) is a later variant that signs
    the final request and sets several headers, using the request line the
    `credential.bind` payload carries. "Exactly one credential header" then
    reads as "exactly one credential presentation".
- **Header refusal is split by owner.**
  - PPE refuses hop-by-hop names, `proxy-authorization`, the request floor, and
    `authorization` as an API-key header.
  - The Praxis policy filter refuses its own reserved prefixes (`x-praxis-`,
    `x-mcp-`) at construction.
- **Reload.** `reload_secrets` re-runs full validation, so removing a secret
  the table names is refused. Repointing a name to a new provider or ref is
  accepted on purpose (#291): new decisions take the new handle from the
  current store snapshot, and a plan in flight keeps its old handle and its
  pinned runtime snapshot. Handles of unchanged bindings follow refreshes.
- **`RouteDecision` lives in `praxis-filter`.**
  - It is stored in `ctx.extensions` under a wrapper type private to
    praxis-filter, as `BoundUpstream` is. No other crate can name the type, so
    none can forge or overwrite it. Keeping it in `extensions` means it
    survives the copies between phases. It is never in `filter_metadata`. A
    new private field on `HttpFilterContext` is not an option: the protocol
    crate builds the context as a struct literal.
  - It is published through a public, write-once API that also sets
    `ctx.cluster`. A public getter reads it. In a pipeline using upstream
    binding, the same API also publishes `BoundUpstream` for the chosen cluster
    with application metadata from the pipeline's cluster catalog. Check for a
    duplicate decision or a conflicting existing binding before changing any
    state; failed publication leaves both records and `ctx.cluster` untouched.
  - A publisher in such a pipeline participates in the existing
    `enable_upstream_binding` and `binds_upstream` capabilities. The executor
    freezes the binding immediately after publication, before branches or
    bound-body consumers run. An existing matching frozen binding is preserved;
    a conflicting one is refused. A second `RouteDecision` publication is
    always refused, even when its cluster matches. "Once" is per pipeline
    run: each IRR step starts without a decision (see below).
  - The policy filter checks the decision's cluster against `ctx.cluster` and
    any `BoundUpstream` before calling PPE bind. Any disagreement is
    `credential.cluster_mismatch` (503), with no injection or forwarding.
  - Routers build the typed reference and strategy claim when they validate
    candidate credentials at config load and overlay ingestion, so an invalid
    reference or unsupported strategy refuses the config or overlay. They
    publish only pre-validated values, and publication never fails on them.
  - **Re-dispatch keeps the bound cluster (gating for U5 and U6).** After
    bind, any retry, hedge, endpoint reselection or `intelligent_route`
    session failover keeps the bound cluster, is refused, or re-runs bind for
    the new cluster. A request never reaches a second cluster carrying the
    first provider's credential. Retry and hedge keep the cluster today, and
    session failover happens while the router selects, before bind.
    `fallback_cluster` (praxis#1717, open) changes `ctx.cluster` in the load
    balancer, after bind. Its guards recognise only `credential_injection`, so
    whichever lands second must extend them to the credential binder.
  - **In an IRR, the publisher and the binder sit in the same step.** Each step
    selects its own provider, so each step binds its own credential:
    - the IRR clears `RouteDecision` at every iteration boundary, beside
      `clear_selected_application`. A step that loops can publish again, and
      no step sees the previous step's decision;
    - load refuses an IRR reachable after a binder. The bound header would not
      reach the steps, and the steps could select another cluster;
    - load refuses a binder in a step with no publisher in that step, including
      when the parent has one;
    - the policy runs once per step execution, so its authentication, rate
      limits and callouts run again on a loop. A policy ahead of the IRR must
      not strip the credential the step's policy authenticates.
  - Each filter declares its role through new trait capability methods: the
    publisher, the credential binder, and any other credential injector.
  - Pipeline checks, in a chain with a binder:
    - exactly one publisher;
    - when upstream binding is used, that same filter is its sole publisher;
    - the binder is reachable only after the publisher;
    - no non-publishing `selects_cluster` filter is reachable before the
      publisher. That case would make `intelligent_route` keep the cluster and
      publish nothing.
    - no `selects_cluster` filter, and no ReEnter edge back to the publisher,
      is reachable after the binder. That case could repoint a request that
      already carries the credential.
  - Reuse upstream-binding reachability, freeze and no-rebind checks when both
    mechanisms are active. Credential-only pipelines do not require a logical
    binding or enable its body phase. Whether the new API shares the
    `upstream-binding` feature gate is settled in U5.
- **The refresh driver lives in the policy filter.** One thread per filter
  builds its own current-thread Tokio runtime and blocks on the async
  `refresh_secrets()`, as `CertWatcher` does. The interval timer is the
  guarantee; file watching (`notify`) is a best-effort fast path and requires
  the timer. Dropping the filter signals the thread and returns without
  joining. Refresh never runs on the request path. Implemented in U7.
- **Cross-repo dependency.** Praxis takes PPE from crates.io, and praxis-ai
  takes Praxis from its `main` branch and PPE from crates.io. This plan cuts no
  release: the repos are wired together with Cargo `[patch]` entries (see
  Execution and cross-repo wiring). All PPE crates stay at 0.8.0, so the patches
  satisfy the existing version requirements. praxis-ai needs its own PPE patch:
  Cargo ignores a dependency's `[patch]`, and `token_quota` must register the
  same PPE types as the Praxis policy filter.
- **No second injector beside a binder.** Praxis core refuses a pipeline or
  IRR step, branches included, that has a credential binder and either of:
  - `credential_inject`, which could override the typed binding from forgeable
    metadata;
  - core `credential_injection`, whose header is applied after the policy
    filter's, so it would replace or join the credential PPE audited.

  A filter cannot see its neighbours, so both declare a new capability,
  `injects_upstream_credential`, and U5 checks it. Separate IRR steps may
  still use different injectors.

---

## Open Questions

### Resolved During Planning

- **Does pre-read state survive to `on_request`?** Yes. Store the plan in the
  policy filter's `filter_state`.
- **Does `on_request` run on `llm:` requests?** Yes, but it returns early after
  admission. U6 inserts bind there.
- **What happens when `reload_secrets` removes or repoints a mapped secret?**
  Removal is refused by full validation (U2 test). Repoint is accepted: new
  decisions use the new handle and a plan in flight keeps the old one (U3
  test).
- **Does the `llm:` rejection path honour `details["http.status"]`?** Yes,
  `llm_deny_rejection` reads it through `deny_with_rejection`, provided the
  violation carries no `proto_error_code`.
- **Does Praxis core depend on `notify`?** Yes, it is a workspace dependency.
- **How are the publisher and ordering declared?** Through trait capability
  methods plus build checks. When upstream binding is used, the same publisher
  declares `binds_upstream`, publishes both records through one core API, and
  reuses the executor freeze. The policy filter checks all cluster views before
  bind.
- **Who else reads the legacy credential keys?** The Anthropic translator
  (migrated in U9). `token_quota` reads only non-credential keys (deferred).
- **How does plain HTTP bind?** Like `llm:`: the plan is kept in
  `filter_state` and bound in the policy filter's own `on_request`, whichever
  phase evaluated (see Key Technical Decisions).
- **Can a subscription fetched in the metadata phase narrow the set?** Yes.
  External metadata is fetched before authorization, so an APL `restrict`
  credential set can depend on it. U2 tests it (AE12).
- **Can a subscription choose between two keys for the same provider?** Yes,
  by narrowing among rows that share a reference (see Opt-in binding and
  narrowing). U2 and U3 test it (AE15).
- **Is `RouteDecision` one per request?** It is write-once, one per pipeline
  run: an ordinary request has one, and each IRR step has its own. A future
  filter with several callouts gets a per-destination record, never a second
  `RouteDecision` (see Still Open).

### Deferred to Implementation

- ~~Final type and method names.~~ Settled in U2-U3: `CredentialPlan` on
  `PipelineResult::credential_plan`, `CredentialSelector` (`NoDecision`,
  `NotRequired`, `Credential`), `CredentialStrategy`, and
  `PolicyEngine::bind_credential(plan, selector, context_table)` returning a
  `CredentialBindResult` (`outcome`, `audit`, `context_table`). The APL field
  is `restrict: { allow_credentials: ... }`.
- ~~How the facade exposes the plan.~~ Settled in U3: the facade re-exports
  `CredentialPlan` as an opaque type with no constructor, `Clone` or
  accessor, and `bind_credential` takes it by value. The plan keeps the
  pinned snapshot and reads each `SecretRef` from that snapshot's store at
  bind, which gives the same handles as copying them into the plan.
- ~~The default refresh interval for U7, and a bound on the thread join.~~
  Resolved in U7: 60 s default; drop does not join, so a slow read cannot
  stall a reload.
- ~~Whether `policy` can declare `repeats_request_head`.~~ Settled in U6: it can,
  in every head admission mode. Request state guards the work of `Gate` and
  `Defer`, so a later phase runs it when no head phase did; `Off` has none.
  - An IRR step after the first starts without the caller's headers, so its
    policy cannot authenticate the caller. A chain authenticates in a `policy`
    ahead of the IRR, and each step's policy only opts in to credentials. U9's
    fallback example follows this.
- **Choices made in U6:**
  - A policy with an opted-in entity route always buffers the request body, so
    the entity is decided before `on_request` binds.
  - A route that declares only a credential registers no hook. The filter
    counts it as an `llm:` or MCP route from the configuration instead.
  - If the plugin context table is lost before bind, the request is refused
    with `credential.bind_unavailable`.
  - The Praxis example needs a router that only an embedder can register, so
    the check that every example resolves skips it. Its own test runs it.
  - The core reference constructor accepted any characters a Secret key may
    hold in every field. It now applies the same Kubernetes rules as PPE to
    each field, so U8 can refuse a bad name at load.
- ~~How `RouteDecision` handles branch chains, and whether the new checks share
  the `upstream-binding` feature gate.~~ Settled in U5:
  - The publisher must be at the top level. A binder in a branch stands where
    its host does, and filters in the host's branches count as later from the
    binder onward, or all of them when a branch there can loop.
  - A publisher with conditions counts as one a request can skip, as the
    binding checks treat a conditional router.
  - The record, the publisher handle and the checks are in every build. Only
    binding the upstream in the same publication needs `upstream-binding`.
  - A router takes part through one trait method, `route_decision_publisher`,
    returning its `RouteDecisionPublisher`. It replaces a separate
    `publishes_route_decision` flag, and the default `binds_upstream` and
    `enable_upstream_binding` delegate to it.
  - The decision is cleared and restored by the nested pipeline scope that
    already shadows `BoundUpstream`, not in the IRR loop. That covers outbound
    callouts as well as buffered and streaming steps.
- ~~Retries, hedging, endpoint reselection and `intelligent_route` session
  failover.~~ Now a gating invariant for U5 and U6 (see `RouteDecision`
  lives in `praxis-filter`).
- **One plan per pipeline run.** `apply_assertions` runs at every return site, and
  the policy filter can evaluate in the head, the pre-read or `on_request`.
  Attach the plan only on the request-direction hook the host admits on, and
  confirm no request evaluates two `Pre` hooks against the same opted-in
  route. Settled in U3: any request-direction allow on an opted-in route
  carries a plan, because a route belongs to one entity type and each entity
  type has one `Pre` hook. A host that gets a second plan drops the first, so
  one request still binds once. U6 stores one plan per request; admission runs
  once, and a later plan would replace it.

- Choices settled while building U8 and U9:
  - A credential mapping does not govern header names by itself. Only an
    opted-in route or a header assertion does, so a delegated token on another
    route keeps its place.
  - The cloud filters that set their own credential (`azure_ad`, `gcp_adc`,
    `aws_sigv4_sign`) declare it, so a chain with one of them and a binding
    policy is refused at load, like `credential_inject`.
  - The translator reads the reference and strategy only from the decision. A
    custom router that writes just the legacy metadata must now publish one.
  - The migrated examples keep their policy in a `.ppe.yaml` file next to the
    config. The fallback and the two selected-provider fixtures share one, with
    a checked-in dummy key. Tests and the replay harness run a copy of it with
    an absolute key directory, and replay admits no other credential policy.
  - The migrated example tests need the `policy-engine` feature. FIPS builds
    skip them and have no replacement for `credential_inject` yet.
  - The AE9 test swaps the key file for a pipe, so the refresh blocks while
    requests still bind the last key.

### Still Open

These are in the origin's Outstanding Questions. None blocks U1-U4.
- **Bind once per destination** for a filter with several callouts
  (praxis-proxy/ai#2191). Keep the selector `#[non_exhaustive]`. Its
  destination names the one routed cluster, not a list. U3 keeps the shape
  open: bind is an engine method over a plan the policy filter holds, so a
  per-destination form is additive, and a callout filter would bind through the
  policy filter, never by holding the plan. The broker's callouts run in the
  pre-read, so the plan must be decided before them.
- **Pre-read removals are pending** in Praxis until the pre-read ends, so a
  later filter's pre-read hook still sees the caller's credential, and a
  pre-read callout that copies request headers could forward it. Tracked by
  praxis#1794; praxis#1787 (open) adds a way to read the pending view. U4's
  host guide and U6's docs say pre-read filters after `policy` must not copy
  caller credential headers until then.
- **Who signs SigV4.** #381 puts it in PPE, and praxis#1786 proposes it for
  cluster credentials in Praxis core, which can sign again on each retry. Settle
  the owner before either starts. Nothing here depends on it.

---

## High-Level Technical Design

> *This illustrates the intended approach and is directional guidance for review, not implementation specification. The implementing agent should treat it as context, not code to reproduce.*

```mermaid
sequenceDiagram
    participant C as Caller
    participant PF as policy filter
    participant PPE
    participant R as router (intelligent_route / provider_route)
    participant U as Upstream
    C->>PF: request + caller credential
    Note over PF,PPE: body pre-read
    PF->>PPE: evaluate
    PPE-->>PF: allow + strip set + sealed plan (SecretRef handles)
    PF->>PF: strip caller credentials, keep plan in filter_state
    Note over R,PF: request phase, chain order
    R->>R: select candidate
    R->>R: publish RouteDecision, cluster and optional BoundUpstream
    Note over R,PF: executor freezes any published upstream binding
    PF->>PF: check decision, cluster and any binding agree
    PF->>PPE: bind(plan, selector from decision)
    PPE->>PPE: map reference, check allowed set, destination and strategy
    PPE->>PPE: credential.bind hook plugins (no handles, no bytes)
    PPE-->>PF: header changes + audit record, or coded denial
    PF->>U: exactly one provider credential header
```

The PPE configuration shape, as a directional sketch:

```yaml
secrets:
  providers:
    mounts: { kind: file, base_dir: /var/run/secrets/providers }
  values:
    openai_provider:    { provider: mounts, ref: openai-provider/token }
    anthropic_provider: { provider: mounts, ref: anthropic-provider/api-key }
global:
  assertions:
    request:
      credential:
        strip: [authorization, x-api-key, api-key]
        mapping:
          - ref: { kubernetes_secret: { name: openai-provider, namespace: grid-demo, key: token } }
            secret: openai_provider
            clusters: [openai]
            present: bearer
          - ref: { kubernetes_secret: { name: anthropic-provider, namespace: grid-demo, key: api-key } }
            secret: anthropic_provider
            clusters: [anthropic]
            present: { api_key: x-api-key }
routes:
  - llm: mock-model
    assertions:
      request:
        credential: { allow: [openai_provider, anthropic_provider] }   # opt in
  - llm: mock-anthropic-model
    assertions:
      request:
        credential: { allow: [anthropic_provider] }   # opt in, narrower
  - http: { path_prefix: /v1/models }   # no opt-in: no plan, no bind
```

The global block only declares the table. A route binds only when it opts in.

Unit dependency graph:

```mermaid
flowchart LR
  U1 --> U2 --> U3 --> U4
  U4 -->|local PPE patch| U6
  U5 --> U6
  U5 --> U8
  U6 --> U9
  U8 --> U9
  U7 --> U9
```

---

## Implementation Conventions

Every unit follows the conventions of the repo it changes. Read the
convention docs for that repo before the first change there, and let a
repo-specific rule win over a shared one.

| Repo | Read first |
|---|---|
| praxis-policy | `.claude/CLAUDE.md`, `docs/dev/conventions.md` |
| praxis | `AGENTS.md`, `docs/developing/conventions.md` |
| praxis-ai | `AGENTS.md`, `.claude/CLAUDE.md`, the shared conventions it links |

### Execution and cross-repo wiring

- **Run the plan straight through.** Work U1, U2, U3, U4, U5, U6, U8, U9 in that
  order, without stopping between units for approval, a release or a merge. A
  red gate is fixed before the next unit starts.
- **Branch.** Work on `feat/credential_injection` in all three repos, from the
  baselines in Context & Research. Do not rebase onto newer upstream during the
  run.
- **Push only to the `faraujo` remote.** Push the branch after each unit's gate
  passes, with the remote and branch spelled out:
  `git push faraujo feat/credential_injection`. Never push to `origin` or any
  other remote, never force-push, and do not set `origin` as the branch's
  upstream. Open no PR or issue and post no comment. Publish nothing.
- **Wiring.** Iterate with path patches, which stay uncommitted:
  - Praxis: `[patch.crates-io]` with `praxis-policy` at
    `../praxis-policy/crates/ppe`;
  - praxis-ai: the same PPE patch, and `make patch-praxis` for `../praxis`. Put
    the PPE patch above the block that target adds, because `make
    unpatch-praxis` deletes from there to the end of the file.

  Before pushing, replace the paths with git patches to the `araujof` forks, on
  `branch = "feat/credential_injection"`, and update `Cargo.lock`. Push PPE
  first, then Praxis, then praxis-ai, so each ref exists when it is locked.
- **Keep the wiring in its own commit** in Praxis and praxis-ai, such as
  `build: use fork branches for the credential work`. It holds only the
  `[patch]` entries, the lock and a temporary `allow-git` entry in `deny.toml`,
  without which `make audit` refuses the fork. Drop it before any upstream PR.
- **When something is open.** Settle each Deferred to Implementation item with
  the guidance it gives, record the choice in the plan, and continue. Stop and
  ask only when:
  - a security invariant in this plan cannot be met;
  - the work would need a requirement or a config shape this plan does not have;
  - it would need an upstream push, a PR, a release or any other outward action.

### Commits

- **Commit subjects** are short Conventional Commits:
  - the form is `type(scope): summary`;
  - the summary is at most 72 characters;
  - the type is one of `build`, `chore`, `ci`, `docs`, `feat`, `fix`, `perf`,
    `refactor` or `test`.
- **Sign-off and signing.** Create every commit with `git commit -s -S`. The
  sign-off belongs to the responsible human contributor. All three repos
  require a cryptographic signature (GPG or SSH).
- **No AI attribution.** Never list an AI tool as author, co-author or
  signatory, and add no AI trailers (`Co-authored-by`, "Generated with", and
  similar).
- **One unit, one commit.** Each implementation unit lands as one or more
  focused commits. Do not mix units in one commit.
- **No size limit.** The repos' PR size limits do not apply to this work. Do
  not split a unit to meet one.
- **CHANGELOG.** A user-visible change adds an entry under `[Unreleased]` in
  that repo's `CHANGELOG.md`.

### No provenance in durable text

- Rustdoc (`///`, `//!`), code comments, test names, assertion messages,
  error and violation messages, config keys, and reference and guide docs
  carry no plan, issue or PR provenance. That means:
  - no plan IDs such as `U3`, `R7` or `AE5`;
  - no issue or PR numbers such as `#380`, `#302` or `praxis#1597`;
  - no links to any of those.
- Describe the current contract or rationale instead. Tracking references
  belong in PR descriptions, and in CHANGELOG entries where that repo's format
  uses them.
- **No process narration.** Durable text does not describe how it was
  produced: no "as the reviewer noted", no review identifiers, no counts of
  how many tests caught something. State what is true about the code.
- **Exception: RFC citations.** Protocol RFC citations stay where the
  conventions require them, as reference-style links.

### Code comments and rustdoc

- **Comments explain why.** "What the code does" belongs in `tracing`. Add a
  comment only when a reader would otherwise be surprised, and never restate
  what names already convey.
- **Keep it short.** Comments, rustdoc, CHANGELOG prose and commit messages
  are one or two sentences per item. No em dashes: use a comma, a colon, or a
  second sentence.
- **Rustdoc scope.** Rustdoc covers intent, interface and usage only:
  - no internal mechanics unless a caller needs them;
  - no redundant "Default: X" lines;
  - no memory-efficiency narration.

  Doctests are welcome. Links are reference-style, with the definitions at the
  bottom of the doc block.
- **Public items.** Every public item has a `///` doc (`missing_docs`). Do not
  pad a doc line just to satisfy the lint.
- **Module docs.** Do not put a `///` on a `pub mod` and also `//!` inside the
  file: the outer doc breaks the module's own intra-doc links.
- **Test style.**
  - No inline comments inside test bodies; prefer assertion messages.
  - No per-test separator comments.
  - Separator comments are full width, as the conventions specify.

### Files, lints and types

- **File header.** Every new source file starts with the two-line SPDX header
  from `.claude/CLAUDE.md`, with no author or path lines.
- **Lint authority.** `[workspace.lints]` is the authority.
  - Add no new violations of a non-enforced lint.
  - Suppress at the narrowest scope with `#[expect(..., reason = "...")]`.
  - Clippy runs with `-D warnings`.
- **No dead code.** `dead_code` is denied. Do not keep items "for later": keep
  an unused public item only when the reason names its out-of-tree caller,
  otherwise delete it.
- **Follow the repo's rules** on arithmetic safety, exhaustive matching,
  deterministic iteration, async safety and visibility. In particular, new
  plan, selector and decision types keep their fields private and are built
  through validating constructors.

### Docs

- **YAML examples.** Every YAML fence in praxis-policy docs must load as a
  full document, or carry a `<!-- validate: ... -->` marker.
- **Generated pages.** Praxis and praxis-ai filter pages are generated
  (`cargo xtask generate-filter-docs`). Edit their source, not the output.
- **Doc style.** Docs are short, plain and exact.
  - Each concept has one owner page; elsewhere, link to it.
  - When updating a page, remove what the change made stale.

### Verification while implementing

- **Per unit.** Run `make check` (or `cargo check --workspace --all-targets`)
  plus `cargo nextest run` scoped to the touched crates.
- **Before each commit.** Format, and run clippy on the touched crates. No
  checkout has the pre-commit hook installed, so nothing does this for you.
- **Checkpoints.** Run the full gate for the repo at the end of U3, U4, U5, U6,
  U8 and U9: in praxis-policy `make ci`, `make doc` and the docs examples; in
  praxis and praxis-ai `make lint`, `make test`, `make doc` and the touched
  integration suites. A push after U1 or U2 needs only the per-unit gate.
- **What cannot run here.** Report any suite the machine cannot run, such as the
  FIPS targets or tests that need a live service, as not run.
- **Final gate.** After U9, run all three repos' gates again on the git-patched
  wiring, from clean checkouts of the pushed branches.
- **Two test passes.** Keep both passes: default features, then
  `WORKSPACE_TEST_FEATURES`. `make test` stays on `cargo test`, because
  nextest skips doctests.
- **Test binaries.** Prefer adding cases to an existing test binary. Each new
  binary costs a long link and an endpoint-security delay.

---

## Implementation Units

### Phase 1: PPE (this repo)

- U1. **Presentation, header refusal, static mode**

**Goal:** Add a PPE-owned presentation (bearer, or a raw value in a named
header) to secret-sourced entries, and refuse unsafe presentation targets.

**Requirements:** R8, R12, R18; F2

**Dependencies:** None

**Files:**
- Modify:
  - `crates/ppe-core/src/assertions/config.rs`
  - `crates/ppe-core/src/assertions/floor.rs`
  - `crates/ppe-core/src/assertions/render.rs`
  - `crates/ppe-core/src/assertions/resolved.rs`
  - `crates/ppe-core/src/assertions/artifact.rs`
  - `crates/ppe-core/src/config.rs` (key tables)
- Test:
  - `crates/ppe-core/tests/config_key_sets.rs`
  - `crates/ppe-core/tests/assertions_e2e.rs` (`secret_source`)
  - inline tests in `render.rs` and `config.rs`

**Approach:**
- On an assertion entry, `present:` is valid only with `from: secret.<name>` in
  the request direction. U2 reuses it on `mapping` rows. Bearer renders the
  `Bearer ` prefix and requires the entry to target `authorization`; any other
  target fails to load. `api_key` targets the entry's header as is, and the
  entry also strips a caller's `authorization`, so a static API-key route never
  forwards it.
- Add a presentation-target refusal list next to `floor.rs`: hop-by-hop names,
  `proxy-authorization`, and `authorization` under `api_key`. It applies to
  `present:` entries and to the routed block (U2) only.
- The CR, LF and NUL drop in `render.rs` still applies to the prefixed value.
- The artifact prints the presentation, never the value.

**Patterns to follow:**
- `is_credential_target`, and the `validate_block` refusals
- the `unknown_keys_in(ConfigScope)` key tables

**Test scenarios:**
- Happy path, Covers AE10: `from: secret.openai_provider`, `present: bearer`
  on `Authorization`, with `allow_credential_target`. The rendered header is
  `Bearer <bytes>` and is redacted as `<redacted secret.openai_provider>`.
- Happy path: `present: { api_key: x-api-key }` renders the raw value into
  `x-api-key`.
- Error path: `present:` on a non-secret source fails to load, naming the
  level and header.
- Error path: `present:` in the response direction fails to load.
- Error path: `present: bearer` on an entry targeting `x-api-key` fails to
  load.
- Edge case: a static `api_key` entry with a caller `Authorization` header:
  the upstream receives the key and no `Authorization`.
- Error path: the presentation target is `connection`, `te`, `upgrade` or
  `proxy-authorization` and fails to load. `authorization` under `api_key`
  also fails to load.
- Edge case: a secret value containing CR or LF drops the header. The prefix
  does not mask the check.
- Edge case: a misspelled key under `present:` is rejected by the
  key-set test.
- Integration: the effective-policy artifact shows `bearer` or `api_key`
  presentation and no bytes.

**Verification:** Static presentation works end to end in `assertions_e2e`.
Existing entries without `present:` behave exactly as before.

---

- U2. **Routed credential block, mapping table, narrowing**

**Goal:** Parse, validate, layer and render `assertions.request.credential`,
with a typed reference table, presentation, strip, and narrow-only `allow:`
plus APL `restrict` credential sets.

**Requirements:** R7, R8, R10, R11, R18

**Dependencies:** U1

**Files:**
- Create: `crates/ppe-core/src/assertions/credential.rs` (config, the typed
  reference, resolution, narrowing)
- Modify:
  - `crates/ppe-core/src/assertions/{mod,config,resolved,artifact}.rs`
  - `crates/ppe-core/src/config.rs` (layering, `validate_assertions`, key
    tables)
  - `crates/ppe-apl-core/src/parser.rs` (accept the credential field in
    `restrict:`, which today rejects unknown fields)
  - `crates/ppe-apl-core/src/constraint.rs` (`RestrictSpec` gains the typed
    credential set) and its resolution
  - `crates/ppe-apl-runtime/src/candidate_constraint.rs`, or a sibling fold for
    the credential `restrict` set
  - `crates/ppe-core/src/extensions/{container,filter}.rs` (the credential-set
    slot, its write check and its pass-through)
  - `crates/ppe-core/src/executor.rs` (the framework-only write gate)
  - `crates/ppe-apl-runtime/src/visitor.rs` (grants it to the route handler)
  - `crates/ppe-core/src/extensions/routing.rs` (the slot's type, beside
    `CandidateConstraintExtension`)
  - `crates/ppe-apl-runtime/src/route_handler.rs` (writes the folded set)
  - `crates/ppe-apl-runtime/src/dispatch_plan.rs` (`restrict_uses_metadata`
    lists each set field, so add `allow_credentials` or a metadata-backed set
    is not recognised as needing metadata)
- Test:
  - `crates/ppe-core/tests/assertions_e2e.rs` (new `mod routed_credential`)
  - `crates/ppe-core/tests/config_key_sets.rs`
  - `crates/ppe-apl-runtime/tests/secret_narrowing.rs`, extended for the
    credential `restrict` set

**Approach:**
- The reference is a tagged value with one variant, `kubernetes_secret`
  `{name, namespace, key}`. Retain the 256-byte input cap and validate each
  field at load using its respective Kubernetes rules and stricter limits:
  - `name`: a DNS-1123 subdomain, at most 253 bytes;
  - `namespace`: a DNS-1123 label, at most 63 bytes;
  - `key`: a nonempty Secret data key, at most 253 bytes, using ASCII letters,
    digits, `-`, `_` and `.`. Uppercase letters are allowed. Reject `.`, `..`
    and keys starting with `..`, following Kubernetes [IsConfigMapKey].
- Every `mapping[].secret` must name a declared `secrets.values` entry.
  A secret appears in at most one row. A reference may appear in several
  rows only when they share a presentation; otherwise it is refused, since
  the router's strategy claim is per reference.
- Every row requires a nonempty `clusters:` list of distinct cluster names.
  PPE cannot check that the clusters exist; the Praxis docs say they must match
  the load balancer's names.
- `allow_uncredentialed` is valid only beside `allow:`. A lower level may turn
  it off but not on.
- When the mapped secret uses a `file` provider, load warns (decision log
  warning and `tracing::warn!`) if its provider ref does not end in
  `<name>/<key>` of the row's reference. It does not refuse: projected mounts
  can use other layouts. Each row is checked on its own, including rows
  that share a reference: two shared rows can both follow the layout under
  different parents, such as `basic/openai-provider/token` and
  `premium/openai-provider/token`.
- The first level that declares `credential.mapping` owns the table. Declaring
  the table binds nothing. A route or bundle opts in with `allow:`, which must
  be a subset of the effective set; lower levels may narrow further.
  Redefining the table or using `replace_inherited` on it is refused at load.
- Only opted-in routes contribute to the decision-time strip and produce a
  plan. The strip set is the configured `strip:` unioned with every `mapping`
  entry's presentation header, `authorization` and `x-api-key`, and it is
  applied whatever the verdict. The last two are always in it, so a table with
  no `strip:` still removes the caller's bearer token and API key. Any other
  caller credential header, such as `api-key`, needs `strip:`. The
  routed block cannot target floor headers. Fold the strip set into the
  resolved contract's existing strip list, so the strip `apply_assertions`
  already performs on allow and on deny covers it.
- The APL `allow_credentials` set folds into a dedicated `Extensions` slot,
  not into `CandidateConstraintExtension`, which reaches the host. Only the
  APL route handler writes it. The executor sees that handler as a plugin, so
  gate the write as metadata publication is gated
  (`CAP_FRAMEWORK_PUBLISH_METADATA`): a framework-only capability on a
  framework-registered handler. A change by any other plugin is rejected.
  `filter_extensions` passes the slot through read-only, or an unrelated change
  by a later plugin looks like a removal. Folds and merges only intersect.
- The artifact lists the selectable set per route: reference, then secret
  name, then presentation.

**Patterns to follow:**
- `assertions_layers` and `dropped_inherited_assertions`
- `reject_bundle_assertion_conflicts`
- the candidate-constraint `restrict` fold

[IsConfigMapKey]: https://github.com/kubernetes/apimachinery/blob/master/pkg/util/validation/validation.go

**Test scenarios:**
- Happy path: global `mapping` with two entries, and a route `allow:
  [anthropic_provider]`. The route's effective set holds only Anthropic.
- Happy path: a route with no `allow:` under a global table produces no plan
  and no credential strip, so a management or discovery path is unaffected.
- Happy path: Secret data keys `API_KEY`, `api-key`, `token.v2` and
  `.dockerconfigjson` load successfully.
- Edge case: `strip:` omitted, one bearer and one `api_key` entry. A
  caller's `Authorization` and `x-api-key` are both stripped on an opted-in
  route.
- Edge case: `strip:` omitted and only bearer rows. A caller's `x-api-key` is
  still stripped on an opted-in route.
- Error path: a row without `clusters:`, or with an empty list, fails to load.
- Error path: `allow_uncredentialed` without `allow:` fails to load, and so
  does a lower level that turns it on.
- Error path: a route `allow:` naming a secret outside the inherited set fails
  to load, naming the route.
- Error path: a route redefining `mapping` under an inherited block fails to
  load. So does `replace_inherited` on the credential block.
- Error path: `mapping[].secret` is undeclared, or the reference has an empty or
  oversized field, an invalid Secret name or namespace, or an invalid data
  key. Each fails to load with the level and entry.
- Edge case: 253-byte names and keys and 63-byte namespaces are accepted when
  otherwise valid; one byte beyond each field's limit is refused, even below
  the general 256-byte cap. Keys containing `/`, whitespace or non-ASCII
  characters, and `.`, `..` or `..data`, are refused.
- Error path: two table rows with the same secret fail to load. Two rows
  with the same reference and different presentations fail to load.
- Happy path, Covers AE15: two rows share `openai-provider/token`, mapped to
  `openai_basic` and `openai_premium`. Both load; the artifact lists both
  under the reference.
- Edge case: two rows share `openai-provider/token`; one maps a `file` ref
  `basic/openai-provider/token`, the other `anthropic-provider/api-key`. Load
  warns for the second row only.
- Edge case, Covers AE14: a row whose reference is `openai-provider/token`
  and whose `file` ref is `anthropic-provider/api-key` loads with a warning
  naming the row. A row whose ref ends in `openai-provider/token` loads
  without one. A row mapped to an `env` secret loads without one.
- Integration: `reload_secrets` with a block that drops `anthropic_provider`
  is refused, and the old policy keeps serving.
- Happy path: an APL `restrict` credential set narrows further for a matching
  caller and is ignored for others.
- Integration, Covers AE12: a `metadata.fetch` step resolves the caller's
  subscription before authorization, and a `restrict` credential set keyed on
  it narrows the plan to `anthropic_provider`. A caller on another
  subscription keeps both.
- Integration: `allow_credentials: metadata.subscription.credentials` narrows
  to the fetched set. When the attribute is missing, the effective set is empty.
- Edge case: a bundle and a route both narrow. The effective set is their
  intersection.
- Error path: a plugin that tries to clear or replace the credential-set
  slot, even one holding `write_candidate_constraint`, has the modification
  rejected, and the plan stays narrowed. `allow_credentials` never appears
  in `candidate_constraint`.
- Integration: the artifact shows the table and the narrowed sets, and holds
  no secret bytes.

**Verification:** The block loads, layers and renders. Every widening path is
a load error.

---

- U3. **Credential plan, bind, deny codes, audit**

**Goal:** Return a sealed plan from an allow decision and provide bind, the
built-in step of a `credential.bind` hook, which yields header changes or
coded denials.

**Requirements:** R9, R11, R13, R14, R15, R16, R17, R18; F1

**Dependencies:** U2

**Files:**
- Create: `crates/ppe-core/src/credential_plan.rs` (the plan, the tri-state
  selector, the bind outcome, the audit record, the `credential.bind` hook
  type and its payload)
- Modify:
  - `crates/ppe-core/src/engine.rs` (deny code constants; attach the plan in
    `apply_assertions`; the bind method and its hook dispatch)
  - `crates/ppe-core/src/hooks/metadata.rs` (register `credential.bind` as
    unphased)
  - `crates/ppe-core/src/config.rs` (the `credential_bind:` step list on
    `global`, groups and routes, its layering and key tables, modelled on
    `REVOCATION_BLOCK`)
  - `crates/ppe-core/src/engine.rs` also gains a `StructuralList` variant for
    `credential.bind`, so policy dispatch resolves its steps
  - `crates/ppe-core/src/executor.rs` (an optional plan on `PipelineResult`
    and its builder)
  - `crates/ppe-core/src/lib.rs`
  - `crates/ppe/src/lib.rs` (curated re-exports)
- Test:
  - `crates/ppe-core/tests/assertions_e2e.rs` (`mod routed_credential`)
  - inline tests in `credential_plan.rs`
  - `crates/ppe-core/tests/safety_invariants.rs`

**Approach:**
- On allow, on a route that opts in to a routed credential, the plan captures:
  - the effective selectable set, after the config and APL narrowing;
  - for each entry, its `SecretRef` handle, presentation and `clusters:`;
  - whether the route allows uncredentialed candidates;
  - the strip set;
  - the matched route's name and the decision's extensions;
  - the `Arc<RuntimeSnapshot>` the decision ran on, threaded from the
    `invoke*` entry point that captured it down to `apply_assertions`,
    which today borrows `&RuntimeSnapshot` through `finish`;
  - the config generation, for the audit record only.

  On deny there is no plan, only the decision-time strip.
- Bind takes only the plan, the selector and the context table from the
  host. It maps the selector against the plan and checks the strategy claim
  against the configured presentation. It then resolves the recorded route's
  `credential_bind:` steps on the pinned snapshot and dispatches
  `credential.bind` there, with the recorded extensions and a payload of the
  reference, the mapped secret name and the presentation. A reload between
  decide and bind therefore changes neither the table nor the steps. A
  plugin denial is rewritten before it is returned: the client sees only the
  plugin's code, `http.status` and a generic reason, never
  `proto_error_code` or the plugin's details, which go to the audit record.
  Otherwise bind reads the current bytes through the handle and returns the
  removals (the strip set plus the presentation header) and exactly one set.
- `credential.secret_unavailable` means the handle's current value is
  empty, or fails the CR, LF and NUL header check once presented. A store
  holds no never-resolved value, so this is the only way to reach it. Bind
  denies 503 and never returns removals without the set.
- The hook payload never holds the plan, a `SecretRef` or bytes. A plugin
  that needs a secret uses the existing `read_secret:<name>` capability, as
  on any hook.
- The plugins that run are the route's resolved `credential_bind:` steps.
  Load refuses a step in `sequential` or `transform` mode, and a `concurrent`
  step without `on_error: fail`.
- A selected `concurrent` step that faults or did not run denies with
  `credential.bind_unavailable`. Count only `concurrent` steps: `audit` and
  `fire_and_forget` steps never block a bind.
- A step may carry a `config:` override, as `revocation:` steps do. Add the
  block to `OVERRIDABLE_STEP_LISTS`, or an override loads and is ignored.
- Keep `credential.bind` out of the route cache, as `filter_entries_by_route`
  does for rate limits and revocation. Bind runs on older snapshots by design,
  and the cache is shared across snapshots.
- Bind returns the request's context table on success and on denial, as
  `check_revocation` does. A host that loses it cannot run later hooks.
- A denial's client-visible details carry the code, `http.status` and a
  generic reason only. It never sets `proto_error_code`. The reference and the
  secret name go into the audit record only. No part carries bytes.
- A "decision without a credential" selector on an opted-in route denies with
  `credential.decision_missing`. With `allow_uncredentialed`, bind returns the
  removals and no set, records its own audit outcome, and dispatches no
  `credential.bind` step, since there is no credential to judge.
- Plugin denials follow the same rule. Test: a `concurrent` plugin denies
  with `proto_error_code` set and details naming the reference and secret;
  the client violation carries neither, and the audit record keeps both.
- The audit record holds the secret name, the reference, the secret's
  provider kind and, for `env`, `file` and `vault`, its provider ref; for
  other kinds a SHA-256 fingerprint of the ref, since a custom ref can embed
  a token, the outcome code and the generation. The host
  logs it. The provider ref is what makes a mispaired row visible.
- The plan is single-use, because bind takes ownership of it. It is not
  `Clone` or `Serialize`, and its `Debug` is redacted.
- Keep the bind API per-destination-callable. Bind is an engine method, not
  a method on a type a filter can share, so a later form that binds once per
  destination (the MCP broker, praxis-proxy/ai#2191) is additive and still
  binds each destination at most once.

**Execution note:** Implement the deny matrix test-first. Each code is a
security outcome.

**Patterns to follow:**
- `skipped_checkers` in `crates/ppe-core/src/revocation/check.rs`
- `deny_missing_assertion`, for the shape of a violation with details only.
  Do not copy its `with_proto_error_code` call.
- `SecretHeaderProvenance` for redaction
- the `PipelineResult` builder

**Test scenarios:**
- Happy path, Covers AE1: an OpenAI reference with the bearer claim yields
  `Authorization: Bearer <openai>`. An Anthropic reference with the `apikey`
  claim yields only `x-api-key`. Both removal lists include `authorization`
  and `x-api-key`.
- Error path, Covers AE2: an unknown reference returns
  `credential.reference_undeclared` with 503 and no set.
- Error path, Covers AE3: a reference that is declared globally but outside
  the route's `allow` returns `credential.reference_not_allowed` with 403.
- Error path, Covers AE4: a bearer presentation with an `apikey` claim returns
  `credential.strategy_mismatch`.
- Error path, Covers AE5: the "no decision" selector, on an opted-in
  route, returns `credential.decision_missing`. The "no credential" selector
  on that route also denies. A route without a block produces no plan.
- Happy path: with `allow_uncredentialed`, the "no credential" selector returns
  the removals and no set, and the "no decision" selector still denies.
- Error path: the OpenAI reference with the Anthropic cluster returns
  `credential.destination_not_allowed` (503) and no set.
- Error path: refresh a `file` secret to a value containing LF, then bind.
  Bind returns `credential.secret_unavailable` (503) and no set.
- Edge case, Covers AE8: a policy deny produces no plan, the strip set is
  applied, and nothing is injected.
- Integration, Covers AE9: decide, then refresh the secret, then bind. Bind
  uses the new bytes. A binding produced before the refresh keeps the old
  bytes.
- Integration: decide, then `reload_secrets` (unchanged binding), then bind.
  Bind succeeds through the retained handle.
- Integration: decide, then `reload_secrets` repointing `openai_provider`,
  then bind. The in-flight plan binds the old bytes, and the next decision
  binds the new ones.
- Integration: decide, then reload the config with different
  `credential_bind:` steps, then bind. The old steps run, and the audit
  record carries the old generation. Then decide and bind again: only the new
  steps run.
- Integration: the context table bind returns, on success and on denial, works
  in a later hook.
- Error path: every `credential.*` denial carries no `proto_error_code`, and
  its client-visible details contain neither the reference nor the secret
  name.
- Edge case: a plan's `Debug` output and the audit record contain no secret
  bytes (`Planted` leak check).
- Error path, Covers AE13: a plugin on `credential.bind` denies one mapped
  secret name. Bind returns its violation and no set; another name binds.
- Happy path, Covers AE15: with two rows for one reference, a plan narrowed
  to `openai_premium` binds it. A plan narrowed to neither returns
  `credential.reference_not_allowed`; a plan holding both returns
  `credential.reference_ambiguous` (503) and no set.
- Edge case: the `credential.bind` payload seen by a plugin carries the
  reference and the secret name, and no bytes (`Planted` leak check).
- Edge case: a mapping failure (undeclared, not allowed, strategy mismatch)
  denies before the hook runs, so no plugin sees an unmapped reference.
- Edge case: dispatching `credential.bind` does not apply assertions, because
  the hook is unphased.
- Happy path: in policy dispatch mode, a plugin listed in a route's
  `credential_bind:` runs on bind, and a plugin that declares the hook but
  is not listed does not. A route that sets `replace_inherited` drops the
  global steps.
- Error path, Covers AE13: a `credential_bind:` step in `sequential` or
  `transform` mode fails to load, and so does a `concurrent` step with
  `on_error: ignore`.
- Integration: `credential.bind` is recorded as `HookPhase::Unphased` and is
  dispatched only from bind, never installed by the visitor. Extend
  `crates/ppe-apl-runtime/tests/hook_phase_agreement.rs`, or add a sibling,
  so the recorded phase and the dispatch site are checked together.
- Error path: a `credential_bind:` step naming a plugin that does not declare
  `credential.bind` fails to load, as a `revocation:` step does.
- Error path: the host disables a listed `concurrent` plugin, then binds. Bind
  returns `credential.bind_unavailable` (503) and no set. The same on a disabled
  `audit` plugin still binds.
- Edge case: a `credential_bind:` step with a `config:` override runs with the
  overridden value.

**Verification:** Every deny code is reachable and documented. The built-in
step does no I/O and does not allocate a secret copy outside a `Zeroizing`
buffer.

---

- U4. **PPE suites, docs, migration guide, release notes**

**Goal:** Prove the contract through the reference host and suites, and
document configuration, host obligations and migration.

**Requirements:** R17, R18, R20; success criteria

**Dependencies:** U3

**Files:**
- Modify:
  - `tests/utils/src/host.rs` (a call mode that binds after evaluating)
  - `tests/integration/tests/suite/scenarios/assertions.rs`
  - `tests/security/tests/suite/redaction.rs`
  - `tests/resilience/tests/suite/concurrency.rs`
  - `docs/content/reference/assertions.md`
  - `docs/content/reference/configuration.md`
  - `docs/content/guides/llm-routes.md`
  - `docs/content/guides/host-integration-guide.md`
  - `CHANGELOG.md`
- Create:
  - `tests/integration/fixtures/routed-credential.yaml`
  - `docs/content/guides/provider-credentials.md`, the migration note: every
    `credential_inject` field (`name`, `namespace`, `key`, `strategy`,
    `header`, `file`, `env_var`, `value`, the built-in strip, the header rules,
    503) mapped to its PPE or Praxis equivalent, or the reason it is dropped.
    `projected_credential_mount_base` is listed as dropped: PPE refuses an
    undeclared reference, so a new reference needs a PPE config reload. The
    note also covers token whitespace: `credential_inject` trims all of it,
    PPE's `file` provider removes one trailing newline, and a file with more
    denies with `credential.secret_unavailable`
- Test: the suites above, plus `crates/ppe/tests/docs_examples/main.rs`, which
  automatically loads the new YAML fences

**Approach:**
- The host guide documents the obligations:
  - keep the plan;
  - bind after routing: in the first host hook that runs after the router
    publishes, whichever phase evaluated;
  - bind once per routing decision: a host that routes again for a new provider
    evaluates again and binds the new plan;
  - apply the removals, then the set;
  - log the audit record;
  - map statuses.
- The `provider-credentials` guide also says that:
  - narrowing denies rather than steers routing;
  - `allow_credentials: metadata.<path>` is the recommended form for
    subscriptions. With `when:` rules, a caller no rule matches keeps every
    credential the route allows;
  - FIPS builds of praxis-ai keep `credential_inject` for now.
- Docs examples load as full documents, or carry a `<!-- validate: ... -->` marker.

**Test scenarios:**
- Integration, Covers AE1: the reference host forwards two calls with
  different references and observes the provider header on each. The caller's
  `Authorization` is never forwarded.
- Integration, Covers AE15: two callers make the same request and the router
  picks the same reference for both. Their fetched subscriptions narrow to
  different secrets, and the upstream sees a different key for each. A
  subscription that allows neither key, or both, forwards nothing.
- Integration, Covers AE2 and AE3: denials surface their violation code and
  status through `Outcome`.
- Security: secret bytes never appear in the decision log, the audit record,
  violation details, or the artifact.
- Resilience: concurrent binds during a refresh loop each see a consistent
  value, either the old one or the new one, never torn.

**Verification:** `make ci` is green. The docs examples load. The CHANGELOG
has `Added` entries.

---

### Phase 2: Praxis core (`praxis`)

- U5. **Typed `RouteDecision` and pipeline checks**

**Goal:** Add the write-once routing decision record, shared upstream-binding
publication, the trait capabilities, and the build-time ordering checks.

**Requirements:** R1, R2, R3, R4, R5

**Dependencies:** None

**Files:**
- Create: `praxis: crates/filter/src/route_decision.rs`
- Create: `praxis: crates/filter/src/pipeline/checks/route_decision.rs`
- Modify:
  - `praxis: crates/filter/src/context.rs`
  - `praxis: crates/filter/src/filter.rs` (`publishes_route_decision`,
    `binds_route_credential` capabilities)
  - `praxis: crates/filter/src/pipeline/build.rs`
  - `praxis: crates/filter/src/pipeline/checks/binding.rs`
  - `praxis: crates/filter/src/pipeline/http.rs` (freeze integration, if needed)
  - `praxis: crates/filter/src/builtins/http/traffic_management/iterative_request_router/{mod,streaming}.rs`
    (clear the decision at each iteration boundary)
  - `praxis: crates/filter/src/builtins/http/security/credential_injection/filter.rs`
    (declare `injects_upstream_credential`)
  - `praxis: crates/filter/src/lib.rs`
  - `praxis: docs/architecture/upstream-binding.md`
- Test:
  - `praxis: crates/filter/src/pipeline/tests.rs`
  - inline tests in `route_decision.rs`

**Approach:**
- The record holds:
  - the cluster;
  - the candidate id;
  - the credential requirement: none, or required, with a typed reference and
    a strategy claim;
  - the name of the router that decided;
  - an optional overlay revision.

  It is `#[non_exhaustive]` and built through constructors that validate the
  reference.
- The public publish API fails if a decision already exists, and it sets
  `ctx.cluster`. When upstream binding is enabled for the publisher, it also
  publishes `BoundUpstream` using the same cluster and catalog-resolved
  metadata. Validate every input and any existing binding before committing
  any of these writes; an error leaves all state untouched. A matching frozen
  binding retains its existing metadata. There is also a public getter. The
  record is stored in
  `ctx.extensions` under a praxis-filter-private wrapper type, as
  `BoundUpstream` is, so it survives the copies between phases and cannot be
  forged from another crate. It is never written to `filter_metadata`.
- Integrate external routing publishers with `enable_upstream_binding` and
  `binds_upstream`, so the existing executor freezes a jointly published
  binding before branches and bound-body consumers run. The cluster catalog
  stays configuration; it is never supplied through caller-controlled metadata.
  Credential-only pipelines publish no `BoundUpstream` and require no freeze.
- At build time, in a chain with a binder:
  - at most one filter declares itself a publisher;
  - a binder must be reachable only after a publisher;
  - a binder with no publisher in the chain is refused;
  - when upstream binding is active, its publisher must be the same filter;
    a separate binding router is refused;
  - a non-publishing `selects_cluster` filter reachable before the publisher
    is refused;
  - a `selects_cluster` filter, or a ReEnter edge back to the publisher,
    reachable after the binder is refused.
  - a filter that declares `injects_upstream_credential` is refused anywhere
    in the pipeline, before or after the binder. Core `credential_injection`
    declares it here; `credential_inject` declares it in U8;
  - an IRR reachable after the binder is refused. The IRR does not report
    `selects_cluster`, so the previous check does not cover it.
- Run the same checks on each IRR step pipeline, through
  `step_ordering_errors`. A step inherits nothing from its parent: a binder in a
  step needs its publisher in that step.
- The rustdoc of `binds_upstream` and `docs/architecture/upstream-binding.md`
  both say that only the built-in `router` may publish a binding. Update both.
- Gating invariant, shared with U6: after bind, every re-dispatch (retry,
  hedge, endpoint reselection, `intelligent_route` session failover) keeps
  the bound cluster, is refused, or re-runs bind for the new cluster. U5 is
  not done until a test shows each path holds it:
  - retry and hedge: `praxis: crates/protocol/src/http/pingora/handler/{retry.rs,request_filter/hedge.rs}`
    and the `EndpointReselector` they use;
  - IRR steps: `praxis: .../iterative_request_router/{mod,streaming}.rs`;
  - `fallback_cluster` (praxis#1717) is not in the baseline. Whichever lands
    second upstream must extend its load-time check and its runtime refusal to
    the credential binder. List it in the final handoff.

**Patterns to follow:**
- `publish_bound_upstream` and `freeze_bound_upstream`
- the checks in `checks/binding.rs`

**Test scenarios:**
- Happy path: publishing sets `ctx.cluster` and the getter returns the record.
- Happy path, Covers AE11: in a pipeline using upstream binding, the same
  publication sets both records to the selected cluster with catalog metadata;
  the executor freezes the binding before any branch or bound-body consumer.
- Edge case: a pipeline using only credential binding publishes no
  `BoundUpstream`, and a matching existing frozen binding retains its metadata.
- Error path: a second publish or conflicting existing binding returns an
  error without changing either record or `ctx.cluster`.
- Edge case: "required: none" and "no decision" are distinguishable to a
  reader.
- Error path, Covers AE7: a chain with two publishers, a binder placed before
  the publisher, or a binder without a publisher each fails to build with a
  named error.
- Error path, Covers AE11: a separate upstream-binding publisher, a branch or
  IRR-step publisher, or a ReEnter path over the shared publisher is refused by
  the existing upstream-binding checks.
- Error path: `router`, then `intelligent_route`, then `policy` (binder) fails
  to build, because a non-publishing cluster selector runs before the
  publisher.
- Error path: `intelligent_route`, then `policy` (binder), then a cluster
  selector fails to build, because it could repoint a bound request.
- Error path: a publisher and a binder followed by an IRR fail to build. So
  does a binder in an IRR step whose only publisher is in the parent.
- Error path: a binder and core `credential_injection` in one pipeline fail to
  build, in either order and inside a branch. In separate IRR steps they build.
- Integration: an IRR step that publishes runs twice. Both publications
  succeed, and each iteration reads its own decision.
- Integration: an IRR step publishes, and the next step does not. The next step
  reads no decision. Cover the buffered and the streaming path.
- Integration: the record survives from the request phase into the
  selected-upstream body phase, where the Anthropic translator reads it.
- Error path: a reference with an oversized or invalid field is refused by the
  constructor.

**Verification:** Existing pipelines build unchanged. The new checks fire only
on filters that declare the new capabilities.

---

- U6. **Policy filter binds after routing**

**Goal:** Keep the plan from evaluation, bind in the policy filter's own
`on_request` on every request type, apply the strip and set, and reject on
denial.

**Requirements:** R3, R9, R11, R13, R14, R16, R17, R18; F1

**Dependencies:** U4 and U5, with PPE taken from the local patch

**Files:**
- Modify:
  - `praxis: crates/filter/src/builtins/http/security/policy/filter.rs`
  - `praxis: crates/filter/src/builtins/http/security/policy/request_state.rs`
  - `praxis: crates/filter/src/builtins/http/security/policy/assertions.rs`
  - `praxis: crates/filter/src/builtins/http/security/policy/request_headers.rs`
  - `praxis: crates/filter/src/builtins/http/security/policy/error.rs`
  - `praxis: crates/filter/src/builtins/http/security/policy/config.rs`
  - `praxis: crates/filter/src/builtins/http/security/policy/llm.rs`
  - `praxis: crates/filter/src/builtins/http/security/policy/response_rules.rs`
  - `praxis: Cargo.toml` and `Cargo.lock` (the PPE patch, in the wiring commit)
- Create:
  - `praxis: examples/configs/security/policy-routed-credential.yaml`
  - its example test under `praxis: tests/integration/tests/suite/examples/`
- Test:
  - `praxis: crates/filter/src/builtins/http/security/policy/tests.rs`
  - `praxis: tests/integration/tests/suite/examples/policy_routed_credential.rs`

**Approach:**
- The filter declares `binds_route_credential` when its policy has any
  `request.credential` block, even a table with no opted-in route. Otherwise a
  half-migrated policy would skip step 2 and forward the caller's credential.
  Such a policy requires a publisher earlier in the chain (U5), so a chain
  without a router needs a policy without the block.
- Wherever evaluation runs (head, StreamBuffer pre-read, `admit_http_fallback`
  or `on_request`), the plan is stored in `filter_state`, with the reply format
  (plain HTTP, `llm:` or JSON-RPC) and the JSON-RPC request id, which the
  filter drops after the pre-read today. Nothing else is stored: the plan
  already records the matched route and the decision's extensions. In
  `on_request`, before the "admission complete" early return, the filter:
  1. reads `RouteDecision`;
  2. if the decision requires a credential and no plan was stored, removes
     the policy's union credential strip set (every level's strip set and
     every `mapping` presentation header, with `authorization` and
     `x-api-key`) and rejects
     with `credential.route_not_enabled` (503). Without this, the caller's
     credential would reach the provider on a route that did not opt in;
  3. checks that `RouteDecision`, `ctx.cluster` and any `BoundUpstream` agree,
     raising `credential.cluster_mismatch` before bind on a mismatch;
  4. builds the selector, with the decision's cluster as the destination;
  5. takes the request's context table, calls bind with the plan, the selector
     and the table, and restores the returned table before acting on the
     outcome;
  6. applies the removals, then the set, through `request_headers`;
  7. records the audit record in its decision logging.
- A denial in `on_request` is rendered in the stored reply format:
  `http_authz_rejection`, `llm_deny_rejection` or `json_rpc_error_rejection`.
- `filter_policy_block` also removes `credential_bind`. The metadata-only
  response engine drops the plugins those steps name, and it never binds.
- To run inside an IRR step, the filter declares `repeats_request_head` in every
  head admission mode whose work the later phases repeat. Confirm the `Gate` and
  `Defer` modes separately. Land this as its own commit.
- The PPE upgrade needs source changes: `TokenUsage` gained fields, so the
  literal in `praxis: .../policy/llm.rs` must set them or use
  `..Default::default()`. Read the PPE CHANGELOG for config that now fails to
  load, such as `identity/jwt` outside `mode: sequential`.
- praxis#1592 and praxis#1729 (both open) change `filter.rs`, and praxis#1729
  also changes `request_state.rs`. Expect conflicts when this goes upstream.
- Gating invariant, shared with U5: after bind, a retry, hedge, endpoint
  reselection or `intelligent_route` session failover keeps the bound
  cluster, is refused, or re-runs bind for the new cluster. A re-dispatch
  never carries the first provider's credential to another cluster.
- `GovernedNames::from_config` also collects each level's credential strip
  set and the presentation header names from `mapping`, so the strip and set
  reach the wire. `http_request_policy` treats an opted-in credential block
  as a request assertion, so a policy whose only assertion is a credential
  block still enables the HTTP authorization path.
- The presentation headers declared by the policy are checked against the
  reserved prefixes when the filter is constructed.

**Patterns to follow:**
- `request_state` access through `state_mut`
- `apply_request_assertions`
- `deny_with_rejection`

**Test scenarios:**
- Integration, Covers AE1 (the example test): a stub publisher selects each
  candidate in turn. The upstream sees the right single header, and the
  caller's `Authorization` is absent.
- Error path, Covers AE5: no publisher runs on the request, so it is rejected
  with `credential.decision_missing`.
- Integration: one model has a keyless and a keyed candidate, on a route with
  `allow_uncredentialed`. Each upstream sees no caller credential, and only the
  keyed one sees a provider credential.
- Error path: a decision pairs one provider's cluster with another's reference.
  The request is rejected with `credential.destination_not_allowed`.
- Error path: the decision's cluster differs from `ctx.cluster` (changed by a
  later filter), so it is rejected with `credential.cluster_mismatch`.
- Error path, Covers AE11: `ctx.cluster` matches the decision but an existing
  `BoundUpstream` differs; reject with `credential.cluster_mismatch` (503)
  before bind, and assert no credential is injected or request forwarded.
- Integration, Covers AE11: shared publication, freeze and policy bind produce
  one provider credential for the cluster seen by a bound-consuming load
  balancer. A credential-only chain still binds without `BoundUpstream`.
- Error path, Covers AE2 and AE3: bind denials map to 503 and 403 with their
  codes on the HTTP and `llm:` paths. On an MCP route the same denials return
  HTTP 200 with a JSON-RPC error that carries the code and the original request
  id, for a string and a numeric id.
- Integration: `policy` in an IRR step loads and binds in each head admission
  mode it supports. Identity and the pre-identity limit each run once per step
  execution.
- Integration: a response hook runs after a successful bind.
- Integration: a policy with a `credential_bind:` step and a metadata-only
  `post_invocation` rule loads.
- Integration: an IRR falls back from one provider step to another. Each
  upstream sees only its own credential.
- Covers AE6: a `json_body` filter writing `intelligent_route.credential.name`
  from the body does not change the bound credential.
- Error path: a presentation header under `x-praxis-` fails at filter
  construction.
- Covers AE8: a policy deny produces no plan, the caller's credentials are
  stripped, and the request is rejected.
- Edge case: a route without an opt-in, whose router publishes no decision
  or one requiring no credential, leaves `on_request` behaviour unchanged.
- Error path, Covers AE5: on a filter that declares the binder capability, a
  router publishes a decision requiring a credential on a route that did not
  opt in. The request is rejected with `credential.route_not_enabled` (503),
  the caller's `Authorization` and `x-api-key` are stripped, and nothing is
  forwarded.
- Error path: the same, with a mapping table and no opted-in route anywhere.
- Error path: after bind, a failover, retry or hedge to a different cluster
  never sends the first provider's credential; it is refused or re-bound
  for the new cluster.
- Integration: a plain HTTP route with a StreamBuffer filter after `policy`
  evaluates in the pre-read and still binds correctly in `on_request`, after
  the router has published.
- Integration: a policy whose only assertion is a credential block strips the
  caller's `Authorization` on the wire.
- Error path: the HTTP and JSON-RPC rejection bodies for each `credential.*`
  code contain neither the reference nor the secret name, and an `llm:`
  denial is not rendered as "policy pending".

**Verification:** The existing policy example and integration tests still
pass. The new example test passes under `cargo xtask lint-example-tests`.

---

- U7. **File secret provider and refresh driver** (implemented)

**Status:** implemented ahead of the rest of this plan by praxis#1737 (provider
registration and PPE 0.8.0) and praxis#1738 (background refresh), both merged
to Praxis main on 2026-12-07; Praxis main pins `praxis-policy` 0.8.0. The #302
fix (#338) merged before the 0.8.0 release on 2026-12-04, so the release
dependency is met. This unit is kept as a record of what U6 and U9 can rely
on.

**Goal:** Register PPE's `file` provider and call `refresh_secrets()` off the
request path, on an interval and when a watched file changes.

**Requirements:** R19; F3

**What shipped:**
- The bundled `file` provider is registered on every engine the filter builds
  and requires `base_dir` (`base_dir: /` is the explicit opt-in for any path).
  `vault` and host-registered providers are registered too.
- Config: `secrets.refresh_interval_secs` (default 60, 5 to 86400; `0` turns
  refresh off) and `secrets.watch_files` (default `true`; refused with the
  timer off).
- One refresher thread per filter, on its own current-thread runtime, with a
  per-engine timeout and its own HTTP connection pool. Refresh never waits for
  a `subrequest_max_connections` slot.
- Watching is non-recursive on each `file` provider's `base_dir` and each
  value's own directory, re-attached by path after a remove, move or rescan.
  That covers the Kubernetes `..data` swap. Other layouts are picked up by the
  timer.
- Dropping the filter (as on a reload) signals the thread and returns without
  joining; the thread exits after any refresh in progress.
- A failed read keeps the last good value. Health is published per provider
  and `config_path`: `praxis_policy_secrets_healthy`,
  `praxis_policy_secrets_refresh_failures_total`,
  `praxis_policy_secrets_last_success_timestamp_seconds`.

**Still true for U6 and U9:**
- A file swap or watcher event does not synchronize binds with refresh. The
  rotation guarantee starts when the affected secret has been successfully
  refreshed in the engine that binds; binds before then may use the last good
  value. Already-bound
  requests retain their bytes. Bounded staleness remains out of scope (#375).
- PPE reads the live store per assertion (praxis-proxy/policy#425) and
  refreshes providers one at a time (praxis-proxy/policy#426). A single
  credential header per bind is not affected by the first.
- A filter with inference response hooks owns two engines, each resolving and
  refreshing its own secrets (praxis-proxy/policy#420). The plan is bound by
  the engine that decided it, so a refresh in the other engine does not
  change what bind reads. Refresh reporting must say which engine refreshed,
  so the AE9 test can wait on the binding engine.

**Test scenarios still owed by this plan** (U9, once bind exists):
- Integration, Covers AE9: after a `..data` swap and a successful refresh in
  the binding engine, subsequent binds use the new bytes; a binding taken
  before keeps the old.
- Resilience, Covers AE9: bind's built-in step performs no request-time I/O
  during refresh.

**Verification:** praxis#1738's end-to-end mount-swap test covers rotation
with the Praxis host alone. Together the two PRs cover praxis#1409 and
praxis#1597.

---

### Phase 3: praxis-ai (`praxis-ai`)

- U8. **Routers publish `RouteDecision`**

**Goal:** `intelligent_route` and `provider_route` publish the typed record and
keep the legacy keys as a dual write.

**Requirements:** R1, R4, R6

**Dependencies:** U5, taken from the local Praxis patch

**Files:**
- Modify:
  - `praxis-ai: filters/src/routing/metadata.rs`
  - `praxis-ai: filters/src/routing/descriptor.rs` (`validate_credential`)
  - `praxis-ai: filters/src/routing/intelligent_route.rs`
  - `praxis-ai: filters/src/routing/provider_route.rs`
  - `praxis-ai: filters/src/routing/credential_inject.rs` (declare
    `injects_upstream_credential`)
  - `praxis-ai: CHANGELOG.md`
  - `praxis-ai: Cargo.toml` and `Cargo.lock` (the Praxis and PPE patches, in the
    wiring commit)
- Test: the inline tests in those files, and
  `praxis-ai: tests/integration/tests/suite/examples/{intelligent_route_*,provider_route}.rs`

**Approach:**
- `CandidateCredential` maps onto the core typed reference and strategy claim.
  The core values are built inside `validate_credential`
  (`praxis-ai: filters/src/routing/descriptor.rs`), which both
  `validate_candidates` (config load) and `validate_overlay_candidates`
  (overlay ingestion) call. Today it checks only a supported strategy and
  1-256 non-blank bytes per field; with the core constructor, an invalid
  reference or unsupported strategy refuses the config or overlay. Routers
  store and publish the pre-validated values, so a request never meets a
  reference error.
- `provider_route` has its own copy of these checks in its route validation.
  Replace it with the shared function, so both routers accept the same
  references.
- `provider_route` reports its route clusters through `selected_clusters`.
  Without it, the bound-cluster coverage check sees no clusters and passes. This
  also turns on the existing check that a load balancer serves each cluster, so
  a config with a mismatch now fails to load. Record both refusals in the
  CHANGELOG.
- Both routers declare `publishes_route_decision`.
- `credential_inject` declares `injects_upstream_credential`, so the refusal is
  active before praxis-ai takes a Praxis that can bind (U6).
- The Kubernetes name rules are stricter than today's check and apply even to
  users who never adopt policy binding. Record them in the CHANGELOG as a
  breaking change: rename the reference in both the candidate and the
  `credential_inject` entry.
- Both implement `enable_upstream_binding` and declare `binds_upstream` when
  given a cluster catalog. They use the shared core publication API for the
  decision, `ctx.cluster` and optional `BoundUpstream`, before writing legacy
  metadata. A publication failure leaves all routing state unchanged.
- Declaring `binds_upstream` makes a router the binding publisher in any
  pipeline that reads a binding. A chain that pairs the core `router` with one
  of these routers, or runs one in a branch or an IRR step that reads the
  binding, loads today and is refused afterwards. No shipped example does this.
  Record it in the CHANGELOG.
- When the cluster is already set, `intelligent_route` keeps its
  "preserved, publish nothing" behaviour. A chain that binds credentials must
  therefore not pre-set the cluster. U5's "no non-publishing cluster selector
  before the publisher" check refuses that configuration at build time.
- The management `skip_paths` branch publishes nothing in a credential-only
  pipeline. That is safe because management paths do not opt in. When upstream
  binding is enabled and `management_cluster` is set, it publishes a decision
  that requires no credential, so `BoundUpstream` exists. Without one, a load
  balancer that reads the binding fails the request.

**Test scenarios:**
- Happy path: each router publishes a record whose cluster, candidate and
  reference match its legacy keys.
- Edge case: a candidate without a credential publishes "required: none".
- Error path: a candidate whose `secretRef.name` passes today's 256-byte
  check but is not a DNS-1123 subdomain (such as `OpenAI_Provider`) is
  refused at config load, and the same candidate in an overlay is refused
  at ingestion, keeping the previous overlay. A `provider_route` route with the
  same name is refused at config load.
- Error path: a `provider_route` cluster that no load balancer serves fails to
  load.
- Integration: in a pipeline using upstream binding, a management request
  reaches `management_cluster`.
- Edge case: an overlay-mode decision carries the serving overlay revision.
- Integration: the existing router examples pass unchanged, because the legacy
  keys are still written.
- Integration, Covers AE11: each router in a pipeline using upstream binding
  publishes matching records, is frozen before branches run, and supplies the
  same cluster to policy bind and the bound-consuming load balancer.

**Verification:** Both routers publish the record. Request-time behaviour is
otherwise unchanged. Each new load-time refusal is in the CHANGELOG.

---

- U9. **Migrate consumers and retire `credential_inject`**

**Goal:** Move the Anthropic translator to `RouteDecision`, switch the example
chains to `policy` binding, deprecate `credential_inject`, and publish the
migration note.

**Requirements:** R6, R20; success criteria

**Dependencies:** U6, U7, U8

**Files:**
- Modify:
  - `praxis-ai: apis/src/anthropic/openai_chat_completions_to_anthropic/mod.rs`
    (`validate_profile_credential`)
  - `praxis-ai: filters/src/routing/credential_inject.rs` (deprecation warning
    at construction, naming FIPS builds and projected mounts as cases with no
    replacement yet)
  - `praxis-ai: examples/configs/provider-route.yaml`
  - `praxis-ai: examples/configs/openai-selected-provider-{legacy-fixture,version-fixture}.yaml`
  - `praxis-ai: examples/configs/inference/fallback-with-provider-translation.yaml`
    (`policy` goes inside the fallback step, if U6 confirms its head mode)
  - `praxis-ai: tests/integration/fixtures/anthropic/chat-to-anthropic-live.yaml`
  - `praxis-ai: .coderabbit.yaml` (its routing rule says only
    `credential_inject` may consume the credential reference)
  - `praxis-ai: docs/filters/providers/credential_inject.md` (deprecated; links
    to the PPE guide)
  - `praxis-ai: docs/architecture/routing-facts.md`
  - `praxis-ai: docs/guides/{routing,anthropic}.md`
- Test:
  - `praxis-ai: tests/integration/tests/suite/examples/{provider_route,inference_fallback_provider,intelligent_route_selected_anthropic_legacy}.rs`
  - the translator's inline tests

**Approach:**
- The translator reads the strategy claim and the reference from
  `RouteDecision`. It also copies both into its own request-bound profile, so
  move that copy too. Its behaviour for API-key validation is unchanged.
- The example chains place `policy` after the router, with a PPE policy whose
  routes opt in to the routed credential. That policy is the issue's acceptance chain.
- Two examples keep `credential_inject`, because they resolve references from a
  projected mount that PPE cannot onboard without a reload:
  `intelligent-route-projected-credentials.yaml` and
  `openai-selected-provider-legacy-translation.yaml`. `docs/guides/anthropic.md`
  builds on the second, so its setup steps stay and gain the deprecation note.
- The migration note is the PPE guide from U4, linked from the deprecated
  filter doc.

**Test scenarios:**
- Integration, Covers AE1: the `provider-route` example with `policy` and no
  `credential_inject`. The backend sees the correct single header for each
  candidate.
- Happy path: the translator accepts an `apikey` decision and rejects a
  `bearer` one, exactly as it did with the legacy keys.
- Edge case: constructing `credential_inject` logs a deprecation warning and
  otherwise behaves as before.
- Error path: a chain containing both `credential_inject` and a policy filter
  that binds credentials fails to build.
- Integration: the fallback example with `policy` in the fallback step. After
  the primary fails, the Anthropic backend sees only its own `x-api-key`.
- Resilience, Covers AE9: bind's built-in step performs no request-time I/O
  during refresh.
- Integration, Covers AE9 composed: under the `provider-route` example chain,
  swap a mounted credential file and wait for that secret's successful refresh.
  A subsequent bind carries the new header bytes, without a restart.

**Verification:** No example chain uses `credential_inject`, except the two
projected-mount examples, and the fallback example if U6 finds that `policy`
cannot run in its step. The #380 acceptance criteria hold end to end.

---

## System-Wide Impact

- **Interaction graph:**
  - The PPE result gains a plan.
  - The Praxis context gains a decision slot and three filter capabilities.
  - The policy filter's `on_request` gains a bind step.
  - The routers gain a publish call.
- **Error propagation:**
  - Every bind failure becomes a coded host rejection with a mapped status.
  - Pipeline misconfiguration fails at build time, not per request.
- **State lifecycle risks:**
  - The plan lives in per-request filter state and is consumed by bind.
  - The refresh thread lifetime is tied to the filter, and is rebuilt on a
    config reload.
- **API surface parity:**
  - The legacy metadata keys continue until `credential_inject` is deleted.
  - Hosts that ignore the plan forward with the caller credential stripped and
    no provider credential. That fails at the provider and leaks nothing.
- **Integration coverage:** AE1 must be proven in the praxis-ai example test
  (U9), not only in unit tests.
- **Unchanged invariants:**
  - Existing `secret.<name>` entries without `present:` render byte-identical
    output.
  - Existing `strip:` semantics and the request floor are unchanged.
  - Router request-time behaviour is unchanged apart from the publish call.
- **New load-time refusals in praxis-ai** (U8), for existing configs:
  - a credential reference that is not a valid Kubernetes name or key;
  - a `provider_route` cluster that no load balancer serves;
  - a second binding publisher, or one in a branch or IRR step, in a chain that
    reads a binding.

---

## Risks & Dependencies

| Risk | Mitigation |
|------|------------|
| Work reaches an upstream repo by mistake | Push only to `faraujo`, always naming the remote |
| The fork wiring leaks into an upstream PR | It sits in its own commit, dropped first |
| Pre-setting the cluster makes `intelligent_route` skip publishing | U5 refuses a non-publishing cluster selector reachable before the publisher |
| A filter between the router and the policy changes `ctx.cluster` | The cluster-consistency check in U6 denies it |
| A filter after the policy changes `ctx.cluster` once the credential is bound | U5 refuses any cluster selector, or ReEnter edge to the publisher, reachable after the binder |
| A retry, hedge or failover moves a bound request to another cluster | Gating invariant for U5 and U6: keep the cluster, refuse, or re-bind. `fallback_cluster` (praxis#1717) needs its credential guards extended to the binder |
| An IRR step reuses the previous step's decision, or a looping step cannot publish | The IRR clears the decision at each iteration boundary (U5) |
| An IRR step refuses `policy` because of its request-head phase | `policy` declares `repeats_request_head` (U6). Otherwise the fallback example keeps `credential_inject` |
| Praxis and praxis-ai end up on different PPE versions | Both patch PPE to the same branch, and U8 checks that the lock holds one PPE source |
| A router requires a credential on a route that did not opt in | The policy filter strips and rejects with `credential.route_not_enabled` (U6) |
| `credential_inject` overrides the typed binding during migration | Praxis core refuses a chain containing both (U5, U8) |
| Core `credential_injection` replaces or joins the bound credential | Praxis core refuses a pipeline containing both (U5) |
| A routing overlay pairs a cluster with another provider's reference | Each mapping row lists its `clusters:`, and bind denies any other (U2, U3) |
| Hosts mishandle the two-step API | The host guide (U4), and the plan being single-use and not `Clone` |
| A mapping row pairs one provider's reference with another provider's secret | Unverifiable in general. The audit record carries the reference and the provider ref (a fingerprint for custom kinds), and `file` rows warn at load when the path does not follow the reference (U2, U3) |

---

## Documentation / Operational Notes

- **PPE:**
  - the assertions reference
  - the configuration reference (secrets and reload)
  - the `llm-routes` and host integration guides
  - a new `provider-credentials` guide containing the migration note
  - the CHANGELOG
- **Praxis:**
  - generated policy filter docs (secret providers, refresh, routed credential)
  - the new example config
- **praxis-ai:**
  - the deprecated `credential_inject` doc
  - the routing-facts and guide updates
- **Going upstream** is separate work, after this plan:
  1. Drop the wiring commits.
  2. PPE lands and is released first. Praxis then raises its `ppe` version, and
     praxis-ai updates Praxis and raises `ppe` in the same change.
  3. Delete `credential_inject` once the conditions in Deferred to Follow-Up
     Work hold.

---

## Sources & References

- **Origin document:** `docs/brainstorms/2026-12-03-routed-provider-credential-injection-requirements.md`
- **Issues:**
  - praxis-proxy/policy#380, #302, #375, #316, #139, #291, #384
  - praxis-proxy/praxis#1409, #1597, #1384, #1592, #1717, #1729, #1786, #1787,
    #1794
- **Learnings:**
  - `.sketchpad/291_review_summary.md`
  - `.sketchpad/384_review.md`
  - `.sketchpad/_v1_issues.md`
