---
issue: https://github.com/praxis-proxy/policy/issues/379
discussion: >-
  Choose one authentication method per request from request attributes,
  using APL when:/do: steps and first_applicable groups in authentication:.
repos:
  - policy
status: proposed
authors:
  - terylt
graduation_criteria:
  - APL accepts quoted header subscripts and a starts_with comparison, in
    authorization and authentication alike.
  - A first_applicable group expresses the MaaS order from issue 195, and a
    selected method that rejects its credential denies without trying the
    next.
  - |
      A when:/do: step using run(name) copies between authorization: and
      authentication: unchanged, and steps that are not allowed in
      authentication: are refused at load by name.
  - >-
    The MaaS order can be written with CEL conditions, an error in a CEL
    condition denies, and a CEL when:/do: step copies between
    authorization: and authentication: unchanged.
---

# Conditional authentication methods ([#379])

## Problem

PPE runs the identity resolvers in `authentication:` before evaluating route policy. The list inherits from `global` through entity defaults and tags to the route. Each `identity.resolve` plugin reads a credential and fills `subject`, `client`, or `caller_workload`; policy then reads attributes such as `authenticated`, `role.hr`, and `client.authorized_scopes`. Praxis runs the plugins before calling the route handler.

Today every listed resolver runs. A missing credential denies with `auth.missing_credential` and stops the chain. A `prefix:` mismatch can decline; if all resolvers decline, PPE denies with `auth.unrecognized_credential`. This works for methods sharing a header with distinct prefixes, but an `x-api-key` resolver denies requests without that header, and a TokenReview resolver with prefix `Bearer ` claims API keys beginning `Bearer sk-oai-`.

[#195]'s MaaS Reference AuthPolicy needs to choose, in order, an API key from
`Authorization: Bearer sk-oai-…`, an API key from `x-api-key`, or Kubernetes
TokenReview for another bearer token. A selected method must deny on a bad
credential; it must not try the next method ([#348]). PPE cannot express that
choice today ([#379]). Route header matching ([#352]) cannot test presence or
prefix without splitting a route.

## Proposal

Accept APL's `when:`/`do:` steps in `authentication:` and add a `first_applicable:` group. A plain conditional runs when its predicate holds. A group runs the first matching branch and treats its result as final. Conditions read only HTTP request attributes, since identity has not been resolved yet. Existing authentication lists keep their order and inheritance.

Use APL's step parser with a narrower set of allowed effects. A `when:`/`do:`
step using `run(name)` can then move between `authorization:` and
`authentication:` unchanged. Identity stays on the existing `identity.resolve`
hook, so Praxis's call order does not change. Making identity an APL effect
would change that host contract and is outside [#379].

Two APL grammar additions land first: quoted subscripts for headers such as `http.request_headers['x-api-key']`, and a `starts_with` comparison. The HTTP bag also gains a parsed view of `Authorization` that follows credential extraction's case and spacing rules. All three also work in authorization rules. Part 3 then adds CEL as a second condition form, in authorization and authentication alike.

## Part 1: APL grammar

APL paths currently allow only letters, digits, and `_` in a segment (`apl-grammar.md`). HTTP headers retain their hyphens in the bag (`ppe-apl-cmf/src/http.rs`), so APL cannot read many credential headers. `contains` checks set membership and returns false for a string (`evaluator.rs`, `CompareOp::Contains`), so it cannot test a bearer prefix.

Add:

```text
http.request_headers['x-api-key']
http.authorization.credentials starts_with 'sk-oai-'
```

A quoted subscript is allowed wherever a path is allowed, including `exists(...)`, and resolves to the literal key. Keep path subscripts too; reject quoted keys containing `.` so they cannot be mistaken for nested paths. `starts_with` takes an attribute on the left and a string literal on the right. It returns false for a non-string attribute, as `contains` does for a non-set. Treat it as an operator only after a path so an attribute named `starts_with` still parses.

Document both additions in `apl-grammar.md`, and show hyphenated headers in `attributes.md`. For example, authorization can then use `require(exists(http.request_headers['x-api-key']))`. Regex matching is outside this change; `starts_with` covers MaaS.

### Parsed `Authorization`

Credential extraction matches a prefix's auth scheme without ASCII case and skips any number of spaces after it, then matches the rest case-sensitively (`CredentialLocation::strip_gate`). A condition written against the raw header, such as `starts_with 'Bearer sk-oai-'`, misses `bearer sk-oai-…` and `Bearer   sk-oai-…`, which the resolver accepts. With a valid `x-api-key` alongside, a group would then choose the header key instead of rejecting the bad bearer key.

Add two attributes to the HTTP bag, built from the same header value the extractor reads:

- `http.authorization.scheme`: the text before the first space, lowercased.
- `http.authorization.credentials`: the text after that space and any further spaces, case kept. Absent when nothing follows the scheme.

Both are absent when the request has no `Authorization` header. When the extractor would find the header ambiguous, reading either is an evaluation error. Factor the split out of `strip_gate` into one function used by both, so a condition and a resolver cannot disagree about the same header.

## Part 2: conditional authentication

### MaaS credential precedence

The plugin configs are abbreviated. [Recipe 7](../content/guides/identity-delegation.md#recipe-7-an-opaque-api-key-resolved-against-a-directory) and [Recipe 12](../content/guides/identity-delegation.md#recipe-12-a-kubernetes-token-reviewed-by-the-api-server) have complete ones.

<!-- validate: fragment -->
```yaml
plugins:
  - name: maas-key-bearer
    kind: identity/api-key
    hooks: [identity.resolve]
    capabilities: [perform_http]
    config:
      credential: { kind: header, name: Authorization }
      prefix: "Bearer "
      provider: { kind: http, url: "https://maas-api.example.com/validate" }
      record_map: { subject: { id: username, roles: groups } }

  - name: maas-key-header
    kind: identity/api-key
    hooks: [identity.resolve]
    capabilities: [perform_http]
    config:
      credential: { kind: header, name: x-api-key }
      provider: { kind: http, url: "https://maas-api.example.com/validate" }
      record_map: { subject: { id: username, roles: groups } }

  - name: cluster-token
    kind: identity/kubernetes-token-review
    hooks: [identity.resolve]
    capabilities: [perform_http]
    config:
      credential: { kind: header, name: Authorization }
      prefix: "Bearer "
      api_server: { url: "https://kubernetes.default.svc" }
      record_map: { subject: { id: username, roles: groups } }

global:
  authentication:
    - first_applicable:
        fills: subject
        steps:
          - when: "http.authorization.scheme == 'bearer' & http.authorization.credentials starts_with 'sk-oai-'"
            do: [maas-key-bearer]
          - when: "exists(http.request_headers['x-api-key'])"
            do: [maas-key-header]
          - when: "http.authorization.scheme == 'bearer'"
            do: [cluster-token]
```

| Request | Resolver | Result |
|---|---|---|
| `Authorization: Bearer sk-oai-good` | `maas-key-bearer` | Allowed as the key's owner |
| `Authorization: Bearer sk-oai-bad` | `maas-key-bearer` | Denied; TokenReview is not tried |
| `Authorization: bearer   sk-oai-bad` and valid `x-api-key` | `maas-key-bearer` | Denied; scheme case and spacing follow extraction |
| `x-api-key: sk-oai-good`, no `Authorization` | `maas-key-header` | Allowed |
| `Authorization: Bearer eyJ…` | `cluster-token` | TokenReview decides |
| Bad bearer API key and valid `x-api-key` | `maas-key-bearer` | Denied; bearer wins by order |
| Neither header, or `Authorization: Basic …` | None | `auth.unrecognized_credential`; diagnostic names `subject` |

### Config and behavior

<!-- validate: fragment -->
```yaml
authentication:
  - corp-jwt                        # existing bare name
  - name: corp-jwt                  # existing config override
    config: { ... }
  - when: "exists(http.request_headers['x-workload-token'])"
    do: [spiffe-svid]
  - first_applicable:
      fills: subject                # optional
      steps:
        - when: "..."
          do: [a]
        - b                         # unconditional fallback
```

- A plain `when:`/`do:` accepts APL's `id:` and runs its `do:` list when the condition holds. Each `do:` item is a bare resolver name, `run(name)`, or the existing map form with `config:`. Resolvers run in order; the first deny ends the request.
- A group takes `steps:` and optional `fills:`. It runs only the first matching
  branch. A bare name, `run(name)`, a map form, or `do:` without `when:` is
  unconditional; the loader warns about any branch after it. Groups do not nest.
  A denial is final, and so is a selected resolver's prefix decline: it ends the
  group as `auth.unrecognized_credential` and no later branch runs. Trying the
  next branch would let a resolver's prefix check override the policy's choice,
  and a mistaken decline could downgrade a bad credential ([#348]). No matching
  branch gives the same code.
- If an `authentication:` list has entries and none of them runs a resolver, because every plain condition is false and every group matches nothing, the request is denied with `auth.unrecognized_credential`. An unconditional entry always runs, so this only affects lists made entirely of conditional entries.
- `fills:` uses policy's slot names: `subject`, `client`, `caller_workload`. It labels diagnostics and is checked against resolver slots; it does not select a branch or control where a resolver writes. A JWT or API key resolver may use `role: user` to fill policy's `subject` slot.
- Conditions see only `http.request_headers.*`, `http.authorization.scheme`, `http.authorization.credentials`, `http.path`, `http.method`, and `http.host` from the HTTP bag. They cannot see identities resolved by earlier entries. An evaluation error denies, rather than moving to another method.
- Entries still run in inherited order (`global → entity default → tags → route`); `replace_inherited` still removes earlier entries. A group counts as one entry. The decision log records its chosen branch or that none matched.

`run(name)` is the portable spelling. In `authorization:`, a bare string is a rule, not an identity resolver: `- anonymous` tests an attribute, and `- maas-key` fails to parse. Document that difference.

At load, reject effects that cannot run before identity, with an error naming the effect: `taint`, `delegate`, `restrict`, elicitation verbs, PDP steps (a CEL condition is Part 3's `when:` form, not a step), `fetch`, rules with `allow`/`deny` actions, and `predicate: [effects]` shorthand. Reject `sequential:` and `parallel:` too; `do:` already runs in order. A condition reading any key other than those above is a load error that names the key. The HTTP bag also carries `http.query`, `http.scheme`, and `http.client_address`; conditions cannot read them.

### Multiple identity slots

Separate groups can choose methods for separate slots while a plain entry fills another:

<!-- validate: fragment -->
```yaml
authentication:
  - first_applicable:
      fills: subject
      steps:
        - when: "http.authorization.scheme == 'bearer' & http.authorization.credentials starts_with 'sk-oai-'"
          do: [maas-key-bearer]
        - cluster-token
  - first_applicable:
      fills: caller_workload
      steps:
        - when: "exists(http.request_headers['x-workload-token'])"
          do: [spiffe-svid]
        - mtls-peer
  - oauth-client                   # fills client
```

A deny in either group denies the request. One group can also choose a complete credential set across slots: `do: [maas-key-bearer, oauth-client, spiffe-svid]` for machines, then `do: [browser-session, mtls-peer]` for browsers. That avoids repeating a condition in several groups. An unconditional list uses `do:` without `when:`. Across the authentication list, the group's possible slots are the union of its branches' slots. If caller types already differ by host or path, separate routes can use ordinary authentication lists today.

### Slot reporting and collisions

Resolvers currently do not report which slot they fill. Each bundled resolver writes exactly one slot, chosen by its `role:`. Two entries writing the same slot have undefined behavior; `RouteIdentityStep` only says stacked resolvers compose “without collision in the common case.”

Add a slot report to the plugin factory, roughly `PluginFactory::identity_slot(&PluginConfig) -> Option<Slot>`, defaulting to `None`. It reads the config after any per-step `config:` override is merged; the factory answers because override instances are built per request, not at load. At load, reject a branch unable to fill its group's `fills:` slot, two groups declaring the same `fills:`, or two entries that could write the same slot. A group occupying several slots counts against entries outside it. These checks apply only to authentication lists containing a `first_applicable:` group; plain lists keep their current behavior. Resolvers without slot reporting skip the checks; for them, `fills:` labels diagnostics only.

### Anonymous and browser fallback

The issue's optional anonymous fallback corresponds to Authorino's `anonymous` method, which PPE lacks. An `identity/anonymous` resolver could be the last unconditional group branch. It would read no credential, always succeed, and fill `subject` with optional roles and claims but no `id`. `authenticated` is set when `subject.id` exists (`ppe-apl-cmf/src/security.rs`); allowing an ID would make `require(authenticated)` pass for anonymous callers. Reject an ID in config, report the `subject` slot, and document that subject-ID consumers such as SAR and subject-keyed rate limits see it as absent. A client variant would need `role:`. This resolver ships separately from the groups, since anonymous roles, claims, and downstream behavior need their own review. Until then, a request matching no branch is denied.

Draft `identity/forward-auth` (PR [#154]) already supplies a browser fallback.
It forwards a session cookie to an oauth2-proxy style endpoint. Without a
session, the endpoint returns 401 and the resolver leaves `subject` absent;
authorization's `require(authenticated)` can then use `response:` to redirect to
sign-in. After sign-in, the proxy sets a cookie and its check returns 202 with
user headers, filling `subject`. A proxy failure still denies.

Put forward-auth last as an unconditional branch. Do not require its cookie in a
`when:` condition: a first visit has no cookie and needs the redirect, rather
than `auth.unrecognized_credential`. This depends on [#154] retaining
“unauthenticated means no subject”; if it changes to a deny, use a cookie
condition followed by `identity/anonymous`.

There is a separate [#154] limitation: one route `response:` handles every
authorization denial. An authenticated user lacking a role could also get the
sign-in redirect and loop. Authorization needs to distinguish unauthenticated
from authenticated-but-forbidden responses; [#379] does not address it.

### Why two API key resolvers

`identity/api-key` currently reads one `credential:` location. A resolver reading both headers would require a plugin change and a condition duplicating its search logic; the two could drift. Two instances let each condition match one location.

If a future plugin accepts several locations, it should list them explicitly for redaction, accept API keys only in headers (cookies invite CSRF; query parameters leak through logs and `Referer`), and deny when multiple credentials are present. Otherwise a WAF, limiter, or log reader may attribute the request to a different caller than PPE. RFC 6750 §2 also forbids a client from transmitting a bearer token by more than one method in a request. The two-instance design gives a bearer API key precedence over `x-api-key`, as MaaS specifies. Any other bearer token yields to `x-api-key`, since TokenReview is the last branch.

### Implementation and checks

Reuse the APL parser (`parse_step_map`, `parse_when_do_rule`), predicate evaluator,
HTTP bag in `ppe-apl-cmf/src/http.rs`, and executor's decline handling. Expose a
public wrapper for the private `eval_expression` with an authentication evaluation
mode. In that mode, `&` and `|` must preserve operand errors: a false operand in
`&` or a true operand in `|` cannot hide an error in another operand, regardless
of order. Evaluate every operand before returning a boolean result, or return
immediately if an operand errors. Negation must also propagate errors. Plain
conditions and group conditions use this mode and deny on error, so no later
method or fallback runs. Authorization keeps its existing evaluation semantics.
The parsed `Authorization` attributes land with the Part 1 grammar changes.

1. Add `first_applicable:` to apl-core's step-map parser so authorization can use the same construct later, although only authentication accepts it now. Give it a map body; include its key in the `predicate: [effects]` shorthand's skip list for clear errors on a list body.
2. Parse authentication steps with an allow-list, handling bare resolver names inside `do:`. Walk `Expression` paths and reject any key outside the condition allow-list, naming it; there is no existing walker.
3. Keep ppe-core independent of apl-core. Define a condition interface there, roughly `IdentityCondition::applies(&Extensions) -> Result<bool, ConditionError>`. Keep raw YAML entries in core; `apl-runtime` compiles and installs conditions at load, as it does PDP factories and transport. Update `visitor.rs` to find resolver names in the new shapes.
4. Extend `RouteIdentityConfig` and its serde handling. Update name collection for
   the visitor and rate-limit check. Walk every resolver reference in plain
   conditional `do:` lists and group branches at every inherited scope, including
   branches that may not run. Merge each nested `config:` override with the
   plugin's base config and pass it through `require_dpop_external_base_url`,
   `validate_jwks_sources`, and `refuse_query_credentials_with_delegation`, just
   like a flat step. A nested DPoP override without `external_base_url` must fail
   at load with the same error as a flat override; request-derived hosts cannot
   substitute for that setting. In the executor, skip false plain conditions and
   run a selected group as one unit, near the decline handling in
   `executor.rs:960`.
5. Reject empty groups and empty `do:` lists. Warn about a branch after an unconditional branch, since it cannot run. Parser errors should identify the entry; forbidden effects should be named.
6. In a separate commit, add slot reporting to the bundled resolvers' factories and the load checks. If it holds up the groups, it ships in a follow-up and `fills:` is left out of the first implementation with it.

Tests cover the MaaS table, including a bad bearer API key with a valid `x-api-key`; a selected branch's decline with a check that no later resolver runs; a list of only conditional entries where none holds; copying a `when:`/`do:` step with `run(name)` from authorization; independent groups and multi-slot branches; plain entries after groups; evaluation errors; and unchanged existing identity configs, including plain lists with slot collisions. Parser tests cover quoted hyphenated headers in authorization, rejection of a quoted key containing `.`, non-string `starts_with`, and an attribute named `starts_with`. Bag tests check that the parsed `Authorization` attributes agree with extraction for a lowercase scheme, repeated spaces, a scheme with no credentials, and an ambiguous header. Load tests cover non-HTTP paths, named forbidden effects, unreachable and empty branches, and slot mismatches and collisions.

Authentication evaluation tests combine an error with false under `&` and true
under `|`, in both operand orders, and check error propagation through negation.
For example, `http.method > 1 & http.path == '/admin'` on a GET to `/health` must
deny for plain and group conditions without running any later resolver or
fallback. Authorization regression tests keep its existing results for the same
mixed operands.

Load tests put a DPoP override without `external_base_url` inside both a plain
conditional `do:` list and a group branch, and assert the same load error as a
flat override. Cover nested overrides with invalid JWKS sources and query
credentials used with delegation too, across inherited scopes and branches that
may not run, so all three construction checks reach every nested override.

## Part 3: CEL conditions

`when:` also accepts `{ cel: "<expr>" }`. A string stays APL. The map form works in `authorization:` and `authentication:`, so a CEL `when:`/`do:` step copies between them like an APL one. Part 3 lands after Part 2, in its own PR.

<!-- validate: fragment -->
```yaml
global:
  pdp:
    - kind: cel
  authentication:
    - first_applicable:
        fills: subject
        steps:
          - when:
              cel: >-
                has(http.authorization) && http.authorization.scheme == 'bearer' &&
                has(http.authorization.credentials) &&
                http.authorization.credentials.startsWith('sk-oai-')
            do: [maas-key-bearer]
          - when: { cel: "'x-api-key' in http.request_headers" }
            do: [maas-key-header]
          - when: { cel: "has(http.authorization) && http.authorization.scheme == 'bearer'" }
            do: [cluster-token]
```

CEL reads hyphenated headers by map index and has `startsWith`, so it needs none of Part 1's grammar. It does use the parsed `Authorization` attributes, for the same reason APL does. Reading an absent key is an error in CEL, and an error denies, so a condition guards optional attributes with `has()`. The condition's `http.request_headers` map is always present, possibly empty, so `in` needs no guard.

### Evaluation

A CEL condition runs on the CEL decision point declared under `global.pdp`. Without one, the load fails and names `kind: cel`. When the `cel` feature is off, a `cel:` condition is a load error that names the feature.

A condition needs three outcomes: true, false, and error. A PDP decision has two: the CEL resolver turns an evaluation error into allow or deny through its `on_error:` setting. As a condition, that deny would read as false and move on to the next branch, and `on_error: allow` would select a branch on error. Add `PdpResolver::evaluate_condition(&PdpCall, &AttributeBag) -> Result<bool, PdpError>`, defaulting to an unsupported error. The CEL resolver implements it: `true` and `false` map directly, and an evaluation error or a non-bool result is an error, whatever `on_error:` says. A dialect that does not implement it is refused in `when:` at load, which limits conditions to CEL for now. Conditions skip the decision cache, whose key would hold request headers.

CEL conditions keep CEL's own `&&` and `||`, not the authentication evaluation mode above: a definite operand settles the result even when the other errors, so `error && false` is false. The result is then the same whatever the erroring operand would have been, so no credential choice depends on the error. An error that reaches the result denies.

The condition's bag carries only the keys Part 2 allows. At load, the compiled program's `references()` must name no variable other than `http`; reading an allowed variable's missing field fails at evaluation, which denies.

In `authorization:`, a CEL `when:` runs `do:` when true, skips it when false, and denies on error. That is a new step kind. A PDP step keeps its current meaning, where a deny halts the request.

### CEL implementation and checks

1. Parse the map form of `when:` in apl-core's when/do parser into a CEL condition step holding a `PdpCall`; a string still parses as APL. Reject other keys in the map by name.
2. Add `evaluate_condition` to `PdpResolver` with an unsupported default, implement it on the CEL resolver, and forward it through the decision cache wrapper without caching.
3. Evaluate the new step in the authorization evaluator. In `apl-runtime`, compile CEL conditions for authentication against the `PdpRouter`, behind the same condition interface as APL; `applies` becomes async.
4. Build the condition bag from the allow-list, and check `references()` at load.

Tests cover the MaaS table in CEL, including the lowercase and spaced bearer forms; an evaluation error under `on_error: deny` and `on_error: allow`, both denying; a non-bool result; an error operand settled by a definite one, in both orders; a missing `global.pdp` CEL entry and a build without the `cel` feature; a variable other than `http`; a field outside the allow-list; a CEL step copied from authorization; and an authorization CEL `when:` that is false, which must skip `do:` and not deny.

## Later extensions

Outside [#379]: APL regex `matches`, `first_applicable:` in authorization, named conditions, PDP dialects other than CEL as conditions, identity as an APL effect, `identity/anonymous`, and slot collision checks for plain authentication lists, which would need a migration decision of their own.

[#154]: https://github.com/praxis-proxy/policy/pull/154
[#195]: https://github.com/praxis-proxy/policy/issues/195
[#348]: https://github.com/praxis-proxy/policy/issues/348
[#352]: https://github.com/praxis-proxy/policy/issues/352
[#379]: https://github.com/praxis-proxy/policy/issues/379
