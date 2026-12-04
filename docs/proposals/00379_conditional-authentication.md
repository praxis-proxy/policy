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
  - A when:/do: step using run(name) copies between authorization: and
    authentication: unchanged, and steps that are not allowed in
    authentication: are refused at load by name.
---

# Conditional authentication methods (#379)

## Problem

PPE runs the identity resolvers in `authentication:` before evaluating route policy. The list inherits from `global` through entity defaults and tags to the route. Each `identity.resolve` plugin reads a credential and fills `subject`, `client`, or `caller_workload`; policy then reads attributes such as `authenticated`, `role.hr`, and `client.authorized_scopes`. Praxis runs the plugins before calling the route handler.

Today every listed resolver runs. A missing credential denies with `auth.missing_credential` and stops the chain. A `prefix:` mismatch can decline; if all resolvers decline, PPE denies with `auth.unrecognized_credential`. This works for methods sharing a header with distinct prefixes, but an `x-api-key` resolver denies requests without that header, and a TokenReview resolver with prefix `Bearer ` claims API keys beginning `Bearer sk-oai-`.

#195's MaaS Reference AuthPolicy needs to choose, in order, an API key from `Authorization: Bearer sk-oai-…`, an API key from `x-api-key`, or Kubernetes TokenReview for another bearer token. A selected method must deny on a bad credential; it must not try the next method (#348). PPE cannot express that choice today (#379). Route header matching (#352) cannot test presence or prefix without splitting a route.

## Proposal

Accept APL's `when:`/`do:` steps in `authentication:` and add a `first_applicable:` group. A plain conditional runs when its predicate holds. A group runs the first matching branch and treats its result as final. Conditions read only HTTP request attributes, since identity has not been resolved yet. Existing authentication lists keep their order and inheritance.

Use APL's step parser with a narrower set of allowed effects. A `when:`/`do:` step using `run(name)` can then move between `authorization:` and `authentication:` unchanged. Identity stays on the existing `identity.resolve` hook, so Praxis's call order does not change. Making identity an APL effect would change that host contract and is outside #379.

Two APL grammar additions land first: quoted subscripts for headers such as `http.request_headers['x-api-key']`, and a `starts_with` comparison. Both also work in authorization rules. APL is built in; CEL conditions can follow if needed.

## Part 1: APL grammar

APL paths currently allow only letters, digits, and `_` in a segment (`apl-grammar.md`). HTTP headers retain their hyphens in the bag (`ppe-apl-cmf/src/http.rs`), so APL cannot read many credential headers. `contains` checks set membership and returns false for a string (`evaluator.rs`, `CompareOp::Contains`), so it cannot test a bearer prefix.

Add:

```text
http.request_headers['x-api-key']
http.request_headers.authorization starts_with 'Bearer sk-oai-'
```

A quoted subscript is allowed wherever a path is allowed, including `exists(...)`, and resolves to the literal key. Keep path subscripts too; reject quoted keys containing `.` so they cannot be mistaken for nested paths. `starts_with` takes an attribute on the left and a string literal on the right. It returns false for a non-string attribute, as `contains` does for a non-set. Treat it as an operator only after a path so an attribute named `starts_with` still parses.

Document both additions in `apl-grammar.md`, and show hyphenated headers in `attributes.md`. For example, authorization can then use `require(exists(http.request_headers['x-api-key']))`. Regex matching is outside this change; `starts_with` covers MaaS.

## Part 2: conditional authentication

### MaaS credential precedence

```yaml
plugins:
  - name: maas-key-bearer
    kind: identity/api-key
    hooks: [identity.resolve]
    config:
      credential: { kind: header, name: Authorization }
      prefix: "Bearer "
      provider: { kind: http, url: "https://maas-api.example.com/validate" }

  - name: maas-key-header
    kind: identity/api-key
    hooks: [identity.resolve]
    config:
      credential: { kind: header, name: x-api-key }
      provider: { kind: http, url: "https://maas-api.example.com/validate" }

  - name: cluster-token
    kind: identity/kubernetes-token-review
    hooks: [identity.resolve]
    config:
      credential: { kind: header, name: Authorization }
      prefix: "Bearer "
      api_server: { url: "https://kubernetes.default.svc" }

global:
  authentication:
    - first_applicable:
        fills: subject
        steps:
          - when: "http.request_headers.authorization starts_with 'Bearer sk-oai-'"
            do: [maas-key-bearer]
          - when: "exists(http.request_headers['x-api-key'])"
            do: [maas-key-header]
          - when: "exists(http.request_headers.authorization)"
            do: [cluster-token]
```

| Request | Resolver | Result |
|---|---|---|
| `Authorization: Bearer sk-oai-good` | `maas-key-bearer` | Allowed as the key's owner |
| `Authorization: Bearer sk-oai-bad` | `maas-key-bearer` | Denied; TokenReview is not tried |
| `x-api-key: sk-oai-good`, no `Authorization` | `maas-key-header` | Allowed |
| `Authorization: Bearer eyJ…` | `cluster-token` | TokenReview decides |
| Both bearer API key and `x-api-key` | `maas-key-bearer` | Bearer wins by order (open question 3) |
| Neither header | None | `auth.unrecognized_credential`; diagnostic names `subject` |

### Config and behavior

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
- A group takes `steps:` and optional `fills:`. It runs only the first matching branch. A bare name, `run(name)`, or map form is unconditional. Groups do not nest. A denial is final; a selected resolver's prefix decline ends the group as `auth.unrecognized_credential` (open question 4). No matching branch gives the same code.
- `fills:` uses policy's slot names: `subject`, `client`, `caller_workload`. It labels diagnostics and is checked against resolver slots; it does not select a branch or control where a resolver writes. A JWT or API key resolver may use `role: user` to fill policy's `subject` slot.
- Conditions see only `http.request_headers.*`, `http.path`, `http.method`, and `http.host` from the existing HTTP bag. They cannot see identities resolved by earlier entries. An evaluation error denies, rather than moving to another method.
- Entries still run in inherited order (`global → entity default → tags → route`); `replace_inherited` still removes earlier entries. A group counts as one entry. The decision log records its chosen branch or that none matched.

`run(name)` is the portable spelling. In `authorization:`, a bare string is a rule, not an identity resolver: `- anonymous` tests an attribute, and `- maas-key` fails to parse. Document that difference.

At load, reject effects that cannot run before identity, with an error naming the effect: `taint`, `delegate`, `restrict`, elicitation verbs, PDP steps, `fetch`, rules with `allow`/`deny` actions, and `predicate: [effects]` shorthand. Reject `sequential:` and `parallel:` too; `do:` already runs in order. A condition reading outside `http.` is a load error.

### Multiple identity slots

Separate groups can choose methods for separate slots while a plain entry fills another:

```yaml
authentication:
  - first_applicable:
      fills: subject
      steps:
        - when: "http.request_headers.authorization starts_with 'Bearer sk-oai-'"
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

A deny in either group denies the request. One group can also choose a complete credential set across slots: `do: [maas-key-bearer, oauth-client, spiffe-svid]` for machines, then `do: [browser-session, mtls-peer]` for browsers. That avoids repeating a condition in several groups. The unconditional list would use `do:` without `when:` inside a group (open question 2). Across the authentication list, the group's possible slots are the union of its branches' slots. If caller types already differ by host or path, separate routes can use ordinary authentication lists today.

### Slot reporting and collisions

Resolvers currently do not report which slot they fill. JWT and API key choose through `role:`, and TokenReview always fills `subject`. Two entries writing the same slot have undefined behavior; `RouteIdentityStep` only says stacked resolvers compose “without collision in the common case.”

Add a build-time slot report to identity registration, evaluated after any per-step `config:` override. At load, reject a branch unable to fill its group's `fills:` slot, two groups declaring the same `fills:`, or two entries that could write the same slot. A group occupying several slots counts against entries outside it. Resolvers without slot reporting retain current behavior and skip these checks; for them, `fills:` labels diagnostics only. The compatibility impact of rejecting collisions remains open (question 1).

### Anonymous and browser fallback

The issue's optional anonymous fallback corresponds to Authorino's `anonymous` method, which PPE lacks. An `identity/anonymous` resolver could be the last unconditional group branch. It would read no credential, always succeed, and fill `subject` with optional roles and claims but no `id`. `authenticated` is set when `subject.id` exists (`ppe-apl-cmf/src/security.rs`); allowing an ID would make `require(authenticated)` pass for anonymous callers. Reject an ID in config, report the `subject` slot, and document that subject-ID consumers such as SAR and subject-keyed rate limits see it as absent. A client variant would need `role:`. Shipping this resolver with the groups is open (question 5).

Draft `identity/forward-auth` (PR #154) already supplies a browser fallback. It forwards a session cookie to an oauth2-proxy style endpoint. Without a session, the endpoint returns 401 and the resolver leaves `subject` absent; authorization's `require(authenticated)` can then use `response:` to redirect to sign-in. After sign-in, the proxy sets a cookie and its check returns 202 with user headers, filling `subject`. A proxy failure still denies.

Put forward-auth last as an unconditional branch. Do not require its cookie in a `when:` condition: a first visit has no cookie and needs the redirect, rather than `auth.unrecognized_credential`. This depends on #154 retaining “unauthenticated means no subject”; if it changes to a deny, use a cookie condition followed by `identity/anonymous`.

There is a separate #154 limitation: one route `response:` handles every authorization denial. An authenticated user lacking a role could also get the sign-in redirect and loop. Authorization needs to distinguish unauthenticated from authenticated-but-forbidden responses; #379 does not address it.

### Why two API key resolvers

`identity/api-key` currently reads one `credential:` location. A resolver reading both headers would require a plugin change and a condition duplicating its search logic; the two could drift. Two instances let each condition match one location.

If a future plugin accepts several locations, it should list them explicitly for redaction, accept API keys only in headers (cookies invite CSRF; query parameters leak through logs and `Referer`), and deny when multiple credentials are present. Otherwise a WAF, limiter, or log reader may attribute the request to a different caller than PPE. RFC 6750 §2 also forbids a client from transmitting a bearer token by more than one method in a request. The two-instance design still gives bearer precedence when both headers appear; whether to deny instead is open question 3.

### Implementation and checks

Reuse the APL parser (`parse_step_map`, `parse_when_do_rule`), predicate evaluator, HTTP bag in `ppe-apl-cmf/src/http.rs`, and executor's decline handling. Expose a public wrapper for the private `eval_expression`.

1. Add `first_applicable:` to apl-core's step-map parser so authorization can use the same construct later, although only authentication accepts it now. Give it a map body; include its key in the `predicate: [effects]` shorthand's skip list for clear errors on a list body.
2. Parse authentication steps with an allow-list, handling bare resolver names inside `do:`. Walk `Expression` paths to enforce `http.`-only conditions; there is no existing walker.
3. Keep ppe-core independent of apl-core. Define a condition interface there, roughly `IdentityCondition::applies(&Extensions) -> Result<bool, ConditionError>`. Keep raw YAML entries in core; `apl-runtime` compiles and installs conditions at load, as it does PDP factories and transport. Update `visitor.rs` to find resolver names in the new shapes.
4. Extend `RouteIdentityConfig` and its serde handling. Update name collection for the visitor and rate-limit check. In the executor, skip false plain conditions and run a selected group as one unit, near the decline handling in `executor.rs:960`.
5. Add resolver slot reporting and load checks. Reject empty groups and empty `do:` lists. Warn about a branch after an unconditional branch, since it cannot run. Parser errors should identify the entry; forbidden effects should be named.

Tests cover the MaaS table; copying a `when:`/`do:` step with `run(name)` from authorization; independent groups and multi-slot branches; plain entries after groups; evaluation errors; and unchanged existing identity configs. Parser tests cover quoted hyphenated headers in authorization, rejection of a quoted key containing `.`, non-string `starts_with`, and an attribute named `starts_with`. Load tests cover non-HTTP paths, named forbidden effects, unreachable and empty branches, and slot mismatches and collisions.

## Open questions

1. **Collision compatibility:** Rejecting two resolvers for the same slot may break configs that currently rely on their undefined interaction. Check bundled examples and fixtures before deciding between a breaking-change entry and a warning period.
2. **Unconditional lists:** Allow `do:` without `when:` inside a group, or require `when: "true"`? This draft leans toward `do:` alone.
3. **Two key headers:** MaaS specifies bearer precedence. Should a request carrying both a bearer API key and `x-api-key` instead be denied?
4. **Declines:** This draft ends a group when its selected branch declines. Letting a decline try the next branch would allow a resolver's prefix check to act as its condition, but only if every resolver declines *before* validation and denies failed lookup or verification. A mistaken decline could downgrade a bad credential (#348). That would need a contract and tests for every resolver; leave it out of the first cut.
5. **Anonymous timing:** Ship `identity/anonymous` with groups or later?

## Later extensions

CEL could be a second `when:` form: a string remains APL, while `when: { cel: "..." }` uses CEL. Add that map form to authorization at the same time to preserve the copy rule. The condition interface above can host both; `apl-runtime` can reuse CEL PDP context and error mapping. Keep CEL behind its feature, reject it by name when disabled, restrict its variables to `http` at load (walking the AST if compilation does not catch unknown names), and deny on evaluation error.

Also outside #379: APL regex `matches`, `first_applicable:` in authorization, named conditions, and identity as an APL effect.
