# Budget admission (Metering Service)

`budget/admission` admits every LLM request against the budget flags the
Metering Service precomputes, before the upstream call. The Metering Service
prices usage, keeps the balances and writes one flag per identity level and
resource: `allow`, `over` or `deny`. The plugin counts nothing. It binds who is
asking and what is asked for, reads the flags through the service's
`metering-admission` crate, and acts on the most restrictive one.

Stability: experimental (`experimental-budget` feature). Not covered by semver;
not for production.

## How a request is admitted

At `ratelimit.llm_input`, after authentication, the earlier limiters and the
`cmf.llm_input` policy chain:

1. The tenant comes from `identity.tenant`. The `user`, `group` and
   `organization` subjects are bound from the request context, and the model
   and provider from the LLM extension. Every value passes through one
   normalization: surrounding whitespace is trimmed, an empty value is
   absent, and a control character or a value over 512 bytes is refused.
   Nothing else is rewritten.
2. The crate computes one key per subject plus a tenant key, every key scoped
   to the tenant and the resource, reads them in one `MGET` and folds them:
   `deny` outranks `over`, which outranks `allow`. An absent flag means no
   budget applies at that level, so it reads as `allow`.
3. `deny` refuses the request. `over` and `allow` admit it.

At `ratelimit.llm_output`, after the model responds, the plugin hands the host
the tenant, subjects and resource its read used, so the usage event carries the
same values. A denied request never reaches the output hook.

The plugin never builds or names a key: key layout belongs to the crate.

## Config

Written under `plugins[<name>].config`. Unknown keys are refused at every
level, because a typo in an optional field would otherwise fall back to a
default and could fail open.

```yaml
plugins:
  - name: budget
    kind: budget/admission
    hooks: [ratelimit.llm_input, ratelimit.llm_output]
    capabilities: [read_subject, read_teams, read_claims]
    config:
      connection:
        endpoint: valkey.metering.svc:6379
        tls: true
        username: praxis-ro
        password: { file: /var/run/secrets/metering-redis/password }
        command_timeout_ms: 250
      identity:
        tenant: { value: team-alpha }
        subjects:
          - { kind: user, from: subject.id }
          - { kind: group, from: subject.teams, max: 50 }
          - { kind: organization, from: [claim.org_id] }
      on_error: allow
      on_missing_dimension: deny

global:
  rate_limits: [budget]
```

| Field | Type | Default | Meaning |
|---|---|---|---|
| `connection` | map | required | The Metering Service's flag store. Not the session store. |
| `connection.endpoint` | string | required | `host:port`, or a `redis://` or `rediss://` URL. |
| `connection.tls` | bool | `false` | Required off localhost; implied by `rediss://`. |
| `connection.username` | string | none | ACL user; the store's shared read-only credential. |
| `connection.password` | string, `{ env }` or `{ file }` | none | Read once at load. |
| `connection.connect_timeout_ms` | integer | `250` | Bound on acquiring a connection. |
| `connection.command_timeout_ms` | integer | `500` | Bound on the read itself. |
| `identity.tenant` | `{ value }` | required | The tenant every read is scoped to; an RFC 1123 subdomain. |
| `identity.subjects` | list | `user`, `group`, `organization` as above | One binding per subject kind; an explicit list replaces the defaults. |
| `identity.subjects[].kind` | `user`, `group` or `organization` | required | Each kind at most once. |
| `identity.subjects[].from` | source or list of sources | required | A list is tried in order; the first present value wins. |
| `identity.subjects[].max` | integer | `50` | `group` only: the most groups one request may carry. |
| `on_error` | `allow` or `deny` | `allow` | What a transient read failure does. |
| `on_missing_dimension` | `deny` or `allow` | `deny` | What a missing model or provider does. |

Sources are `subject.id`, `subject.teams`, `claim.<name>`,
`client.client_id` and `client.claim.<name>`. Each needs its capability
declared, or the load fails naming the subject: `read_subject`,
`read_teams`, `read_claims` or `read_client`. Capability filtering would
otherwise hand the plugin an empty value and silently drop the subject.
`metadata.*` sources are refused: a fetched record does not reach
`ratelimit.llm_input` yet. Only `subject.teams` and string-array claims may
feed `group`.

The plugin requires `mode: sequential` and `on_error: fail` at the plugin
level, the defaults. The config's own `on_error` governs read failures. Both
hooks register whatever `hooks:` lists.

### The tenant

The tenant is deliberately not a subject kind and never comes from the
request: a request-chosen tenant could name one with no flags and read as
`allow`. Until the engine provides the document's `tenant.id` (proposal
00317), it is written as a literal `value:`. `from:` is parsed but refused;
once the engine writes `tenant.id`, `from: tenant.id` becomes the accepted
form.

This is an interim departure from proposal 00416, which fixes the tenant as
the document's `tenant.id`.

## Decisions

The violation carries its HTTP status in `details.http.status`. It never sets
`proto_error_code`, which the host reserves for suspended approvals.

| Code | Status | Cause |
| --- | ---: | --- |
| `budget.exhausted` | 429 | a flag read `deny` |
| `budget.backend_unavailable` | 503 | a permanent read failure, or a transient one under `on_error: deny` |
| `budget.resource_missing` | 400 | the request names no model |
| `budget.resource_missing` | 503 | the gateway produced no provider |
| `budget.too_many_groups` | 403 | the identity carries more groups than `max` |
| `budget.group_rejected` | 403 | a group value fails normalization |
| `budget.group_unsupported` | 403 | the group source is not a string or a list of strings |

Only exhaustion carries 429, so a client never backs off from a budget for a
gateway fault.

An admitted request reports `{ tenant, subjects, resource, state }` as its
result metadata at both hooks; the host reads it from the pipeline result's
`metadata`, under the plugin's name. `state` is `over` when a
soft budget is exceeded; the host signals that upstream and to the client.
`state` is absent when a transient failure was admitted under
`on_error: allow`.

The engine does not yet pass plugin metadata to the pipeline result, so the
report and the `over` state do not reach the host until it does; denials
are unaffected.

### Missing values

- A missing or rejected `user` or `organization` never denies. The read falls
  back to the levels that remain, at least the tenant, so the traffic is
  still budgeted. The gap is logged as `budget.attribution_incomplete`.
- Groups deny rather than drop, because dropping one would silently skip its
  budget: more than `max` groups is `budget.too_many_groups`, a rejected
  value is `budget.group_rejected`, and a source of the wrong shape, such as
  a claim holding `["eng", 42]`, is `budget.group_unsupported`. A group name
  containing `/` is read, but no Metering Service policy can budget it yet,
  so it is logged as `budget.attribution_incomplete`.
- A missing model or provider follows `on_missing_dimension`. Under `allow`
  the read omits it and logs `budget.resource_incomplete`.

### Read failures

| Failure | Class | Result |
| --- | --- | --- |
| Connection or command timeout | transient | `on_error` |
| Connection refused, I/O error | transient | `on_error` |
| The invocation deadline expires first | transient | `on_error` |
| Authentication or authorization (`NOAUTH`, `NOPERM`) or any other store error | permanent | deny |
| A flag value the crate does not recognize | permanent | deny, and `budget.corrupt_state` naming the key |

A permanent failure always denies, so a misconfiguration or a corrupt flag
can never fail open. A read where every key misses is a successful `allow`,
not a failure. When a fully attributed request matches no flag, the plugin
logs a warning: persistent full misses can mean the gateway and the Metering
Service disagree on key material.

Every alarm is logged at most once a minute with a count of the ones held
back. The workspace has no metrics facility; counting is the host's.

## Latency

The store connects lazily, so an unreachable store fails requests under
`on_error` rather than the load. One read is one connection acquisition plus
one `MGET`, with no retries: at most `connect_timeout_ms` plus
`command_timeout_ms`. The read is also cut off at the host's invocation
deadline, when the host sets one, and that expiry follows `on_error`.

The executor's `engine_settings.plugin_timeout` is a separate bound the
plugin cannot see. When it fires first, the request is denied with
`plugin_timeout` (403) whatever `on_error` says, and the budget's 503 is
lost. Keep `connect_timeout_ms` plus `command_timeout_ms` below
`plugin_timeout`; the defaults (750 ms against 30 s) do. The engine does
not check this yet.

## Staleness and first contact

Flags carry no TTL; a flag is the Metering Service's last write. If the
service stalls, flags freeze, and the gateway serves what it reads. A flag is
written by the first accounted event for its identity and resource, so the
first request for a new pair is admitted regardless of budget state.

## Host contract

The host dispatches `ratelimit.llm_input` once per request, after
`cmf.llm_input` allows and before the upstream call, and
`ratelimit.llm_output` after the model responds, passing the input dispatch's
plugin context. It maps violations to the HTTP status in `details`, writes the
over-budget signal for an `over` state, and stamps the usage event from the
plugin's report rather than resolving identity again.

## Not yet enforced

Proposal 00416 also asks the engine to refuse a document where an `llm:`
route drops the plugin from `rate_limits:` (for example with
`replace_inherited: true`), or where a single-string `llm:` selector contains
`*` or `?`. Those checks need the whole document and are not implemented yet:
list the plugin under `global.rate_limits` and give every budgeted model an
explicit route.

## Dependency

`metering-admission` is taken from git, pinned to a commit, until it is
published on crates.io. Until then `praxis-policy-builtins` cannot be
packaged, and no release ships.
