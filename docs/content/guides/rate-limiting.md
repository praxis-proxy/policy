# Rate limiting

`ratelimit/limitador` counts requests with an in-process [Limitador] limiter.
Enable the `experimental-ratelimit` Cargo feature and register the enabled
builtin factories with `praxis_policy::install_builtins`. The plugin is
excluded from the `builtins` feature, so enable it by name even if you use
`builtins`. It runs with the default `dispatch: policy` mode.

For request accounting, each instance runs at one hook. Use
`ratelimit.pre_identity` for an edge limit that runs before token verification.
Use `ratelimit.post_identity` for limits keyed on a resolved subject or claim.
Use `ratelimit.llm_input` for limits keyed on the resolved model identifier.
A route's `rate_limits:` list selects the plugins; the plugin's `hooks:`
selects its stage. Token accounting requires both
`ratelimit.llm_input` and `ratelimit.llm_output` for budget checks and usage
reports.

| Hook | Common inputs |
| --- | --- |
| Pre-identity | request line, client address, request headers |
| Post-identity | those plus resolved identity attributes |
| LLM input | those plus `llm.model.id` and other LLM-input attributes |
| LLM output | reported token usage and the saved input counter context |

The post-identity and LLM-input attributes include `subject.*`, `claim.*`,
`role.*`, `perm.*`, `team.*`, `client.*`, `caller_workload.*`,
`delegation.*`, and `delegated`. The LLM-input hook also provides
`llm.model.id` and `llm.input.*`. A pre-identity rule may read caller
headers in its conditions, but cannot use them as counter keys.

## Limit requests before identity

This policy allows 50 requests per second from each client address:

```yaml
plugins:
  - name: edge-limits
    kind: ratelimit/limitador
    hooks: [ratelimit.pre_identity]
    capabilities: [read_headers]
    config:
      namespace: edge
      bindings:
        client: http.client_address
      limits:
        - max: 50
          seconds: 1
          variables: [client]

global:
  rate_limits: [edge-limits]
```

The host must supply `http.client_address` from the TCP peer or a trusted
proxy hop. An absent address denies the request with
`ratelimit.missing_attribute`; the plugin cannot make a useful per-address
counter without it. `read_headers` lets the plugin read that attribute.
The host must also call the rate-limit hooks as described under
[Host integration](#host-integration).

## Limit requests after identity

Add the following plugin to a policy that already resolves `subject.id` and
`claim.plan`. List it under `global.rate_limits` or on the routes it should
protect:

```yaml
plugins:
  - name: per-user-limits
    kind: ratelimit/limitador
    hooks: [ratelimit.post_identity]
    capabilities: [read_subject, read_claims, read_headers]
    config:
      namespace: per-user
      bindings:
        subject_id: subject.id
        http_method: http.method
        plan: claim.plan
      limits:
        - max: 100
          seconds: 60
          variables: [subject_id]
        - max: 10
          seconds: 60
          conditions: ["plan == 'free'", "http_method == 'POST'"]
          variables: [subject_id]

global:
  rate_limits: [per-user-limits]

routes:
  - http: /toys
    rate_limits:
      replace_inherited: true
      steps:
        - name: per-user-limits
          config:
            limits:
              - max: 5
                seconds: 60
                variables: [subject_id]
```

Each subject gets 100 requests per minute. A free-plan POST also spends one
of that subject's 10 requests under the second limit. Because this plugin
runs before APL policy, a request denied later by policy still counts.
The `/toys` route replaces the inherited limiter with a separate limit of
five requests per minute for each subject.

A route that has no authentication but inherits a limit keyed on identity
will deny requests missing that identity. Remove the inherited limiter on
that route with
`rate_limits: { replace_inherited: true, steps: [] }`. The load raises
`rate_limit_without_authentication` until you resolve identity or remove
the limiter.

## Limit requests per model

Use `ratelimit.llm_input` to key a counter on `llm.model.id`. The hook
runs after `cmf.llm_input` returns allow, so a request the policy denies
is never counted.

```yaml
plugins:
  - name: model-limit
    kind: ratelimit/limitador
    hooks: [ratelimit.llm_input]
    capabilities: [read_subject]
    config:
      namespace: llm-requests
      bindings:
        model: llm.model.id
        subject_id: subject.id
      limits:
        - max: 2
          seconds: 60
          conditions: ["model == 'gpt-4o'"]
          variables: [subject_id, model]
        - max: 10
          seconds: 60
          conditions: ["model == 'mini'"]
          variables: [subject_id, model]
routes:
  - llm: "*"
    rate_limits: [model-limit]
```

Each `(subject_id, model)` pair gets its own counter. Alice's third
`gpt-4o` request in a minute is denied with 429; her `mini` requests
are unaffected because they fall under the second limit. A request for a
model that matches no condition passes without consuming any counter.

Prefer naming models on the route instead of `llm: "*"` to keep the
counter key space bounded:

<!-- validate: fragment -->
```yaml
routes:
  - llm: "gpt-4o"
    rate_limits: [model-limit]
  - llm: "mini"
    rate_limits: [model-limit]
```

`ratelimit.llm_input` may be placed on `llm:` routes or under `global`
(where it reaches every LLM route). It cannot be listed on `tool:`,
`http:`, `resource:`, or `prompt:` routes. The plugin may not declare
`cmf.llm_input`, `cmf.llm_output`, or any other non-rate-limit hook; a
limiter on `cmf.*` hooks is rejected at load.

## Token-denominated rate limiting

Count LLM token usage instead of requests. Declare both hooks and set `unit: tokens` with a fallback for missing usage:

```yaml
plugins:
  - name: token-limit
    kind: ratelimit/limitador
    hooks: [ratelimit.llm_input, ratelimit.llm_output]
    capabilities: [read_subject]
    config:
      namespace: llm-tokens
      unit: tokens
      missing_usage_charge: 100
      bindings:
        subject_id: subject.id
      limits:
        - max: 100000
          seconds: 3600
          variables: [subject_id]
routes:
  - llm: "*"
    rate_limits: [token-limit]
```

`unit` defaults to `requests`. A mismatch fails at load: both LLM hooks require
`unit: tokens`, and `unit: tokens` requires both hooks. `missing_usage_charge` is
required with `unit: tokens` and rejected with `unit: requests`. It must be an
integer from 1 through 4,294,967,295 (`u32::MAX`), matching the range of reported
token counts; a larger value fails configuration loading. This bound prevents a
few large fallback reports from wrapping Limitador's in-memory counter. When
`CompletionExtension.tokens` is absent or `total_tokens` is zero, the report
charges the fallback and logs a warning once per interval.

`ratelimit.llm_input` and `ratelimit.llm_output` together are valid on `llm:` routes, `global`, `global.defaults.llm`, or any group joined by an `llm:` route. They are rejected on `tool:`, `resource:`, `prompt:`, `http:`, and `global.defaults.http`. Existing `unit: requests` configurations need no change.

### Settlement lifecycle

| Situation | Host dispatches `llm_output` | Counter outcome |
| --- | --- | --- |
| Normal completion with `total_tokens` | yes | charge `total_tokens` |
| Completion without usage or zero | yes | charge `missing_usage_charge`, warn |
| Response policy denies after generation | yes | charge usage |
| Stream or cancel after response start | yes, if response phase reached | charge usage |
| Upstream failure before generation | no | unchanged |
| Denied `llm_input` or pre-model policy deny | no | unchanged |
| Client disconnect before callback or stream ends without callback | no | uncharged gap, documented |

A second `llm_output` for the same request finds no context, logs an accounting error and leaves the counter unchanged.

### Host dispatch contract

Reporting happens at `ratelimit.llm_output`. The host must dispatch it whenever the response phase ran, even when `cmf.llm_output` later denies or when token usage is unavailable; the handler charges `missing_usage_charge` when `CompletionExtension.tokens` is absent. It must skip it when the model never ran. For streams, disconnects, or cancels, dispatch only if the response phase was reached. It must carry the same `MetaExtension` (entity `llm`, model name) as `llm_input`; without that routing metadata the engine denies with `UnidentifiedRequest`. It must also pass `CompletionExtension.tokens` when available, plus the `PluginContextTable` from the `llm_input` dispatch into the `llm_output` dispatch; a report without prior context is logged as an accounting error and charges nothing. An SSE completion that ends without the callback, or a disconnect before it, goes uncharged.

### Budget is best-effort

`max` is not a hard ceiling. `ratelimit.llm_input` checks what is already committed, not what is in flight, with `delta: 1`. A single large completion can push the counter past `max`, and concurrent requests can all get through at once.

The reservation system in #404 helps limit overshoot, but it cannot eliminate it. Checks run in the request phase and reports run in the response phase, so some overshoot is inherent.

**Example: `max: 100_000` / `60s`:** 99,999 tokens already committed, the next `llm_input` passes. The model returns 8,000 tokens, `llm_output` reports them, and the window ends at **107,999**.

## Conditions, bindings, and counter keys

`bindings` maps flat CEL names to string-valued PPE attributes. If omitted,
it contains `subject_id: subject.id` and `http_method: http.method`. An
explicit map replaces both defaults. The plugin uppercases the HTTP method
before binding it, so `get` matches `http_method == 'GET'`. It resolves only
bindings that a rule references. A missing or non-string referenced
attribute denies before counters change.

`conditions` decide whether a rule applies. `variables` choose its counter
key. A rule with no `variables` uses one shared counter for all matching
requests; a rule with `variables: [subject_id]` gives each subject a counter.
Every matching rule must produce a key. For example,
`{'alice': 'known'}[subject_id]` produces no key for Charlie. If the rule
matches Charlie, the plugin denies with `ratelimit.check_failed` (503)
before changing this instance's counters. To apply the rule only to Alice,
put `subject_id == 'alice'` in `conditions`.

Conditions and variables run in Limitador's CEL environment: the standard
library plus the strings and lists extensions, over the configured binding
names. Functions a host registers for the `cel:` decision point are not
available here.
CEL macros such as
`exists`, `all`, `map`, and `filter` can introduce local names. For example,
`['/api/'].exists(prefix, path.startsWith(prefix))` needs a binding for
`path`, not for the local `prefix`. An unbound free name fails the load.
Limitador's `limit.name` and `limit.id` metadata are available in
conditions, not counter expressions.
There is no mapping from Kuadrant's `auth.identity.*` or `request.*`
attributes; bind PPE attributes explicitly.

## Placement and configuration

`rate_limits:` is accepted at `global`, `global.defaults.<entity>`, groups,
and routes. The engine combines those layers in that order. One list feeds
all four rate-limit hooks, and each plugin runs at each applicable hook it
declares. The list and `replace_inherited` forms match `authentication:`; see
[Configuration](../reference/configuration.md#rate-limits) for the full syntax.

A step's `config:` must be a mapping. The engine merges it key by key over
the plugin's config and creates a separate limiter for that step. For
example, the `/toys` route above gets a separate counter for each subject. Its
`replace_inherited` drops the global limiter, so the load raises
`rate_limits_replaced_inherited`. Without `replace_inherited`, both the
base limiter and the override run. Listing the same base limiter twice
without an override still runs it once per request; the load raises
`rate_limit_listed_twice`.

Request accounting accepts one of `ratelimit.pre_identity`,
`ratelimit.post_identity`, or `ratelimit.llm_input`. Token accounting requires
both `ratelimit.llm_input` and `ratelimit.llm_output`. The plugin requires
`mode: sequential` and `on_error: fail`. Those last two values are
defaults and need not be written. A pre-identity instance cannot bind
identity-derived attributes. It also cannot key a counter on
caller-controlled attributes such as `http.request_headers.*`,
`http.authorization.*`, `http.query`, `http.path`, `http.host`, `args.*`, or `custom.*`:
changing a value would start a fresh counter. Those attributes may appear
in conditions. A post-identity or LLM-input counter keyed on one loads
with a warning. A pre-identity plugin cannot be listed on a non-HTTP
route. An LLM-input plugin cannot be listed on a non-LLM route. The
plugin cannot run from an APL `run(name)` step.

`max` and `seconds` must be positive. `seconds` cannot exceed
9,223,372,036,854; a larger window fails at load because Limitador stores
expiry as a `u64` microsecond timestamp. Invalid merged overrides also
fail the load.

## Host integration

The host calls `ratelimit.pre_identity` once per inbound request before the
first `identity.resolve`, and `ratelimit.post_identity` once after the last.
For an LLM request, it calls `ratelimit.llm_input` once after
`cmf.llm_input` returns allow, before the upstream call, and
`ratelimit.llm_output` once after the model responded, if the response phase
ran. The host supplies the request line and entity metadata at all hooks. At
`ratelimit.llm_input` it also passes the `LLMExtension` with `model_id`
populated, the same extensions as at `cmf.llm_input`; at
`ratelimit.llm_output` it passes the same `MetaExtension` and, when available,
`CompletionExtension.tokens`, plus the `PluginContextTable` from the input
dispatch; the handler charges `missing_usage_charge` when tokens are absent. A
host may skip a hook when `PolicyEngine::has_hooks_for` reports no plugins on
it. If identity runs without a required pre-identity call, the
engine raises `rate_limit_stage_skipped` once per cycle.

The host sets `http.client_address` from a trusted source. The extension
strips ports, converts IPv4-mapped IPv6 to IPv4, and reduces other IPv6
addresses to their /64 prefix. It drops invalid values. Do not use an
unverified `X-Forwarded-For` header as the client address. If the host
rebuilds extensions between hooks, it must set the address again. See
[HTTP Routing](http-routing.md#rate-limit-hooks) for the hook coordinates,
context table, address trust, and denial handling.

## Denials and alarms

The host stops the request on a rate-limit denial. The violation carries its
HTTP status in `proto_error_code` and `details.http.status`:

| Code | Status | Cause |
| --- | ---: | --- |
| `ratelimit.exceeded` | 429 | a counter is exhausted |
| `ratelimit.check_failed` | 503 | a computed key or check failed |
| `ratelimit.no_identity` | 401 | a bound subject is absent |
| `ratelimit.no_http_method` | 400 | a bound method is absent |
| `ratelimit.missing_attribute` | 400 | attribute missing or unreadable |
| `ratelimit.unsupported_attribute` | 400 | a bound attribute is not a string |
| `ratelimit.unavailable` | 503 | the running engine lacks a listed limiter |

`ratelimit.unavailable` comes from the engine, including when a base plugin
is unregistered after the configuration loads. Reload the configuration or
register the plugin again. For `ratelimit.check_failed`, inspect the
operator log for the failed rule or expression. The client-facing reason
does not contain binding, attribute, capability, limit, or namespace names.

A 429 carries `http.status`, `limit`, `remaining`,
`retry_after_seconds`, and `window_seconds` in `details`. The retry value
is a whole number of seconds, at least 1. The limit name and namespace go
to the operator log, not the response. Other plugin denials carry
`http.status` alone. The host maps `retry_after_seconds` to `Retry-After`.

A 429 also carries the
[draft-03](https://datatracker.ietf.org/doc/html/draft-polli-ratelimit-headers-03)
rate-limit headers under `details["http.headers"]`, as Limitador builds
them, for the host to render on the response:

| Header | Value |
| --- | --- |
| `X-RateLimit-Limit` | the most restrictive counter's max, then every matched counter as `<max>;w=<window_seconds>`, such as `1, 1;w=60, 2;w=60` |
| `X-RateLimit-Remaining` | that counter's remaining budget, `0` on denial |
| `X-RateLimit-Reset` | whole seconds until that counter resets; absent when the counter has no expiry |

The headers describe the same counter as `retry_after_seconds`: the one
with the least remaining, then the latest reset. `X-RateLimit-Reset` rounds
down and `retry_after_seconds` rounds up, so the reset is at most the retry.
An allowed request carries none of these headers.

Upgrading the engine alone does not put these headers on the response. The
host has to render `http.headers` for a limiter denial, and Praxis does not
yet: its 429 carries `Retry-After` only
([#414](https://github.com/praxis-proxy/policy/issues/414)).

The engine also logs these alarms:

- `rate_limits_replaced_inherited` at load when a layer drops inherited
  limiters;
- `rate_limit_without_authentication` at load when a post-identity limiter
  has no authentication steps on a route;
- `rate_limit_listed_twice` at load when a route lists one base limiter
  more than once;
- `rate_limit_stage_skipped` once per cycle when identity runs without the
  required pre-identity hook.

## Counter lifetime and limits

With the default `storage: memory`, counters are local to each instance. Checks and updates are
serialized, so concurrent requests to one instance cannot exceed its
limit. A step with a `config:` override has its own counters, shared by
every route inheriting that step. All counters reset when the process
restarts or the configuration loads again, even if the limiter's config
did not change. Replicas do not share counters.

The in-memory `counter_capacity` defaults to 10,000. Limitador holds about that many
counters with `variables`. When the store fills, a new key may evict a less
used counter or be left out. Either way, the affected counter starts at
zero. A rule without
`variables` has a shared counter that is never evicted. Limitador provides
no eviction event, so the plugin cannot log one. A small capacity (below
10,000) for a counter keyed on `http.client_address` or a caller-controlled
attribute raises a load-time warning.

### Redis-backed counters

To share request or token counters across engines, enable `experimental-ratelimit-redis`.
After installing the builtins and before loading policy, register the host's
provider-backed factory on the engine:

```rust
engine.register_factory(
    praxis_policy::RATELIMIT_KIND,
    Box::new(praxis_policy::RateLimitFactory::with_redis_provider(provider)),
);
```

Omit the memory-only `counter_capacity` setting when using Redis.
Add `storage: redis` under the plugin's `config` and
`check_persistent_ratelimit` to its `capabilities`. The host supplies
Limitador's async Redis connection provider and manages its lifecycle.
Redis-backed counters require Redis 7.0 or later.

This policy allows one request every ten minutes across all engines sharing
the namespace:

```yaml
plugins:
  - name: edge
    kind: ratelimit/limitador
    hooks: [ratelimit.pre_identity]
    capabilities: [check_persistent_ratelimit]
    config:
      namespace: shared-edge-requests
      storage: redis
      limits: [{max: 1, seconds: 600}]
global:
  rate_limits: [edge]
```

Equivalent rules with the same `unit` in the same namespace share counters
on the same Redis database. Request and token budgets never share a
counter, even in one namespace: token counters use the namespace with a
`#tokens` suffix, so a Redis namespace must not contain `#`.
Changing only `max` preserves the active count across a reload.
Changing the window selects a different counter. Concurrent checks can
overshoot a limit.

Redis counter values expire at the end of their window. Limitador keeps
the counter keys in a per-limit index after expiry, so its memory use can
grow with the number of distinct keys ever seen. Keys contain the values
used to form them, which can expose subject IDs, client IPs or header
values to readers of the shared store. PPE warns at load time when a
Redis counter is keyed on `http.client_address` or a caller-controlled
attribute.

Each IPv6 /64 gets its own address key. A client with a larger allocation
can rotate among /64s. Pair a per-address rule with a coarser rule, such
as one with no `variables`.

A condition that fails at request time, such as `int(subject_id)` for a
non-numeric subject, denies with `ratelimit.check_failed` before any counter
changes. A missing map key in a condition makes it false.

#### Counter-store outages

Set `config.on_store_error: allow` on a Redis-backed plugin if availability
during a counter-store outage is more important than enforcing every charge.
Omitting the field or setting it to `deny` fails closed. The memory backend
supports only the default denial behavior. Keep the plugin's top-level
`on_error: fail` and `mode: sequential`. Use the dedicated field to control
classified counter-store check failures. The engine's broader `on_error`
setting governs plugin execution failures, including panics and executor
timeouts.

This example permits an otherwise valid request when the store check
times out or encounters a transient outage. Examples include an
unreachable host or network and a `LOADING` reply from Redis or Valkey
during recovery.

```yaml
plugins:
  - name: available-edge
    kind: ratelimit/limitador
    hooks: [ratelimit.pre_identity]
    capabilities: [check_persistent_ratelimit]
    config:
      namespace: available-edge-requests
      storage: redis
      on_store_error: allow
      limits: [{max: 1, seconds: 600}]
global:
  rate_limits: [available-edge]
```

A confirmed exhausted budget still returns 429. Missing capabilities,
invalid counter keys, and configuration errors still deny. Redis
redirections (`MOVED` or `ASK`) and a missing Unix socket path are treated
as configuration errors for the configured connection.
For each plugin, a warning records the first fail-open check in an interval
and later reports the suppressed count. Later policy steps still apply.
The request can consume resources even though the current budget is
unknown. If Redis does not acknowledge a request-counter update, that
charge may already have been applied.

The Redis operation includes connection acquisition and uses the host's
remaining invocation budget, or one second if the host supplies no
deadline. This fallback applies to checks and token reports in both modes.
A slow check can return 503 even in the default mode. A slow report can
finish without a confirmed charge. A host deadline that has already
expired denies the check in either mode, before connection acquisition.
Set provider connection and command timeouts inside the executor's
limit. If that outer limit expires first, the executor returns
`plugin_timeout`. A failed check in deny mode returns
`ratelimit.check_failed` (503).

For token accounting, a fail-open input saves the validated counter
bindings so the normal output hook can count usage if Redis has recovered.
In either mode, a failed output report logs an accounting error and allows
the completion. PPE does not retry the report because a timed-out write
may already have charged one or more counters.

### Remote quota plugin

`quota/limitador` serves a different purpose: it checks and reports token
budgets at `cmf.llm_input` and `cmf.llm_output` against a remote Limitador
service. Its counters can survive restarts and be shared by replicas.

## Budget admission

`budget/admission` admits each LLM request against a budget the Metering
Service keeps. It is a limiter with remote state: the service prices usage and
precomputes one flag per identity level and resource, `allow`, `over` or
`deny`, and the plugin reads them before the upstream call. Enable the
`experimental-budget` Cargo feature; like `ratelimit/limitador`, it is
excluded from `builtins`.

The plugin runs at `ratelimit.llm_input`, after the `llm:` route's policy
chain allows, and reports the values it read at `ratelimit.llm_output` so the
usage event can carry them. List it under `global.rate_limits` so every `llm:`
route reaches it; with other limiters, the list order is the evaluation order.

<!-- evaluate: budget-admission -->
```yaml
plugins:
  - name: budget
    kind: budget/admission
    hooks: [ratelimit.llm_input, ratelimit.llm_output]
    capabilities: [read_subject, read_teams, read_claims]
    config:
      connection:
        endpoint: localhost:6379
      identity:
        tenant: { value: team-alpha }

global:
  rate_limits: [budget]

routes:
  - llm: claude-sonnet
  - llm: gpt-4o
```

`identity.tenant` scopes every read and never comes from the request. The
default subjects are the user (`subject.id`), up to 50 groups
(`subject.teams`) and the organization (`claim.org_id`). A missing subject
narrows the read to the levels that remain, at least the tenant; it never
skips budgeting.

| Flag or failure | Result |
| --- | --- |
| `deny` | 429 `budget.exhausted` |
| `over` | admitted; reported as over budget once the host can read it (below) |
| `allow`, or no flag | admitted |
| timeout or unreachable store | `on_error`: `allow` (default) or 503 |
| authentication failure or corrupt flag | 503 `budget.backend_unavailable` |

The engine does not yet pass plugin metadata to the host, so the `over` state
and the values for the usage event do not reach it. Admission and every
denial above work regardless.

Keep `connect_timeout_ms` plus `command_timeout_ms` below
`engine_settings.plugin_timeout`. When the engine's plugin timeout fires
first, the request is denied with `plugin_timeout` (403) whatever `on_error`
says.

Off localhost the connection requires TLS; use the Metering Service's
read-only credential, never the session store. Give every budgeted model an
explicit `llm:` route: a glob would let a client name models nobody budgeted,
and each new name is admitted until its flags exist. The plugin README,
`crates/builtins/src/plugins/budget/README.md`, documents every field,
violation code and failure class.

[Limitador]: https://github.com/Kuadrant/limitador
