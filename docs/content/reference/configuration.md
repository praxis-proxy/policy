# Configuration

A PPE configuration is one YAML document. It declares the plugins the
process can reach, the cross-cutting wiring, and the policy that decides
which of them run for a given operation.

Every key is known. A key the document model does not name fails the
load, and where a key was renamed the error names its replacement. If
your configuration loads, every key in it does something. That is a
deliberate reversal: keys used to be dropped silently, so a stale
`plugin_settings:` block could take every engine setting down with it
and leave the process running in a mode nobody chose.

## The six top-level keys

```yaml
engine_settings:  # dispatch mode and runtime limits
global:           # cross-cutting wiring, defaults, and policy
plugins:          # the plugins available, by kind
groups:           # reusable policy bundles routes opt into
routes:           # policy, one entry per operation
secrets:          # secret material: providers, and the values bound to them
```

Anything else is a load error. All six are optional.

## Dispatch modes

`engine_settings.dispatch` picks between two mutually exclusive models,
and a document is legal in one of them only.

| Mode | What selects a plugin | Rejects |
|---|---|---|
| `policy` (default) | a `run(name)` step, or a policy block that reaches one | a per-plugin `conditions:` and `priority:`, and a list-form `plugins:` |
| `hooks` | each plugin's own `hooks:` and `conditions:` | `routes:`, `groups:`, `global:`, `global.defaults:` |

Under `dispatch: policy`, loading fails if a declared plugin is unreachable
and warns if a plugin is reached on fewer hooks than it declares.
[Audit sinks](../guides/auditing.md) receive verdicts without policy steps and are
exempt from the reachability error unless `mode: disabled`. Unused hooks
declared by a sink still produce warnings.

| Setting | Default | Meaning |
|---|---|---|
| `dispatch` | `policy` | which model above |
| `plugin_timeout` | `30` | per-plugin timeout, in seconds |
| `audit_timeout_milliseconds` | `100` | maximum time per audit sink callback, in milliseconds |
| `short_circuit_on_deny` | `true` | stop a hook's remaining plugins once one denies |
| `route_cache_max_entries` | `10000` | dispatch-plan cache size |
| `require_revocation` | `false` | fail the load if a route authenticates callers but has no revocation check; see [Revocation](#revocation) |

## What each scope accepts

The accept sets below are the config model's own tables. A key outside
its scope's set is a load error naming the scope and the set.

| Scope | Keys |
|---|---|
| the document | `global`, `plugins`, `groups`, `routes`, `secrets`, `engine_settings` |
| `global:` | `defaults`, `authentication`, `rate_limits`, `revocation`, `credential_bind`, `assertions`, `response`, `authorization`, `pdp`, `session_store`, `attribute_files` |
| `global.defaults.<entity>:` | `description`, `metadata`, `plugins`, `authentication`, `rate_limits`, `revocation`, `credential_bind`, `assertions`, `response`, `authorization`, `args`, `result` |
| `groups.<name>:` | the same set as `global.defaults.<entity>:` |
| `routes[]` | `tool`, `resource`, `prompt`, `llm`, `http`, `meta`, `groups`, `plugins`, `authentication`, `rate_limits`, `revocation`, `credential_bind`, `assertions`, `response`, `authorization`, `args`, `result` |
| `engine_settings:` | `dispatch`, `plugin_timeout`, `audit_timeout_milliseconds`, `short_circuit_on_deny`, `route_cache_max_entries`, `require_revocation`, `effect_log_path`, `effect_log_compaction_threshold`, `capture_content_provenance`, `content_provenance_key`, `audit_stream_namespace` |
| an `authentication:` block | `steps`, `replace_inherited` |
| an `authentication:` step | `name`, `config`; or `when`, `do`, `id`; or `first_applicable` |
| a `first_applicable:` group | `fills`, `exclusive`, `steps` |
| a `first_applicable:` branch | `name`, `config`; or `when`, `do`, `id` |
| a `rate_limits:` block | `steps`, `replace_inherited` |
| a `rate_limits:` step | `name`, `config` |
| a `revocation:` block | `steps`, `replace_inherited` |
| a `revocation:` step | `name`, `config` |
| a `credential_bind:` block | `steps`, `replace_inherited` |
| a `credential_bind:` step | `name`, `config` |
| an `assertions:` block | `request`, `response` |
| an `assertions:` direction | `headers`, `strip`, `credential`, `replace_inherited` |
| an `assertions:` header entry | `name`, `from`, `members`, `on_missing`, `encode`, `allow_credential_target`, `present` |
| a `credential:` block | `mapping`, `allow`, `allow_uncredentialed`, `strip` |
| a `credential:` mapping row | `ref`, `secret`, `clusters`, `present` |

Three scopes require additional constraints.

`pdp:`, `session_store:` and `attribute_files:` are `global:` only.
They wire process-global machinery, so there is nowhere else for them
to mean anything.

`args:` and `result:` are not accepted under `global:`. A field
pipeline names one field of a payload, and `global:` covers every entity
route at once rather than carrying a payload of its own. Write the
pipeline on each `global.defaults.<entity>:` block that has a payload,
or on the routes themselves. This is a removed capability rather than a
tightening: there is no longer any spelling for one field pipeline
covering every entity route.

`plugins:` changes shape by mode. Under `dispatch: policy` it is a map
of per-plugin overrides. The list form, which activated a chain, is a
load error; invoke a plugin with `run(name)` instead. An override's
`config:` and `on_error:` are checked by the plugin's factory at load, as the
plugin's own entry is, so a value the factory refuses fails the load. An
`on_error` other than `fail`, `ignore` or `disable` fails it too. A
`capabilities:` override is not part of that check; see
[Reading a secret from a plugin](#reading-a-secret-from-a-plugin) for
when narrowing one fails.

An override applies wherever the request's policy runs the plugin, including in
steps inherited from a less specific level. So a route, a group or
`global.defaults.<entity>:` can change how strict a `run(name)` step of
`global:` is.

A more specific `args:` or `result:` rule replaces an inherited one for the
same field, where the steps under `authorization:` add up.

## Plugins

Each entry declares how a plugin is identified, where it runs, and what
it may see.

| Field | Meaning |
|---|---|
| `name` | instance name, referenced from policy as `run(name)` or `delegate(name, ...)` |
| `kind` | which implementation, for example `identity/jwt` |
| `hooks` | the hook points it registers on |
| `mode` | `sequential` (default), `transform`, `audit`, `concurrent`, `fire_and_forget`, or `disabled`; see [Execution modes](../concepts/pipeline.md#execution-modes) |
| `on_error` | `fail` (default), `ignore`, or `disable`; `disable` turns the plugin off after its first failure until the config is reloaded, see [Execution modes](../concepts/pipeline.md#execution-modes) |
| `capabilities` | declared context access, see [Extensions](../concepts/extensions.md) |
| `config` | plugin-specific settings |

```yaml
plugins:
  - name: jwt-user
    kind: identity/jwt
    hooks: [identity.resolve]
    capabilities: [perform_http]
    config:
      role: user
      credential:
        kind: header
        name: X-User-Token
      trusted_issuers:
        - issuer: "https://idp.example.com/realms/agents"
          audiences: ["ppe-gateway"]
          decoding_key:
            kind: jwks_url
            url: "https://idp.example.com/realms/agents/protocol/openid-connect/certs"
```

A plugin that reaches outside the process must declare `perform_http`.
Withholding it stops the call rather than degrading it, because a
plugin that quietly skipped its IdP call would fail open.

### Decoding key source

Each entry of an `identity/jwt` plugin's `trusted_issuers:` names where its
verification keys come from in `decoding_key:`. The usual choice for an IdP is
one of the two published-key sources:

<!-- validate: fragment -->
```yaml
# OIDC Discovery: the issuer URL is all PPE needs
decoding_key:
  kind: oidc_discovery
  refresh_secs: 600               # optional, default 600
  min_refresh_interval_secs: 30   # optional, default 30
```

<!-- validate: fragment -->
```yaml
# A JWKS URL, with the algorithms spelled out
algorithms: [RS256]
decoding_key:
  kind: jwks_url
  url: "https://idp.example.com/realms/agents/protocol/openid-connect/certs"
```

`oidc_discovery` finds the key set and the accepted algorithms from the
provider's discovery document, and the issuer's `algorithms` becomes optional,
narrowing what the provider advertises. Both sources fetch over HTTP, so the
plugin must declare `perform_http`. All settings, the refresh rules, the
security notes and the failure behaviour are in
[Builtins — OIDC Discovery](builtins.md#oidc-discovery-identityjwt).

### Credential location

The `identity/jwt` plugin reads one inbound credential per instance.
The `credential:` block names where on the wire that credential sits:

<!-- validate: fragment -->
```yaml
# Header (the default when `credential:` is omitted)
credential:
  kind: header
  name: Authorization
```

<!-- validate: fragment -->
```yaml
# Cookie — browser apps that set an HttpOnly cookie
credential:
  kind: cookie
  name: __Host-jwt
```

<!-- validate: fragment -->
```yaml
# Query parameter — WebSocket / SSE endpoints that cannot set headers
credential:
  kind: query_param
  name: access_token
```

For query credentials, the host must populate `HttpExtension.query` with the
raw query string, without the leading `?`. It must grant the resolver
`read_query`; configuration loading fails without that capability. PPE does
not extract the query from `HttpExtension.path`.

Omitting both `credential:` and `header:` defaults to
`{ kind: header, name: Authorization }`.

> **Security: query-parameter credentials and logging.** A token in a
> query string routinely appears in access logs, CDN logs, and browser
> history outside PPE's control. PPE itself never logs the token value,
> but infrastructure around it may capture the raw URL. When a resolver
> is configured for `query_param`, PPE logs a one-time notice at
> startup so the operator can scrub query strings from their own
> logging pipeline.

> **Migration from `header:`.** Existing `header: "Authorization"`
> settings remain supported but log a deprecation warning when the
> resolver is built. For new configurations, use
> `credential: { kind: header, name: Authorization }`. Setting both
> `header:` and `credential:` on one resolver fails at load. A config
> that sets neither uses the `Authorization` header.

## Global

```yaml
global:
  pdp:
    - kind: cedar-direct
      policy_text: |
        permit(principal, action == Action::"read", resource is Repo)
        when { principal.roles.contains("security") };
  session_store:
    kind: valkey
    endpoint: localhost:6379
  attribute_files:
    - attributes/tenants.yaml
```

`pdp:` is a sequence, one block per decision point. An entry may carry
an optional `cache:` block with positive `ttl_seconds` and
`max_entries` (keep the cap modest; removal is `O(n)`); omission
leaves evaluation uncached. See
[PDP decision cache](../../pdp-decision-cache.md). The engine builds
these at load, before the config goes live, so they work without
`register_apl`; a `when: { cel: ... }` condition needs a `kind: cel`
entry, and `kind: cel` loads only when the host enables the `cel`
Cargo feature of `praxis-policy` (`features = ["cel"]`, off by
default; `builtins` includes it). The feature compiles the factory in
but does not register it: `install_builtins` does, through
`register_apl`, and a host that skips both calls
`engine.register_pdp_factory(Arc::new(CelPdpFactory::new()))` before
loading, or `kind: cel` fails the load.
Condition calls are never cached. `session_store:`
selects where Session Taint labels live; without it, labels stay in an
in-process memory store and do not survive a reload or reach a second
replica. `kind: memory`
sets that store's `max_sessions` (default 100,000),
`max_sessions_per_subject` (default 1,000) and an optional sliding
`ttl_seconds` that expires idle sessions and frees their slots. A
`ttl_seconds` of 0 fails the load for `kind: memory` and `kind: valkey`
alike; see
[Persistence and isolation](../apl/tainting.md#persistence-and-isolation). `attribute_files:` loads the operator-maintained tree policy
reads under `data.*`, covered in
[Static Attributes](../apl/attributes.md).

## Routes

Routes carry the policy, one entry per operation, selected by `tool:`,
`resource:`, `prompt:`, `llm:`, or `http:`.

```yaml
plugins:
  - name: workday-oauth
    kind: delegator/oauth
    hooks: [token.delegate]
  - name: audit-log
    kind: audit/logger
    hooks: [cmf.tool_pre_invoke]
    config:
      destination: stderr

routes:
  - tool: get_compensation
    authorization:
      pre_invocation:
        - "require(role.hr)"
        - "delegate(workday-oauth, target: workday-api, audience: workday-api)"
        - "taint(secret, session)"
        - "run(audit-log)"
    result:
      ssn: "str | redact(!perm.view_ssn)"
```

Both phase lists nest under `authorization:`. Writing `pre_invocation:`
or `post_invocation:` directly on a route is a load error, and an empty
`authorization:` block is rejected. `args:` and `result:` stay directly
on the route.

## Groups

A group is a named, reusable bundle a route opts into: `authentication:`
steps, `authorization:` steps, field pipelines, or assertions. It is the
middle layer between global defaults and per-route policy, and
`groups:` is the only place a bundle is declared.

```yaml
plugins:
  - name: jwt-manager
    kind: identity/jwt
    hooks: [identity.resolve]

groups:
  hr-tools:
    authentication: [jwt-manager]
    authorization:
      pre_invocation:
        - "require(role.hr)"

routes:
  - tool: get_compensation
    groups: hr-tools
```

`groups:` on a route takes a bare string or a list. It is sugar over
tags: `meta: { tags: [hr-tools] }` is exactly equivalent, and a
host-injected runtime tag joins a group the same way when its name
matches one.

## Rate limits

`rate_limits:` lists the rate-limit plugins that run for a route. It is
accepted at `global:`, `global.defaults.<entity>:`, `groups.<name>:` and
`routes[]`, takes the same two forms as `authentication:`, and stacks the
same way: global, then the entity default, then each group, then the route.

```yaml
plugins:
  - name: edge-limits
    kind: ratelimit/limitador
    hooks: [ratelimit.pre_identity]
    capabilities: [read_headers]
    config:
      namespace: edge
      bindings: { client: http.client_address }
      limits: [{ max: 50, seconds: 1, variables: [client] }]
  - name: per-user-limits
    kind: ratelimit/limitador
    hooks: [ratelimit.post_identity]
    capabilities: [read_subject]
    config:
      namespace: per-user
      limits: [{ max: 100, seconds: 60, variables: [subject_id] }]

global:
  rate_limits: [edge-limits, per-user-limits]

routes:
  - tool: search
    rate_limits:
      - name: per-user-limits
        config:
          limits: [{ max: 5, seconds: 60, variables: [subject_id] }]
```

One list feeds all four rate-limit hooks. Each plugin runs at the hook its
own `hooks:` declares (`ratelimit.pre_identity`, `ratelimit.post_identity`,
`ratelimit.llm_input`, or `ratelimit.llm_input` and `ratelimit.llm_output`
together with `unit: tokens`), so a step only chooses where a limiter applies.
A listed plugin that declares no rate-limit hook, or an unknown name, fails
the load. A pre-identity plugin under a `tool:`, `llm:`, `resource:` or
`prompt:` route fails it too, because that hook runs before the request is
classified, and so does one under a group that only such routes join. An
LLM-input plugin, or a token plugin with both LLM hooks, under a `tool:`,
`http:`, `resource:`, or `prompt:` route also fails the load.

A step's `config:`, which must be a mapping, is merged key by key over the
plugin's own `config`. The
engine builds one instance per such step when the configuration loads, so
its counters last until the next load. A merged config the plugin rejects
fails the load.

`replace_inherited: true` drops the steps inherited from above. The load
reports each affected route with alarm `rate_limits_replaced_inherited`, at a
group as well as at the route. A route that runs a post-identity limiter but
resolves no `authentication:` steps raises alarm
`rate_limit_without_authentication`. A limiter listed at more than one layer
without a `config:` runs once per request, and the load warns with alarm
`rate_limit_listed_twice`.

A plugin whose only hooks are the rate-limit hooks cannot be named in a
`run(name)` step. Under `dispatch: hooks`, `rate_limits:` is a load error
like the other policy scopes. See
[HTTP Routing](../guides/http-routing.md#rate-limit-hooks) for what the host
must do, and [Rate Limiting](../guides/rate-limiting.md) for plugin settings and
counter behavior.

## Revocation

`revocation:` lists the plugins that check whether a caller's credentials
have been revoked since they were issued. You can set it in the same four
places as `rate_limits:`, it accepts the same list and object forms, and the
lists combine the same way, from `global:` down to the route.

A step can carry its own `config:`, which is merged over the plugin's
config, and the engine builds a separate instance of the plugin for that
step. In the example below, every route caches answers for 10 seconds,
`transfer_funds` asks the IdP on every call, and `/healthz` is not checked
at all:

```yaml
plugins:
  - name: kc-introspect
    kind: oauth/introspection
    hooks: [revocation.check]
    capabilities: [perform_http, read_inbound_credentials]
    config:
      issuer: https://keycloak.example/realms/demo
      introspection_endpoint: https://keycloak.example/realms/demo/protocol/openid-connect/token/introspect
      client_id: ppe-introspect
      client_secret_source: { kind: env_var, name: PPE_INTROSPECT_SECRET }
      cache_ttl_seconds: 10

global:
  revocation: [kc-introspect]

routes:
  - tool: transfer_funds
    revocation:
      - name: kc-introspect
        config: { cache_ttl_seconds: 0 }
  - http: { path: /healthz }
    revocation: { steps: [], replace_inherited: true }
```

The load fails if a listed plugin does not exist, does not declare the
`revocation.check` hook, or is not set to `mode: sequential` and
`on_error: fail`. The error message says which scope the step is in. A
plugin whose only hook is `revocation.check` cannot be called from a
`run(name)` step. Like the other policy keys, `revocation:` is not allowed
under `dispatch: hooks`.

How strict the check is depends on how you set it up:

| Configuration | Effect |
|---|---|
| No `revocation:` block anywhere | Nothing changes. The hook is never called and the load reports nothing. |
| Checkers on some routes, with `require_revocation: false` (the default) | Checks run where you listed them. For each route that authenticates callers but has no checker, the load raises the `revocation_partial_coverage` alarm. |
| `require_revocation: true` | Those same routes fail the load. |
| A route with `revocation: { steps: [], replace_inherited: true }` | The route opts out on purpose. The load raises `revocation_replaced_inherited` so the opt-out is visible. This is allowed even with `require_revocation: true`. |

Requests that do not match any route are still checked, using the checkers
from `global.revocation` and the default for their entity type. If
`global.authentication` is set, those requests count as covered only when
`global.revocation` lists a checker, because an entity default covers only
its own entity type. Otherwise they are reported like an uncovered route,
as `global (requests matching no route)`. A tool, prompt, resource or model
name that matches no route authenticates through its `global.defaults.<entity>`
as well, so a default that declares `authentication:` or `revocation:` is
checked on its own, with that default's checkers counting, and reported as
`global.defaults.<entity> (<entity> names matching no route)`.

[Identity](../guides/identity-delegation.md#revocation) covers where the checks run,
which identities a checker has to cover, the denial codes, and the
settings for `oauth/introspection`.

## Credential bind steps

`credential_bind:` lists the plugins to ask once a router has chosen the
upstream and PPE has found the [routed credential](assertions.md#routed-provider-credentials)
for it. You can set it in the same places as `revocation:`, it accepts the same
list and object forms, and the lists combine the same way.

PPE ships no `credential.bind` plugin. `example/provider-quota` below stands
for one the host registers; the engine fails to build without its factory.

```yaml
plugins:
  - name: provider-quota
    kind: example/provider-quota
    hooks: [credential.bind]
    mode: concurrent

global:
  credential_bind: [provider-quota]
```

A step is given the router's reference, the name of the declared secret, the
destination cluster and the presentation. It never sees the credential and
cannot change what is sent. `concurrent` steps may deny, and must keep
`on_error: fail`. `audit` and `fire_and_forget` steps only observe. The load
fails for any other mode, for a plugin that does not exist, and for one that
does not declare the `credential.bind` hook.

A `concurrent` step that errors, times out, panics, or was disabled after the
load refuses the request with `credential.bind_unavailable` (503). Steps take no
`when:`. To depend on the caller, narrow the credentials in
[`authorization:`](../guides/provider-credentials.md#narrow-by-caller) instead.

## Requests that match no route

A tool, prompt, resource or model that no route names still runs
`global.authorization` and its own `global.defaults.<entity>`, stacked the
way a route stacks them. Every route inherits `global`, so not routing a name
is no way around it. A `tool: "*"` route, or the same for another entity type,
replaces this for that type. Its `authentication:` stacks the same way, so
`global.defaults.<entity>.authentication` resolves the caller before that
policy runs. An HTTP request no `http:` route matches runs `global` alone and
authenticates with `global.authentication`.

A layer that cannot apply to an entity type with no routes, such as a rule
on a field that type does not carry, does not fail the load. The load raises
the `entity_catchall_refused` alarm instead, and a call of that type that no
route names is denied with `entity_policy_unavailable` (503). A deployment
that never sends that type is unaffected. Fix the layer, or route every name
of that type the host can send.

`PolicyEngine::has_hooks_for` counts this for an entity type with a
`global.defaults.<entity>` policy, at each hook it runs at, the same as for a
`tool: "*"` route. That default runs nowhere else, so a host that decides
from `has_hooks_for` whether to dispatch an entity type runs it even when no
route names that type. A catch-all with only `global` is not counted: a
policy with only `global` still reports no entity hook, so a host that judges
such traffic at `http.request` keeps doing so.

`PolicyEngine::has_entity_catchall_for` reports the catch-all at each hook,
`global` included. A host that dispatches an entity type's hooks, for any
reason, but runs only some of them, such as buffering a response only where a
post hook is wired, should run each hook this reports too. Otherwise a
`post_invocation:` or `result:` rule in `global` skips an unrouted name's
response. A host that runs every hook of a type it dispatches needs only
`has_hooks_for`.

## Requests with no entity

A request carrying no entity metadata resolves no route. It is denied
with the violation code `unidentified_request` and a 400-class status,
kept distinct from a policy's own deny because no rule was reached.

A request whose `meta.entity_type` is not `tool`, `prompt`, `resource`, `llm`
or `http` is denied with `unknown_entity_type` and a 400-class status, since no
route can name it and `global` does not run for it. The names are
case-sensitive. An application that installs its own handlers for another type
can use it for the entities that they serve.

For authorizing plain HTTP requests rather than named entities, see
[HTTP Routing](../guides/http-routing.md).

## Resource names with dot segments

A `tool:`, `resource:`, `prompt:` or `llm:` selector is a string glob: `*`
matches any run of characters, `/` included, and `?` any one character.
An exact name outranks a list, a list outranks a glob, and a glob outranks
`"*"`; the first declared route wins a tie. The selector kind decides before
scope: a route whose `meta.scope` matches the request's scope outranks an
unscoped route of the same kind only, so an unscoped `tool: a` outranks
`tool: [a, b]` scoped to the request's scope. Authentication, authorization,
assertions and credentials all run the one route that wins.

Since `*` crosses `/`, `file:///srv/public/*` also matches
`file:///srv/public/x/../secret/key`, which a backend that resolves dot
segments serves from outside `/srv/public`. When at least one `resource:`
route is declared, a resource name with a `.` or `..` path segment is
denied with the violation code `resource_dot_segment` and a 400-class
status before any route is matched. The segment can be written literally
or as `%2e`, can be bounded by `/`, `\`, `%2f` or `%5c`, and ends at a
`;`, `?` or `#`, so `file:///srv/public/..?x` is refused too.

Only hierarchical names are checked: names with no scheme, names whose
scheme is followed by `/` or `\`, and names with a scheme a URL parser
always reads as a path (`file`, `ftp`, `http`, `https`, `ws`, `wss`), so
`file:a/../b` and `file:../b` are checked. Opaque names such as `urn:x:..`
are not, and an encoded separator on its own (`repo://org%2Fname`) is never
refused. As a URL parser does, the check first trims leading and trailing
control characters and spaces and drops tabs and line breaks, so
`repo:\n//org/../x` and `https://host/a/.. ` are refused too. The
check runs whether or not the hook has anything to dispatch, so a route
with only an `assertions:` contract cannot be reached through a dot segment
either.

A name whose scheme is not one of those and has no `/` or `\` after the
colon is opaque, as a URL parser reads it, so `repo:org/public/../private`
and a drive-relative `C:..\secret` are not checked. A
`resource: "repo:org/public/*"` route still matches the first as text. If a
backend joins such a name onto a path, the check does not protect it: route
those names exactly, not by glob.

## Secrets and key material

There is no `${ENV}` substitution in configuration fields. A secret has
exactly one shape and the config names where it comes from rather than
carrying it.

### The `secrets:` block

A **provider** reads one backend. A **value** binds a name to one
provider and one reference. Everything downstream names the value, never
the provider and never a raw reference, so the set of secrets the process
can reach is the `values:` map and nothing else.

```yaml
secrets:
  providers:
    local: { kind: file, base_dir: /etc/ppe }
    shell: { kind: env }
  values:
    upstream_api_key: { provider: local, ref: upstream.key }
    session_password: { provider: shell, ref: VALKEY_PASSWORD }
```

Two provider kinds need no dependencies and ship in the engine. They are not
registered on their own: the host installs
`SecretProviderRegistry::with_builtin_backends()` with
`PolicyEngine::set_secret_providers` before `initialize`, and a document naming
a kind no registered factory provides fails there, naming the kind.

| kind | `ref` is | notes |
|---|---|---|
| `file` | a path | With `base_dir`, a reference must be relative, may not contain `..`, and is opened beneath the directory, so a symlink that leaves it is refused. One trailing newline is stripped. An empty file is an error, not an empty value. |
| `env` | a variable name | Takes no settings; any key is refused. A process's environment is fixed at exec, so these never rotate without a restart. |

`base_dir` containment holds against the file a reference reaches, not just
against the reference as written, so a link below the directory cannot read
outside it. The file is opened beneath the directory in one step (`openat2` with
`RESOLVE_BENEATH` on Linux, a checked component-by-component walk elsewhere), so
a writer inside the directory cannot swap a link between a check and the read.
A link that leaves the directory is refused with a reference error on every
read. Relative links that stay inside are followed normally, which is what a
Kubernetes Secret volume and a CSI-projected secret both need: their `..data`
indirection and the timestamped directory behind it are relative symlinks within
the mount. An absolute link is refused even when its target is inside the
directory; make it relative. `base_dir` may itself be a symlink.

Two notes apply wherever the walk is used: on platforms with no confined open of
their own, such as macOS and Windows; on a Linux kernel without `openat2`; and
on Linux under a seccomp filter that refuses `openat2` with `EPERM`, as some
container sandboxes do. The walk holds one descriptor per component of the
reference until the file is open, so a very deep reference needs that many free
descriptors under `RLIMIT_NOFILE`. On Linux the directories on the way are
opened as `O_PATH` handles and need only search (execute) permission. Where
there is no `O_PATH`, as on macOS, each is opened for reading instead,
`base_dir` included, so it needs read permission too; a search-only directory
(mode `0111`) fails with a backend error there.

`file` covers Kubernetes Secret volumes, CSI-projected secrets, container
secret mounts, and a Vault Agent sidecar templating to disk, so a
deployment using any of those needs no network backend.

### Vault KV v2

The `vault` kind is the `secrets-vault` feature, absent from the default
build. Compiling the feature does not register the factory:
`install_builtins` does not wire it. The host calls
`register_vault_secret_provider` (or `registry_with_vault`) with the same
`HttpTransport` it installed on the engine.

Every call goes through that transport. Auth is Kubernetes or AppRole,
with no default. The address must be `https://` unless
`insecure_http: true`. The `ref` is `<mount>/<path>#<field>`, which is
`GET /v1/<mount>/data/<path>` and then that field of `data.data`.
The mount and path may contain spaces, `#`, or query-like characters; they
are percent-encoded as URL path segments. Empty segments and `..` are refused.
The optional `namespace` is sent as `X-Vault-Namespace` on login, renewal, and
KV reads.

In-cluster Vault (Kubernetes service DNS, RFC 1918) is refused by the
bundled `HyperTransport` unless the host permits it with
`with_private_destinations`, which names a host, its ports, and the networks it
may resolve to. Every other private address stays refused, and link-local and
cloud metadata addresses must each be named exactly. The list is host code: a
policy document cannot extend it. `with_allow_private_destinations` permits all
of them. A proxy injecting its own transport already chose an egress policy.

<!-- validate: fragment -->
```yaml
secrets:
  providers:
    vault-prod:
      kind: vault
      address: https://vault.example.com:8200
      auth:
        method: kubernetes
        role: ppe
  values:
    session_password: { provider: vault-prod, ref: secret/ppe#password }
```

AppRole `secret_id` comes from an environment variable or a file. A
development-only `literal` is refused unless the document also sets
`allow_insecure_literal: true`. Kubernetes login rereads the projected
service-account token on every login.

Token renewal is lazy on the next `get_secret` (startup or
`refresh_secrets()`). Nothing spawns a ticker: a host that initializes
on a short-lived runtime would lose it. A renewable token is renewed
after two thirds of `lease_duration`, minus jitter; a non-renewable one
is obtained again. A `403` on a read triggers one reauthentication and
one retry, which is not a missing secret.

A name may contain letters, digits, `_`, `-`, and `/`. A `/` groups
names on a large document but a name is a key rather than a path, so a
leading, trailing, or repeated separator is refused: every name has one
spelling. A repeated key in `providers:` or `values:` is a load error
rather than a last-one-wins.

### Resolution and refresh

Shape is checked at load: a value naming an undeclared provider fails
against the document, without contacting a backend.

`PolicyEngine::initialize()` resolves declarations that have not already been
read by `reload_secrets_with_key`, before any plugin initializes. A value that
cannot be read stops startup. A credential that has never resolved has no
last-good value to serve.

After startup the host decides when to re-read, by calling
`refresh_secrets()`. Nothing in the engine spawns a ticker: a task binds
to whichever runtime started it, and a host that initializes on a
short-lived runtime would lose it before it ticked once, leaving a
process that never rotates a credential and never says so.

A value that fails to re-read keeps its last-good bytes, so a backend
outage after startup degrades to a possibly-stale credential rather than
to none. The report omits pending failures superseded by a newer outcome
for the same binding. Failures that remain current are reported and keep
the provider unhealthy. Use `refresh_secrets_with_status()` when completeness
is required: its outcome carries the expected binding count from the same
store that produced the report. Require both `outcome.is_complete()` and
`outcome.is_ok()` to confirm successful reads for every selected binding.
When no store has been resolved, `expected_bindings()` is `None` and the
outcome is incomplete. The report-only `refresh_secrets()` API remains
available; its `is_ok()` means that no failures were reported.

The interval sets the time between refresh attempts. Failed or missing reads
retain the last-good credential for as long as those failures continue. A host
requiring a staleness limit must enforce one using provider health.

`PolicyEngine::secrets_last_success(provider)` is the staleness signal to
alarm on: the gap between it and now is how long the credentials in memory
have gone unconfirmed against the backend. It is kept across a failure, so a
provider that has been failing for an hour still reports the success from
before it started failing. Freshness uses the oldest confirmation supplying the
current bindings. An old-store refresh cannot advance a new binding's
confirmation, and a later full refresh can advance the replacement set.

`PolicyEngine::secrets_health(provider)` answers the other questions, as three
variants: `Uninitialized` (no store resolved, so nothing is being refreshed),
`Undeclared` (the document declares no such provider, so an alarm on that name
is watching nothing), or `Resolved` carrying the last success, the most recent
failure and its reason, and whether the most recent refresh failed. That last
flag is the fourth condition: it separates a provider failing right now from one
that is healthy. The last failure is kept after recovery, so a flapping provider
stays visible as one.

During reload, a later confirmation of one binding cannot clear an outage that
occurred while another replacement binding was being read. A complete set of
reads started after the outage can establish recovery.

A consumer that has to act on rotation reads `SecretRef::snapshot()`, which
returns the value, generation, and rotation guarantee together. Reuse derived
state only when `SecretSnapshot::tracks_rotation()` is true, and rebuild it
when a later snapshot's generation changes. When false, the value may name a
credential held elsewhere that changes without changing the stored bytes, so
its generation cannot identify reusable state. Reading value and generation
separately can straddle a refresh and pair old bytes with the new generation.

Reload can change a retained binding's rotation guarantee when its provider
changes. The generation advances and rotation observers run when either the
value or its guarantee changes, including a provider change that returns the
same bytes. Read the current guarantee rather than keeping its startup value.

Observer panics do not interrupt publication or later notifications. The store
reports them after committed writes and outside publication locks, so a later
cancelled refresh cannot lose diagnostics for values it already published.

### Secrets and reload

Synchronous `load_config` refuses a changed `secrets:` block once a store has
been resolved — including after `reload_secrets_with_key` installs one before
`initialize()`. The running document and credentials remain installed. The
block can still change while the engine is uninitialized *and* no store has
been resolved, because `initialize()` reads whatever document is loaded.

Use `PolicyEngine::reload_secrets(SecretsConfig)` to apply secret declarations
without replacing policy or plugins. New and changed bindings resolve before
publication; a failed read leaves the whole replacement unapplied. Provider
settings changes rebuild that provider. The store and its capture settings
publish together: a completed refresh of the replacement store cannot precede
publication of those settings. Unchanged bindings retain their cells,
so existing `SecretRef` handles see later refreshes without resetting their
generations. Handles for a removed or repointed binding stay on their old
binding. Plugins acquire handles during `initialize_with`, which secret reload
does not rerun. Initialize a new engine with the replacement declarations to
start its plugins with replacement handles. Assertions evaluated with the
replacement store use its resolved values as soon as it is published, including
while retained handles are being updated.

```rust
use praxis_policy::SecretsConfig;

let replacement: SecretsConfig = serde_yaml::from_str(r"
providers:
  local: { kind: file, base_dir: /etc/ppe }
values:
  service_key: { provider: local, ref: service.key }
")?;
engine.reload_secrets(replacement).await?;
```

The provenance-key selection is retained. To add and select a new key in one
operation, call `reload_secrets_with_key` with the replacement block and
`ContentKeySource::Secret("new_key")`. Selecting a key leaves
`capture_content_provenance` unchanged. With capture enabled, named
keys require a RustCrypto build: FIPS rejects them even when the secret is
declared and at least 32 bytes long. That FIPS refusal does not apply with
capture disabled. `ContentKeySource::Unkeyed` explicitly selects plain
SHA-256; `Secret("unkeyed")` is refused because that name is reserved. Capture
mode remains unchanged. See [content provenance](auditing.md#content-provenance).

Secret reload requires a loaded document. Before initialization, ordinary
`reload_secrets` defers reads if no store has been resolved.
`reload_secrets_with_key`
always resolves and validates the replacement, including before initialization.
Cancellation, invalid key material or a concurrent configuration change refuse
the replacement. Policy annotations, plugin identities and state, rate-limit
overrides, factory context and audit counters survive the operation. Policy or
plugin changes require the host's configuration-loading workflow; this API
accepts secret material and key selection only.

Rotating bytes behind an existing reference still uses `refresh_secrets()`.
No declaration changes on that path.

### Reading a secret from a plugin

A plugin reads a declared value only when its own entry grants it by name,
with one `read_secret:<name>` capability per value. Declaring a value in
`secrets.values` grants it to nobody, and there is no capability granting every
secret at once.

<!-- validate: fragment -->
```yaml
secrets:
  providers:
    local: { kind: file, base_dir: /etc/ppe }
  values:
    verifier_token: { provider: local, ref: verifier.token }

plugins:
  - name: verifier
    kind: example/verifier
    hooks: [cmf.tool_pre_invoke]
    capabilities: [perform_http, read_secret:verifier_token]
```

`example/verifier` stands for a kind the host registers. Among the builtins,
`metadata/http` reads its `auth.secret` this way.

The plugin asks for the value once, during initialization, and keeps the
handle. A host's `refresh_secrets()` reaches that handle, so a rotated value
takes effect without a restart. Rust plugin authors call
`InitExtensions::resolve_secret(name)` from `initialize_with`.

Two failures are reported separately, because they have different fixes. A
plugin asking for a value its entry does not grant is told which
`read_secret:` capability to add. A plugin granted a name that `secrets.values`
does not declare is told to declare it. If the plugin's own entry lacks a value
the plugin needs, its initialization fails either way, which stops startup.

The grant is fixed for the life of a plugin instance. Changing one takes a new
engine: build it, load the document, and call `initialize()`. Loading a document
that declares the same plugin into a running engine is refused.

A route that overrides a plugin's `capabilities` can narrow its secret grants
but not widen them. The override replaces the whole list, so repeat each
`read_secret:` grant the route still needs. A grant the plugin's own entry lacks
is ignored, with a warning naming the plugin and the capability.

A route that drops a grant runs its own instance of the plugin, initialized
without that handle, because the shared instance already holds it. Loading warns
about the drop. The instance is built on the route's first request, so a plugin
that requires the value fails there rather than at startup, and the route denies
unless it is a delegation plugin and the step sets `on_error: continue`.

Identity and rate-limit plugins always run their own entry, which holds the
secret. An override that drops a grant from one is refused at load.

### Per-plugin secret sources

Plugins that predate the `secrets:` block carry their own typed source
enums. OAuth and CIBA client secrets use `client_secret_source`:

<!-- validate: fragment -->
```yaml
client_secret_source:
  kind: env_var
  name: IDP_CLIENT_SECRET
```

## Next

- [HTTP Routing](../guides/http-routing.md): select policy by request path and method.
- [Identity and Delegation](../guides/identity-delegation.md): configure inbound
  identity and outbound credentials.
- [Header Assertions](assertions.md): project derived identity onto upstream
  requests.
- [Upgrading APL](../guides/upgrade-apl.md): migrate an older configuration.
