# Upgrading an APL Configuration

Rewrite the keys and forms listed below. Each entry states the old behavior, the
replacement, and the load error produced by a missed migration.

The loader no longer drops unknown keys. A removed key fails the load and names
its replacement. A successful load means every key has defined behavior.

Apply the sections in order. The first two change the document shape; the
remaining sections make local rewrites.

Section 10 also covers the `perform_http` capability required by plugins that
fetch JWKS, exchange tokens, or dispatch CIBA prompts.

---

## 1. `engine_settings:`, and the dispatch mode

`plugin_settings:` is `engine_settings:`, and the boolean `routing_enabled` is a
named mode.

<!-- validate: fragment -->
```yaml
# before
plugin_settings:
  routing_enabled: true
  plugin_timeout: 30
```

```yaml
# after
engine_settings:
  dispatch: policy
  plugin_timeout: 30
```

The default changed; this is the widest compatibility break in the release.
`dispatch:` defaults to `policy`. It used to default to `hooks`, where every
declared plugin fires at every hook its own `hooks:` list names.

- A configuration that declares `routes:`, `groups:`, or `global:` was already
  relying on policy dispatch. Write nothing; the default is now what you wanted.
- A configuration that declares only `plugins:`, and relied on all of them
  firing, must write `dispatch: hooks`. That restores the old behavior exactly
  and is the whole of the change for such a document.

The two modes now reject each other's keys by name, so a document is legal in one
mode only. Under `dispatch: hooks`, `routes:`, `groups:`, `global:`, and
`global.defaults:` are load errors. Under `dispatch: policy`, a per-plugin
`conditions:` and a per-plugin `priority:` are both load errors: a policy decides
which plugin runs, and it never runs more than one at a time, so neither key is
consulted. `priority:` stays legal under `dispatch: hooks`, which is where it
orders a hook's entries. In policy mode, order the steps under `authorization:`.

A stale top-level `plugin_settings:` fails the load naming `engine_settings`,
rather than loading with its contents dropped.

### Two new load-time reports

Under `dispatch: policy` a plugin runs only where a step names it, so the load
now tells you when nothing does.

- A declared plugin no policy reaches fails the load, by name. The reference
  set is wider than a `run(name)` step: an `authentication:` list at any scope, a
  `delegate` call, and an elicitation verb's handler all reach a plugin, and a
  step under `global.authorization:` reaches one for every route it stacks onto.
  If a plugin is genuinely meant to be inert, drop the declaration.
- A plugin reached on fewer hooks than it declares is warned about, under
  `alarm = "plugin_narrowed_by_policy"`, naming every uncovered hook. Narrowing
  is often intended, so it does not fail the load. Add a step on the uncovered
  hooks, or narrow the plugin's own `hooks:` to match what the policy asks for.

### Requests with no entity metadata are denied

A request carrying no `meta.entity_type` / `meta.entity_name` resolves no route.
It used to fall through to every plugin registered on the hook; it is now denied
with the violation code `unidentified_request` and a 400-class code, distinct
from a policy's own deny because no rule was reached.

The guard is the configuration, not the mode: a configuration that declares no
policy at all passes such a request exactly as before. An HTTP request is
unaffected either way, since it names its entity type.

---

## 2. The `apl:` wrapper is gone

APL terms sit on the section that carries them.

<!-- validate: fragment -->
```yaml
# before
routes:
  - tool: get_compensation
    apl:
      authorization:
        pre_invocation:
          - "require(authenticated)"
      result:
        ssn: "redact(!perm.view_ssn)"
```

```yaml
# after
routes:
  - tool: get_compensation
    authorization:
      pre_invocation:
        - "require(authenticated)"
    result:
      ssn: "redact(!perm.view_ssn)"
```

`apl:` is now an unknown key at every scope: on a route, at `global:`, under
`global.defaults.<entity>:`, and on a `groups.<name>:` bundle.

The wrapper had created two opposed precedence rules for `response:`, which read
from the section and then from inside `apl:`, with the section winning. There is
one source now: the section. A `response:` nested inside anything is an unknown
key.

### `attribute_files:` moves with it

It was read only as `global.apl.attribute_files`, so it does not simply lose a
wrapper, it relocates:

<!-- validate: fragment -->
```yaml
# before
global:
  apl:
    attribute_files:
      - ./data/tenants.yaml
```

```yaml
# after
global:
  attribute_files:
    - ./data/tenants.yaml
```

Diagnostics follow: an error that named `global.apl.attribute_files` now names
`global.attribute_files`.

### `pdp:` and `session_store:` are `global:` keys and nowhere else

They were accepted on a route, under `global.defaults.<entity>:`, and on a
bundle, where the compiler dropped them and the load warned. They now fail the
load naming the key. A PDP, the session store, and the static attribute tree are
process-global, so all three engine blocks agree on their own scope.

---

## 3. `authorization:` is the only place a phase list appears

The flat spellings are gone.

<!-- validate: fragment -->
```yaml
# before
routes:
  - tool: get_compensation
    pre_invocation:
      - "require(authenticated)"
    post_invocation:
      - "taint(audit, session)"
```

```yaml
# after
routes:
  - tool: get_compensation
    authorization:
      pre_invocation:
        - "require(authenticated)"
      post_invocation:
        - "taint(audit, session)"
```

One phase is enough: a block naming only `post_invocation:` is complete. A block
that contributes no step fails the load, which covers `authorization:` written
with nothing under it, `authorization: {}`, and every phase it names written as
an empty list. All three used to load clean and enforce nothing. A phase written
empty *beside* one that carries steps still loads: only a block with nothing in
it at all is refused.

A published compatibility guarantee lapses here. The 0.1.0 note that the
policy document format was unchanged no longer holds for phase spellings. Plugin
`kind:` strings, hook names, and violation codes are all still guaranteed.

A capability is removed, not tightened: `args:` and `result:` under `global:`
are load errors. A global field pipeline had no field set to apply to, so write
field stages on the route, or on `global.defaults.<entity>:` where the entity
fixes the fields.

---

## 4. The five legacy keys

Each fails the load naming its replacement, at every scope.

| Before | After |
|---|---|
| `policy:` | `authorization.pre_invocation:` |
| `post_policy:` | `authorization.post_invocation:` |
| `identity:` | `authentication:` |
| `global.policies:` | top-level `groups:` |
| `apl:` | nothing; see section 2 |

A bundle written under top-level `groups:` resolves exactly as one written under
`global.policies:` did.

`authentication:` now stacks global to entity default to tag bundles to
route, the order the policy layers already stacked in. The
`global.defaults.<entity>.authentication:` layer is the new one: the key was
accepted before and read by nothing, so an entity type's default identity steps
were parsed and dropped. A document already carrying that block gains the
identity steps it was silently going without. Its `replace_inherited: true`
drops what stacked before it, and the load names every route that loses steps
that way.

A misspelled key now fails the load at every scope rather than only on a route.
`GlobalConfig` and `PolicyGroup` used to drop an unknown field, so a typo under
`global:`, `global.defaults.<entity>:`, or a bundle loaded clean and enforced
nothing. An out-of-tree orchestrator's own block stays loadable wherever it is
written, through its visitor's declared keys.

---

## 5. The five keys nothing honored

These parsed and did nothing. They are gone rather than warned about.

| Key | Scope | What to write instead |
|---|---|---|
| `when:` | a route | a `when:` / `do:` step inside `authorization:` |
| `plugin_dirs` | top level | nothing; it was never read |
| `parallel_execution_within_band` | `engine_settings:` | nothing; a plugin's `mode:` decides |
| `fail_on_plugin_error` | `engine_settings:` | a plugin's own `on_error:` |
| `on_error:` | an `authentication:` step | the `on_error:` of the plugin's own `plugins:` declaration |

`when:` is the only one that takes a capability rather than a no-op. It also
carried a route-specificity bonus, so a configuration that declared `when:` on
one of two otherwise equally specific routes may find the other route winning
now. Since `when:` is an unknown route key in the same release, no configuration
can reach that state after upgrading; check it while rewriting.

An `authentication:` step's key set is closed too, so a misspelling inside one
fails the load rather than being swallowed.

---

## 6. `plugins:` as an activation list

Under `dispatch: policy`, a `plugins:` list is a load error at every scope
that could write one: a route, a bundle under `groups:`, a
`global.defaults.<entity>:` entry, and the reserved `all` bundle. A policy names
the plugin it runs.

<!-- validate: fragment -->
```yaml
# before
routes:
  - tool: get_compensation
    plugins: [audit-log]
```

```yaml
# after
routes:
  - tool: get_compensation
    authorization:
      pre_invocation:
        - "run(audit-log)"
```

For a plugin that used to run on every request, write one step under
`global.authorization:`; it stacks onto every entity route.

```yaml
global:
  authorization:
    pre_invocation:
      - "run(audit-log)"
```

A `plugins:` map is unaffected: that is the per-plugin override block, and it
is still how a route narrows a plugin's `config`, `capabilities`, or `on_error`.

Per-plugin `conditions:` and tag-based group activation are hook-mode features.
If you need them, `dispatch: hooks` is the mode that has them; policy mode
expresses the same intent as a predicate on a step.

---

## 7. `run(name)` is the only invoke form

`plugin(name)` is gone from both step and stage position.

<!-- validate: fragment -->
```yaml
# before
authorization:
  pre_invocation:
    - "plugin(audit-log)"
```

<!-- validate: route-body -->
```yaml
# after
authorization:
  pre_invocation:
    - "run(audit-log)"
```

The word survives as a noun: `plugin:` as a keyword argument inside
`delegate(...)`, and the `delegate:` map form, both still parse.

---

## 8. Quoting and escapes inside policy text

A quoted literal now has one rule wherever it appears, and it processes exactly
three escapes: `\\`, `\'`, and `\"`. Anything else after a backslash is an error
naming the escape.

This is the one change that can break policy text which looks fine. A
backslash used to pass through a literal untouched, so a regex character class
worked by accident. It must be doubled now:

<!-- validate: fragment -->
```yaml
# before
result:
  employee_id: 'regex("\d+")'
```

<!-- validate: route-body -->
```yaml
# after
result:
  employee_id: 'regex("\\d+")'
```

The single-backslash form fails the load naming the unrecognized escape, so this
is reported rather than silently reinterpreted.

Two related tightenings, both of which used to be quiet:

- A lone quote in a stage argument is an unterminated literal. `regex(")` used to
  compile to a pattern matching one quote character.
- A closing paren inside a literal is content. `deny("blocked (see policy)")` used
  to be rejected as a malformed call, because paren matching ignored quotes.

An empty stage in a pipe chain is a load error. A leading, trailing or doubled
`|` left a position with no stage in it, and those were skipped, so a chain
compiled shorter than it was written:

<!-- validate: fragment -->
```yaml
# before: compiled to one stage, silently
result:
  ssn: "redact(!perm.view_ssn) |"
```

<!-- validate: route-body -->
```yaml
# after
result:
  ssn: "redact(!perm.view_ssn)"
```

A field value that is entirely empty is still accepted as "no stages", since an
absent value is not a malformed one.

An attribute path is a production now, so these fail the load rather than
resolving to an absent attribute and making a predicate silently false:
`a..b`, `a.`, `.a`, `data.t[]`, `data.t[a:b]`, and `data.t["a]"]`. A quoted map key
inside a subscript was never matching anything; write `data.t[subject.tenant]`,
with the inner path unquoted.

`not` is a reserved word. `not authenticated` fails naming `!`; the `not in`
phrase still parses.

`&&` and `||` fail naming `&` and `|`. Spacing around an operator is not
significant and never was.

`1.`, `.5`, `-.5`, and `1e5` are rejected naming the number. `007` is still the
integer 7, deliberately: changing it would alter a value silently.

---

## 9. `require(P)` is a predicate

`require(...)` means `!P` and composes like any other predicate, so forms that
used to be rejected now parse:

<!-- validate: route-body -->
```yaml
authorization:
  pre_invocation:
    - "require(a) & b"          # the same as "!a & b"
    - "require(!delegated)"     # could not be written before
    - "require(delegation.depth < 3)"
```

Every form already in use compiles to what it compiled to before, and that is
structural rather than a promise: negation is normalized to the leaves, so
`require(a)`, `require(a, b)` and `require(a | b)` each produce exactly the tree
they produced previously. Nothing a deployed policy contains changes what it
decides.

A top-level `require(...)` rule accepts only `deny` as its action;
`require(a): allow` fails the load naming the inversion, since the construct is a
refusal.

One thing to read before upgrading, because it goes the other way. Mixing `,`
and `|` inside the parens used to be refused outright, since the old parser tracked
one separator and had no precedence to appeal to. It means something now: the comma
binds loosest, so `require(a, b | c)` is `!(a & (b | c))`. A configuration that was
*rejected* for mixing them will now load and decide something. If you have one,
check that what it decides is what you meant.

---

## 10. Rust API changes

For a host embedding the engine rather than only writing configuration.

| Before | After |
|---|---|
| `PluginSettings` | `EngineSettings` |
| `PolicyConfig::plugin_settings` | `::engine_settings` |
| `routing_enabled()` | `dispatch_mode()` |
| `Phase::Policy` | `Phase::PreInvocation` |
| `Phase::PostPolicy` | `Phase::PostInvocation` |
| `CompiledRoute.policy` | `.pre_invocation` |
| `CompiledRoute.post_policy` | `.post_invocation` |
| `GlobalConfig.identity`, `PolicyGroup.identity`, `RouteEntry.identity` | `.authentication` |
| `compile_config`, `ConfigYaml`, `CompiledConfig` | deleted; see below |
| `ParseError::RenamedField`, `::ConflictingAuthorizationForms` | deleted |
| `cmf::constants::HOOK_CMF_HTTP_REQUEST` | `http_hook::HOOK_HTTP_REQUEST` |
| `cmf::constants::HOOK_CMF_HTTP_RESPONSE` | `http_hook::HOOK_HTTP_RESPONSE` |
| `invoke_named::<CmfHook>` on either HTTP hook | `invoke_named::<HttpHook>`, with `HttpPayload` |
| `HookHandler<CmfHook>` for an HTTP hook | `HookHandler<HttpHook>` |
| `HookFamily::for_entity -> HookFamily` | `-> Option<HookFamily>` |
| `Subject::claims: HashMap<String, String>` | `HashMap<String, Value>` |
| `RouteYaml::args`, `RouteYaml::result` as maps | lists of pairs, in the order written |
| `RoutePayload { .. }` | its constructors |
| `extract_args`, `extract_result`, `BagBuilder::with_args`, `::with_result` | also return `FlattenError` |
| `DispatchCache::get_or_build` with `&CompiledRoute` | `&Arc<CompiledRoute>` |
| `PluginError::Config` for a load that met another change | `PluginError::Conflict`, which can be retried |

### An invoker of your own must report what plugins wrote

`PluginInvoker` has two new methods without a default, `take_plugin_edits` and
`field_after_plugins`. PPE hides a value again if a plugin writes over it, and for that it
has to know what plugins wrote. An invoker that wraps another one forwards both calls. One
whose plugins never change the message returns `Ok(None)` and
`FieldAfterPlugins::Unknown`.

### A decision cache of your own needs the notes of the bag

Two attribute bags can hold the same values and still get different answers, for example
if one request sent a header under two spellings. If your host caches decisions, add
`AttributeBag::notes` to the key.

### The generic-HTTP hooks moved families

The hook names are now `http.request` and `http.response`; their constants,
handler type, and empty payload live in `praxis_policy_core::http_hook`:

```rust
// before
use praxis_policy_core::cmf::constants::HOOK_CMF_HTTP_REQUEST;
let payload = MessagePayload { message: Message::text(Role::User, "") };
mgr.invoke_named::<CmfHook>(HOOK_CMF_HTTP_REQUEST, payload, ext, None).await;
```

```rust
// after
use praxis_policy_core::http_hook::{HOOK_HTTP_REQUEST, HttpHook, HttpPayload};
mgr.invoke_named::<HttpHook>(HOOK_HTTP_REQUEST, HttpPayload, ext, None).await;
```

HTTP handlers no longer receive a fabricated placeholder message. YAML using
`cmf.http_request` or `cmf.http_response` now fails with the replacement name.

### Subject claims keep their JSON shape

`Subject::claims` changed from `HashMap<String, String>` to
`HashMap<String, Value>`. To retain flat strings without quoting string values:

```rust
let flat = value.as_str().map_or_else(|| value.to_string(), str::to_owned);
```

### A host must install an HTTP transport

This requirement is checked at initialization, not compile time.

`identity-jwt`, `delegator-oauth`, and `elicitation-ciba` use a transport supplied
by the host. Without one, HTTP-dependent plugins fail at
`PolicyEngine::initialize()`.

To reuse the host's connection pool, trust store, and egress path:

```rust
mgr.set_http_transport(Arc::new(MyTransport::new()));
```

Otherwise, enable `praxis-policy`'s non-default `http-hyper` feature and install
the bundled transport explicitly:

```rust
praxis_policy::install_builtins(&mgr);
praxis_policy::install_default_http_transport(&mgr);
```

The bundled transport builds its pool on first use. Each plugin using `jwks_url`,
OAuth delegation, or CIBA must also declare `perform_http`:

```yaml
plugins:
  - name: jwt-user
    kind: identity/jwt
    capabilities:
      - perform_http
```

`ServiceError::NotInstalled` indicates a missing host transport;
`ServiceError::NotPermitted` indicates a missing capability.

`Phase` and `CompiledRoute` both derive `Serialize`, so the serialized keys
change too: a phase serializes as `pre_invocation` / `post_invocation`, and a
serialized `CompiledRoute` names its two step lists the same way. A consumer
reading either shape off the wire moves with it. The `authentication` rename is
Rust-only, since the serde key was already `authentication`.

`compile_config` read a document whose `routes:` was a map keyed by route name,
while a real configuration writes `routes:` as a list of selectors. Nothing in
production called it. A host compiling a policy block should use
`compile_policy_block_value`, which is unchanged. Tests wanting one compiled
route plus a plugin registry can enable the new `test-util` feature on
`praxis-policy-apl-core` and call `test_util::compile_test_policy`.

`ConfigVisitor` gains a defaulted `visit_complete` method, called once per
visitor after its own route walk. An existing implementor needs no change.
`PolicyEngine::dispatch_mode()` is new.

---

## 11. Rate limits move to `rate_limits:`

`ratelimit/limitador` no longer runs from a `run(name)` step on
`http.request`. It runs at one of two rate-limit hooks, from a `rate_limits:`
list.

<!-- validate: fragment -->
```yaml
# before
plugins:
  - name: app-ratelimit
    kind: ratelimit/limitador
    hooks: [http.request]
    capabilities: [read_subject, read_headers]
    config:
      namespace: toystore
      limits:
        - max: 5
          seconds: 60
          conditions: ["subject_id == 'alice'", "http_method == 'GET'"]
global:
  authorization:
    pre_invocation:
      - "run(app-ratelimit)"
```

```yaml
# after
plugins:
  - name: app-ratelimit
    kind: ratelimit/limitador
    hooks: [ratelimit.post_identity]
    capabilities: [read_subject, read_headers]
    config:
      namespace: toystore
      limits:
        - max: 5
          seconds: 60
          conditions: ["subject_id == 'alice'", "http_method == 'GET'"]
global:
  rate_limits: [app-ratelimit]
```

Use `ratelimit.post_identity` for a limit that binds the subject or its
claims, and `ratelimit.pre_identity` for one keyed on `http.client_address`.
A route-level `run(...)` step becomes that route's `rate_limits:` list.

A missed migration fails the load. `hooks: [http.request]` on this kind names
a hook it does not serve, and a `run(name)` step naming a plugin whose only
hooks are rate-limit hooks is rejected with a pointer to `rate_limits:`.

The host must also call the two hooks, or nothing counts. A host that runs
`identity.resolve` without first calling `ratelimit.pre_identity`, while a
pre-identity limit is in force, raises alarm `rate_limit_stage_skipped`. See
[HTTP Routing](http-routing.md#rate-limit-hooks).

Some setups put rate limiting in its own HTTP-only policy filter, so that a
global step would not reach `tool:` and `llm:` routes. That split is no
longer needed once the host calls both hooks. A post-identity limiter under
`global` runs for every route, and a pre-identity one runs before the request
is classified.

---

## 12. Requests and configurations that are refused now

Most of these changes need no edit. Check each one against your policy, because a
request that went through can be denied now, or a configuration can fail to load.

### Requests with an unknown entity type are denied

A request whose `meta.entity_type` was not `tool`, `prompt`, `resource`, `llm` or
`http` ran no policy, not even `global`, and went on. When the configuration
declares a policy it is now denied with the violation code `unknown_entity_type`
and a 400-class code. The names are case-sensitive, so `Tool` is unknown. A host
that installs its own handlers for another type is unaffected for the entities
that they serve.

### Rules on the client and the workloads take effect

A policy could read `client.*`, `caller_workload.*` and `this_workload.*` only
when a plugin on the same route declared `read_client` or `read_workload`.
Without one the attributes looked absent, so a rule such as
`client.client_id == "agent-x": deny` never fired and nothing reported it. Every
policy now reads them. Check such rules before upgrading, because they can start
to deny. A host that sets its own `base_capabilities` still decides for itself.

### Some sessions start without their labels

A session that comes from the caller's identity, or from an asserted id, is keyed by
the client ids of the calling workload and of this gateway. A route used these ids
only if one of its plugins could read them. Now every route does. If your host or a
claim map sets such an id, the labels that the other routes saved no longer apply. A
rule such as `security.labels contains 'secret': deny` then does not fire until the
session is tainted again. Sessions from a credential's session id keep their labels.

During a rolling upgrade, old and new instances that share a Valkey store do not see
each other's labels for these sessions. Upgrade when no tainted session has to
survive. A host that sets `base_capabilities` without `read_agent` or `read_subject`
can see new keys for its other sessions too, or sessions on routes that had none.

### A plugin's denial or lost task denies whatever `on_error` says

A plugin that returned `PluginError::Violation` counted as failed, so with `on_error:
ignore` or `disable` the request went on. It is now denied if the plugin's mode can
block, which is `sequential` or `concurrent`. The same goes for a `concurrent` plugin
whose task the runtime dropped, as it does while shutting down.

### A payload of another type counts as a plugin error

A handler that the host registers itself, with `register_raw` or from a
factory, could return a payload of another type than the one it was given, such
as an `HttpPayload` at the hook of a tool. It became the payload, and the
checks after the plugin, which read the payload as the hook's type, did not see
it. So a credential that an identity resolver had declined was not refused. Now
such a result counts as one that PPE cannot read: it is dropped, and the
plugin's `on_error` applies. With `fail`, a `sequential` plugin denies with
`plugin_error`; a `transform` plugin, or one with `ignore` or `disable`, leaves
the payload as it was and records the error. So the payload of a `transform`
plugin no longer reaches the checks after the plugins, such as the check of
what a request names: the request goes on with the payload it had. A plugin
that denies keeps its deny whatever payload it returns, since a denial never
takes one. The resolver of a chosen `first_applicable:` branch that returns
another type has not completed, so the branch is denied with
`auth.resolver_unavailable` under `on_error: ignore` too. A handler behind
`TypedHandlerAdapter` cannot return another type.

### A plugin that adds a delegation hop has less say over the actor

A plugin with `append_delegation` could set `delegation.actor_subject_id` and
`delegation.age_seconds` as it liked. The actor now changes only with a new hop, and
only if the `subject_id` of the first new hop is the actor before, if there was one.
The age never falls.

The same goes for the `delegation_update` of a delegator. It must hold the request's
whole chain plus the new hops, or PPE drops it and logs a warning. A delegator needs
`read_delegation` to see that chain.

### A plugin's constraint on the backends only narrows

What a plugin with `write_candidate_constraint` wrote replaced the constraint that was
there, and so did `restrict` with what a plugin had written. Both now narrow it. If a
`custom` value contradicts the one already there, a `restrict` denies with
`policy.restrict_conflict`, and a plugin's value leaves a constraint that no backend
meets.

### A reload does not keep data or labels from the last document

A document without `attribute_files` kept the `data.*` tree of the one before it, and
a document without `global.session_store` kept its session store. The tree is now
dropped, and sessions go back to the store of the host, without the labels that the
other store holds. A tree that the host supplied stays.

### `contains` denies when it cannot search the value

`args.tags contains "secret": deny` did not fire for `["secret", {}]`, because a
list that holds an object or another list was treated as a list without a match.
In `args`, `result` and fetched `metadata`, such a condition now has no answer, and
the phase denies unless another part of the condition settles it. The same goes for
an object and for `null`, and in `metadata` for a list that holds something other
than strings. Token claims, `custom` and `data` behave as before: such a value
counts as absent there. If callers send `null` for an optional list, a rule that
uses `contains` on it now denies them. They can leave the field out instead.

### `in` and `not in` deny when they cannot search the list

`subject.id in args.names: deny` did not fire for `["alice", {}]`, and
`require(subject.id not in args.names)` let it through. Both now deny, for the same
values and in the same places as `contains` above.

### `in` and `not in` find numbers and Booleans

`args.id in data.blocked: deny` did not fire for the number `5`, even with `5` on
the list, so a caller could send `5` where `"5"` was denied. `in` and `not in` now
compare a number or a Boolean as text, as `contains` does. A value that cannot be
compared, such as a list, an object, `null` or a fraction, has no answer, and the
phase denies unless another part of the condition settles it.

Rules that allow by list change as well: `require(args.id in data.allowed)` denied
every number, and now lets a number through if it is on the list.

### `contains` finds numbers and Booleans

`args.ids contains 5: deny` loaded, but never fired, not even for `[5]`: only
`contains "5"` found the number. `contains` now looks for a number or a Boolean as
text, as `in` does. Rules that name one start to take effect, so check that they say
what you mean. A policy with a fraction, as in `contains 5.5`, no longer loads. It never
fired. Write `contains "5.5"`.

### `5.0` in a list counts as `5`

`args.ids contains "5": deny` did not fire for `[5.0]`, so a caller could hide a
number by the way it was written. PPE now keeps a whole number in a list without its
decimal part. A rule that looks for `"5.0"` no longer finds the number `5.0`, so look
for `"5"`. OPA, CEL and Cedar policies see the change too where they read such a list
as strings, for example in token claims and `data`.

### A list with a number that may be rounded cannot be searched

`args.ids contains "9007199254740993": deny` did not fire for
`[9007199254740993.0]`, because a number with a decimal point or an exponent is
rounded from 2^53 on. In `args` and `result`, `contains`, `in` and `not in` now have
no answer for a list that holds such a number, and the phase denies unless another
part of the condition settles it. What OPA, CEL and Cedar policies see is unchanged.
Send a large number without a decimal point, or as a string.

### `==` and `!=` deny when a large number may be rounded

`args.id == 9007199254740993: deny` did not fire for `9007199254740993.0`, which is
rounded to `9007199254740992`. From 2^53 on, `==` and `!=` now have no answer when
one of the numbers has a decimal point or an exponent and the two may be the same but
for rounding. The phase denies unless another part of the condition settles it.
Write large numbers without a decimal point, in policies too.

### A dotted field name beneath a list of objects is refused

`require(args.o.id == "ok")` let `{"o": [{"id": "bad"}], "o.id": "ok"}` through: PPE
read the field named `o.id`, and a tool reads the one in the list. Such a call is now
denied with `args.ambiguous_key`, and such a response with `result.ambiguous_key`, as
already happened when `o` was an object.

### A payload with very long attribute keys is refused

The keys of `args` may take 16 MiB together, and so may those of `result`. A call over
the limit is denied with `args.keys_too_long`, and a response with
`result.keys_too_long`. Only a payload with many fields deep inside objects with long
names gets there. The limit covers `args` and `result` only, not `data`, token claims,
`custom`, fetched metadata, MCP annotations or framework metadata.

### A value that cannot be looked up between `[` and `]` denies

`data.accounts[args.id].blocked: deny` did not fire for `[5]`, `{"v": 5}` or `null`,
even with account `5` blocked, because the whole path counted as absent. It also did
not fire for `-0` with account `0` blocked, and a large number with a decimal point,
such as `9007199254740993.0`, read the entry of the number it was rounded to. `-0`
now counts as `0`. The other values have no answer, and the phase denies unless
another part of the condition settles it. A value that was not sent still makes the
path absent. If callers send `null` for an optional value, they can leave the field
out instead.

### A looked-up value with a dot reads only the entry of that name

`require(data.accounts[args.id].open)` let the value `5.kid` through when the entry
`"5"` held an object `kid` with `open: true`. Such a value now reads only an entry whose
name is `5.kid`. Names with a dot, such as `acme.com`, work as before, unless the
tree has two values whose whole path is written the same way, such as `open` in
`acme.com` and `open` in `com` inside `acme`. Then the phase denies unless another part
of the condition settles it. If you relied on one value
to reach into a nested entry, put the nested entries under a name of their own and look
up each level, as in `data.accounts[args.id].members[args.member].open`.

A value that is only a part of a name no longer reads it either. If the tree holds
`"accounts.acme": {open: true}`, then `data.accounts[args.id].open` denies for `acme`.
Write such an entry as `accounts: {acme: {open: true}}`.

### A path on its own denies when its value is not a Boolean

`args.dry_run_off: deny` did not fire for `"true"` or `1`, and
`require(!args.dry_run_off)` let them through. A value that is neither a Boolean nor
absent now has no answer, and the phase denies unless another part of the condition
settles it. In an `authentication:` condition it is an error. `require(args.flag)`
decides as before, and so does an object in a token claim, which counts as absent.

Check rules such as `args.email: deny` that are meant to test whether a value was
sent. They never fired for text and now always do. Write `exists(args.email)`
instead. If callers send `null` for an optional Boolean, they can leave the field out.

### A header sent under two spellings denies a rule that reads it

When a request sent both `X-Env: prod` and `x-env: dev`, a rule such as
`http.request_headers['x-env'] == "prod": deny` read one of the two at random. Such a
rule now has no answer, and the phase denies unless another part of the condition
settles it. The same goes for response headers, and for `http.authorization.*` when
the request sends two `Authorization` headers, where the keys were absent.

A step that asks a decision point, such as OPA, CEL or Cedar, now denies such a
request with the code `pdp.ambiguous_attribute`, even if its policy reads no header,
because PPE does not know what it reads. A `when:` condition for a decision point
denies too. Before, the policy saw one of the two values at random.

A rate limit that counts by such a header denies with `ratelimit.missing_attribute`.
If `X-Policy-Elicitation-Id` comes under two spellings, a step that needs an approval
denies with `elicitation.invalid`.

A host that merges headers whose names differ only in case, as HTTP allows, is not
affected.

### A `do:` without `when:` fails the load

A step such as `- do: [deny]` loaded as a rule on an attribute named `do`. No request
has one, so its steps never ran and nothing said so. The same goes for `when:` with a
list and no `do:`. Such a policy no longer loads. Add the missing `when:`, or list the
steps directly. Check first whether you want them, since they start to run.

### A field rule on text changes every text part

A rule such as `"**": redact` reads the text parts of a message as one string, but
only the first part took the new text, and the others kept theirs. Now the first
text part holds the new text and the other text parts are removed. `Thinking` parts
are not text parts: the rules neither read nor rewrite them.

### The rules of a block run in order

The rules of an `args:` or `result:` block ran in a random order, which could differ
between two loads of one configuration. They now run in the order that they are written,
those of outer layers such as `global` first. The order matters if a plugin in one rule
changes what another rule reads. Put the rules that hide or check a field after the
plugins that can write it. If the plugin is in a rule of a route and the other rule in
`global`, name the field again in the route, after the plugin.

### `omit` on a whole text or number denies

`"**": "redact | omit"` did nothing when the arguments or the result were a single
text, number or Boolean instead of an object, so the value went on unchanged. Such a
request now denies. Use `"**": redact`. An object or a list is emptied, as before.

### `omit` on all fields of a resource or prompt result is refused

On a `resource:` route, and in the `result:` block of a `prompt:` route,
`"**": "redact | omit"` kept the read-only fields, such as `uri` and `prompt_name`,
and nothing said so. Such a rule now fails the load. Name the fields to omit instead,
such as `content: omit`. A `global` rule or a group's rule must also be valid on the
resource and prompt routes that inherit it.

### A field edit stays with the tool call or result that the rule read

If a plugin put another tool call or result in front of the one that a field rule
read, the edit went to the new part. PPE now finds the part again by its
`tool_call_id` and name. If a plugin edited the message and that part is gone, or
another one has the same ID and name, the request is denied. The code is
`policy.envelope_replaced`, or the rule's own code if a plugin stage of the rule made
the edit. A plugin that renames the tool counts as removing the part. The same goes
for a rule that read the text of a message, if a plugin edit leaves no text part.

### A plugin may not change what a request names

A route and its policy are chosen for the tool, prompt or resource that the host
names. If a plugin that may change the message gave the tool call another name,
the request went on to that tool, unless a field rule read the call. PPE now
compares the message after the plugins with the one it was given, under both
dispatch modes and for a plugin in mode `transform` too. It denies with
`policy.envelope_replaced` if the part the request is about is gone, is of
another kind, has another ID, name or URI, namespace or server, or has a copy
that makes it ambiguous. That part is the first tool call, prompt request or
resource reference before the call, and the first tool result, prompt result or
resource after it. Plugins may still change arguments and content, put the parts
in another order and add parts. A plugin cannot send a call to another tool: the
host names the tool, and the route follows. The hooks of a model, whose messages
may hold several calls, are not checked.

If the message had only a prompt request on the hook of a tool, a plugin may put
a tool call in its place or next to it, and the reverse on the hook of a prompt.
The new part must have the ID and the name of the one that stood in, and the
namespace of the tool call must be the server of the prompt request. Both may be
unset. Otherwise the request is denied, and so is a field rule that would read
the new part.

### A plugin does not bring back what its rule has hidden

In a rule such as `redact | run(scanner)`, the plugin reads the field from the
message, which does not have the edits of the policy. If it changed the field, its
version replaced `[REDACTED]`, often with most of the original text. PPE now applies the
`mask`, `redact`, `hash` and `pii.redact` stages before the plugin to the new value as
well. A value that `mask` cannot take, such as a number, denies. If the plugin is meant
to choose the final value, such as a token in the place of a card number, take those
stages out.

What earlier rules hid or omitted stays that way too. With `user.ssn: redact` and then
`user: run(scanner)`, the plugin's version of `user` still holds the original
`user.ssn`, so PPE redacts it again. If an earlier `mask` cannot take the plugin's
value, the value becomes `[REDACTED]`.

### A field rule reads what plugins left

A field rule read the message as PPE received it, apart from what a plugin of the same
rule wrote to the field it ran for, and its result replaced the plugin's. So
`run(trim) | run(remove)` wrote the trimmed value back after the second plugin had
removed the field, and `mask(4) | run(tokenize)` on a list masked the original of every
item but the first if the plugin replaced them all at once.

A field rule now starts from the fields as plugins left them, with what earlier rules
hid still hidden, and the message leaves in the same state. This also holds for a plugin
step after the last rule: `args.id | mask(4)` and then `run(remove)` leaves no `id`, and
if the plugin writes a new `id` instead, that one is masked.

- A check such as `enum` that stands after a plugin sees the plugin's value and can deny
  it. In a list, the checks after the last plugin of a rule look at an item again if the
  plugin changed it while it ran for another one.
- If a plugin in a later rule or step changes a field that a rule has checked, the new
  value must pass the checks of that rule again, and the request denies with the code
  and reason of the rule. Those are the checks after the last plugin of the rule, or all
  of them if it runs none: in `str | run(tokenizer)`, `str` is for what the plugin
  reads. A check sees the value as the rules before it left it, so after
  `code: mask(2)` it sees the masked value, but not what a later rule hid. Before, the
  plugin's value left unchecked, and with a `run(plugin) | enum(...)` rule, the value
  that the rule had accepted replaced it.
- As for a hidden value, the request denies if a plugin changes the lists or objects
  around a value that a rule checked, for example by adding an item to the list, or if
  PPE can no longer tell which part of the message the rule read.
- If a plugin sets a field to `null` or a number, a later `mask`, `str` or `len` on it
  denies. If an earlier rule had hidden the field, PPE redacts a number first, so they
  see `[REDACTED]`.
- A `content` that a plugin clears in a resource or prompt result counts as `null`, and
  `redact` or `hash` fills it again.
- A field rule after a plugin denies if PPE can no longer tell which tool call, result or
  other part it means, for example because two calls share an ID and a name.
- A field that a plugin adds where the rule had found none is not hidden or checked.
  Put the rule after the plugin.
- If a plugin adds a tool call, result, resource or prompt to a message that had none,
  the rules after it read that part, as if it had come with the message. Before, they
  went on reading the text of the message, and the new part left unchecked. The same goes
  for a tool call added next to a prompt request on a `tool:` route, and the reverse on a
  `prompt:` route, if it has the ID and name of the prompt request, and its namespace is
  the prompt's server. If it names another, the next rule denies. The plugin can also
  remove the text or the other part.
- Those rules no longer read the text or the other part, which then leaves as it is. So
  `"**": redact`, which redacted the text, now denies, as it does for any message with
  such a part. Name a field instead, such as `"**.id": redact`.
- If a rule had already checked, changed or hidden a value in the text or the other part
  when the plugin added the new one, the next rule denies. This includes a rule that runs
  the plugin as one of its stages. If the plugin put the new part in the place of the old
  one, the request denies even without a next rule. Put the plugin before the field
  rules.
- A rule that omits every field with `"**"` also omits what a plugin adds later. If the
  value was empty when the rule ran, a text or number that a plugin writes there becomes
  `[REDACTED]`. As with other hidden fields, the request denies if a plugin then removes
  the part or changes its ID or name, or if another part has the same ones. It can also
  deny if plugins write the value more than once.
- After a rule omits an item of a list, a later rule that runs a plugin on the items of
  that list denies. Name the whole list in that rule, or run the plugin first.
- PPE finds the items of a list by their position. If a plugin changes the order of a
  list and keeps its length, a value that an earlier rule had hidden can leave in plain
  text at its new position. Put the rules that hide list items after such a plugin.

Conditions still read the request as it came.

### A denial by `enum` or a range does not show the value

The reason of such a denial held the value that was refused, such as
``value `x` not in enum ["a"]``. It now says `value not in enum ["a"]`, and
`value outside [...]` for a range. A comparison that PPE cannot answer now denies with
`comparison on ... failed`, where it said `order comparison on ... failed`. Change log
filters that match the old text.

### A plugin that cannot authenticate fails the load

Every plugin in an `authentication:` list must serve `identity.resolve`. PPE
skipped one that did not, so a route with no other resolver let every request
through. Such a configuration no longer loads. Requests are denied with
`auth.resolver_unavailable` if a host unregisters a plugin that they need.

PPE also skipped a listed plugin with `mode: disabled`, or one that an error had
turned off under `on_error: disable`. Requests that need such a plugin are now denied
in the same way. To stop using a plugin, take it out of the list.

Since an entry without a condition is needed by every request, a list such as
`authentication: [api-key, corp-jwt]` would then deny every request once
`api-key` was off. So a plugin in an `authentication:` list may not use
`on_error: disable`, and an entry without a condition may not have
`mode: disabled`; such a configuration does not load. Use `on_error: fail`, and
put a resolver you keep disabled in a `when:` step or a `first_applicable:`
branch, where it denies only the requests that choose it.

### A plugin that a host registers again must still be able to refuse

A host can unregister a plugin and register it again with another mode or `on_error:`
than the configuration declares. With `mode: audit` or `on_error: ignore`, for example, a
refusal had no effect and requests went on. PPE now denies the requests that need such
a plugin until it is registered as declared:

| Where the plugin is used | It must have | Denial |
| --- | --- | --- |
| `authentication:` | the declared settings | `auth.resolver_unavailable` |
| `rate_limits:` | the declared settings | `ratelimit.unavailable` |
| `run(...)`, `fetch(...)` and a plugin in a field rule | the declared settings | the denial of the step or rule |
| `revocation:` | `mode: sequential`, `on_error: fail` | `auth.revocation_unavailable` |
| `credential_bind:`, unless declared to only watch | `mode: concurrent`, `on_error: fail` | `credential.bind_unavailable` |

`mode: sequential` is always accepted in place of the declared mode, except for
`credential_bind:`. If a route sets its own `on_error:` for a plugin that its policy
runs, that setting counts instead. A plugin declared with a mode or `on_error:` that
cannot stop a request does not have to. One declared with `on_error: ignore` cannot be
registered again with `disable`, since one error would then end its refusals.

If a plugin is unregistered, `rate_limits:`, `revocation:` and `credential_bind:` steps
with their own `config:` stay unavailable until a configuration is loaded, also when the
plugin is registered again.

### A rate limiter that is turned off denies

A limiter can be turned off by the host, or by an error if it has `on_error: disable`.
PPE skipped such a limiter, so requests went on without a limit. They are now denied
with `ratelimit.unavailable` until the configuration is reloaded or, for a step without
its own `config:`, the limiter is registered again. This concerns limiters
of your own, because the one that comes with PPE needs `on_error: fail`. If requests
should go on while a limiter fails, use `on_error: ignore`. To turn one off on purpose,
take it out of `rate_limits:` or declare it with `mode: disabled`.

### A step whose plugin the host turns off denies

If a host turned off a plugin while PPE ran, a step such as `run(gate)` was skipped and
the request went on. The step now denies if the plugin has `on_error: fail` and mode
`sequential` or `concurrent`. The same goes for a plugin in a field rule. With `on_error:
disable` or `ignore`, the request still goes on. A route with its own `plugins:`
settings for the plugin runs its own copy. As before, that copy stays on and can
refuse. To stop using a plugin, take its steps out of the policy. To turn it on again,
register it again or reload the configuration.

### An approval plugin whose answer is dropped fails the load

A policy step such as `require_approval` could name a plugin with
`mode: concurrent`, `audit` or `fire_and_forget`. Those modes drop the plugin's
answer, so with `on_error: continue` a request went on as soon as the approver was
asked. With `mode: transform`, that happened when the plugin reported an error while
it was asked, such as lost approval state. Such a configuration no longer loads. If
only a tool, prompt, resource or model default that no route uses names the plugin,
it can load, but the calls that the default is for are denied. If an application
registers such a plugin after the load, the calls that need its approval are denied
with `elicitation.invalid`. Use `mode: sequential`, the default.

An approval plugin with `on_error: disable` that fails once is off until the next
reload. The calls that need its approval are now denied with `elicitation.invalid`.
They used to go on if the step had `on_error: continue`. The same goes for a route
whose own copy of the plugin cannot start, and for a plugin that is not registered. To
let such calls go on, register the plugin with `mode: disabled`.

### An HTTP directory's `expires_at` ends an API key

PPE now reads the `expires_at` field of an HTTP directory's answer. A key is denied with
`auth.key_expired` once that time has passed. If the field is present but not an RFC 3339
time, such as `null` or a number, every key is denied with `auth.directory_unavailable`.
If your directory names the field differently, set `expires_at_field`. If it checks the
expiry itself, set `expiry: directory`, and PPE does not read the field. Otherwise PPE
takes the field out of the answer, so a `record_map` or a rule that uses it as a claim
finds nothing.

### A plugin in a `global` `parallel:` block may not change the request

Each branch of `parallel:` works on a copy, so a header or label that a plugin changed
there was dropped. A route already refused to load with such a plugin, and `global` now
does too. Give the plugin mode `audit`, `concurrent` or `fire_and_forget`, or use
`sequential:`.

---

## Validate the migration

Load the rewritten config through your own host binary, the one that registers
your plugin factories and the APL visitor. The load names every fault it can
find, so read all of it rather than fixing the first line and re-running.

`PolicyEngine::load_config_yaml` is the entry point that checks what this guide
changed. It is the only one that walks the registered visitors, and the visitor
walk is where APL bodies compile, where a policy key with no visitor to claim it
is rejected, and where the reachability report comes from. The typed
`parse_config` / `load_config` pair checks the document's shape but runs no
visitor, so it accepts a policy body this release does not.

No separate tool can replace the host validation: plugin kinds resolve against
the factories it registered, so only the process that has them can check a
configuration naming your plugins.

`cargo run --example plugin_demo` is not that check. It loads its own bundled
`plugin_demo.yaml`, takes no path argument, and registers only its four demo
factories. Read it as a shape reference, not a validator.

A configuration that loads clean under this release has no inert keys in it. If
the load warns rather than fails, the warning is about coverage you may have
narrowed on purpose, and `dispatch: hooks` is the escape for wanting the previous
behavior wholesale.

For what the language accepts after all of this, rather than what changed,
`docs/content/apl/apl-grammar.md` is normative.

## Worked example: demo configurations

The three policies in praxis-demos (`demos/policy-engine/policy.yaml`,
`policy-cel.yaml`, `policy-opa.yaml`) were read against the finished language. What
each needs, measured rather than estimated:

| Change | Count |
|---|---|
| `plugin_settings:` / `routing_enabled: true` to `engine_settings:` | 3, one per file |
| Flat `pre_invocation:` on a route, to nest under `authorization:` | 12, four per file |
| Stale comments claiming the engine accepts both a wrapped and a flat form | 2, in `policy-cel.yaml` and `policy-opa.yaml` |

Nothing else. None of the three uses `apl:`, a removed legacy key, a `plugins:`
activation list, `plugin(name)`, a `when:` route key, a backslash in policy
text, or
a `regex(...)` / `enum(...)` stage, so the rest of this guide does not apply to
them.

`dispatch:` needs no value written. All three declare `routes:`, so the new default
is already the mode they were asking for; only the block's name changes.

The two stale comments demonstrate the failure mode this release removes. They
say APL terms may sit
either on the section or inside an `apl:` wrapper and point at `policy.yaml` for
"the wrapped style" — but `policy.yaml` does not use a wrapper either, and no
document can now, so the note describes a choice that no longer exists and
points at
an example that never demonstrated it.

## Next

- [Plugins and Pipeline](../concepts/pipeline.md): extend APL with host plugins.
- [Common Message Format](../concepts/cmf.md): inspect the protocol-agnostic message
  envelope evaluated by APL.
