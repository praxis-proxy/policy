# Plugins and the Execution Pipeline

APL defines policy. The execution pipeline runs its effects. Write pipeline code
only to add an effect through a plugin or inspect effect ordering and execution.

## Hooks

A hook is a named interception point. The host invokes a hook at an
operation boundary (before a tool call, after an LLM completion, around a prompt
or resource fetch), and the plugin manager runs the plugins registered there.
Hooks are where routes attach: a route's `authorization.pre_invocation`
phase runs at the pre-invocation hook, its `result` phase at the
post-invocation hook.

When an effect says `run(pii-scan)` or `delegate(workday-oauth)`, it is
naming a plugin registered on the relevant hook. The effect is the
policy-level intent; the plugin is the code that runs.

The hook names a plugin declares in `hooks:` come from a fixed table:

| Family | Hooks |
|---|---|
| CMF | `cmf.tool_pre_invoke`, `cmf.tool_post_invoke`, `cmf.llm_input`, `cmf.llm_output`, `cmf.prompt_pre_invoke`, `cmf.prompt_post_invoke`, `cmf.resource_pre_fetch`, `cmf.resource_post_fetch` |
| HTTP | `http.request`, `http.response` |
| Identity | `identity.resolve` |
| Rate limit | `ratelimit.pre_identity`, `ratelimit.post_identity`, `ratelimit.llm_input`, `ratelimit.llm_output` |
| Delegation | `token.delegate` |
| Elicitation | `elicit` |
| Metadata | `metadata.fetch` |

`metadata.fetch` is an unphased PPE policy operation. The caller resolves one
configured source with `PolicyEngine::find_plugin_entries(name)`, selects its
`metadata.fetch` handler, and dispatches it with
`PolicyEngine::invoke_entries::<MetadataFetchHook>()`. Generic hook dispatch
retains its ordinary routing behavior; the payload does not select a source.
The source receives the ordinary capability-filtered extension view and returns
an acquired-facts record; framework code owns validation, provenance stamping,
and installation of that record under the caller-resolved instance name.
Run metadata sources in `sequential` mode: other modes can allow the operation
while discarding the modified payload, and the APL loader rejects them. The
caller must reject a missing source or missing `metadata.fetch` handler before
dispatch; `invoke_entries` itself allows an empty entry list.

A host-provided metadata source can be configured in hook dispatch mode:

```yaml
engine_settings:
  dispatch: hooks
plugins:
  - name: account
    kind: metadata/source
    hooks: [metadata.fetch]
    mode: sequential
```

The host registers the `metadata/source` factory, then explicitly selects the
`account` instance. `MetadataFetchRequest::new()` starts with no facts and no
source selector. The handler returns its facts through
`PluginResult::modify_payload`; it cannot install metadata directly.

`http.response` is the return half of the generic HTTP path, installed
when a global `result:` or `post_invocation:` block exists. Response
bodies are not modeled; the hook covers response headers and extensions,
and the host fires it explicitly. Before doing so, review global post
steps: previously inert HTTP steps become active, and `result.*` is
absent for a request carrying no entity.

The four rate-limit hooks carry no phase. `ratelimit.pre_identity` and
`ratelimit.post_identity` carry no entity, like `identity.resolve`.
`ratelimit.llm_input` and `ratelimit.llm_output` carry the LLM entity and run
only on `llm:` routes. The host calls each once per applicable request:
`ratelimit.pre_identity` before the first `identity.resolve`,
`ratelimit.post_identity` after the last, `ratelimit.llm_input` after
`cmf.llm_input` returns allow before the upstream call, and
`ratelimit.llm_output` after the model responded if the response phase ran.
Under `dispatch: policy` they run the plugins a route's `rate_limits:` list
names, not `run(name)` steps, and each plugin runs at each hook it declares
(a token limiter runs at both LLM hooks). See [Configuration](../reference/configuration.md#rate-limits),
[Rate Limiting](../guides/rate-limiting.md), and
[HTTP Routing](../guides/http-routing.md#rate-limit-hooks).

A host may declare hooks of its own with the `define_hooks!` macro,
which emits a hook's name and its routing metadata together so a name
without a metadata row cannot be written. See
`crates/ppe-core/examples/plugin_demo.rs`.

## The plugin manager

`PolicyEngine` owns registration, ordering, capability filtering,
timeouts, and error isolation. A plugin can:

- allow the operation to continue,
- block it with a violation (surfaced as a deny), or
- modify the payload, using copy-on-write isolation so one plugin's changes
  are visible to the next without mutating shared state.

This is the substrate APL effects compile down to. A `deny` is a block, a
`redact` is a modify, and a `run(...)` step is a dispatch.

## Execution modes

A plugin runs in a mode that fixes whether it can block, whether it can
modify, and how it runs relative to others. Modes run in a fixed phase order:

```text
sequential -> transform -> audit -> concurrent -> fire_and_forget
```

| Mode | Execution | Can block? | Can modify? | Use |
|------|-----------|:----------:|:-----------:|-----|
| `sequential` | serial, chained | yes | yes | policy enforcement + transformation |
| `transform` | serial, chained | no | yes | redaction, rewriting |
| `audit` | serial | no | no | logging, metrics |
| `concurrent` | parallel, fail-fast | yes | no | independent gates |
| `fire_and_forget` | background, after all phases | no | no | telemetry, async audit |
| `disabled` | not loaded | — | — | plugin off |

Modes and their ordering apply under `dispatch: hooks`. Under the default
`dispatch: policy` a step names the one plugin to run, so nothing orders
a hook's entries and a per-plugin `priority:` is a load error.

A plugin that can modify may change the arguments and content of a tool call,
prompt or resource, but not which one the message names. If the plugins leave a
message whose call, request or result has another name, URI or ID, is of
another kind, is gone or has a copy, PPE denies it, in `transform` mode too. See
[Tool calls and results](../guides/host-integration-guide.md#tool-calls-and-results).

Error handling is set separately with `on_error` (`fail`, `ignore`, or
`disable`), independent of mode. A `sequential` policy plugin with `on_error:
fail` denies the operation if it errors; an `audit` plugin with `on_error:
ignore` never blocks the request even if logging fails.
A plugin whose result PPE cannot read has failed, and so has one that returns a
payload of another type than the one it was given; that payload is dropped.
A plugin that returns the error `PluginError::Violation` has denied, not failed,
so `on_error` does not apply to it. As with any denial, only a `sequential` or
`concurrent` plugin can block the request with it.
A blocking plugin whose task ends without a result, as when the process shuts
down, denies the operation whatever its own `on_error` says. A `delegate`
step with `on_error: continue` still lets the policy go on, and so does an
elicitation step whose request for approval was lost. If the check of an
approval is lost, the step denies whatever its `on_error` says.
`disable` is a circuit breaker: the first error, timeout or panic turns the
plugin off for every later request, on every route that shares its entry,
until the config is reloaded. A step whose only plugin is off then runs
nothing, so keep enforcing plugins on `fail`. If the host turns off a `sequential` or
`concurrent` plugin with `on_error: fail`, the steps and field rules that run it deny.
A route with its own `plugins:` settings for that plugin runs its own copy, which stays
on.
Requests that need an approval, an identity resolver, a rate limiter, a revocation
checker or a credential binding are denied whenever its plugin is off. Identity resolvers,
`ratelimit/*` limiters and revocation checkers refuse anything but `fail` at
load.

## When to write a plugin

Write a Plugin Factory when APL needs an effect the builtins do not provide: a
custom validator, a PDP resolver, or an internal-service integration. Implement
`PluginFactory` against
[`praxis_policy_core::prelude`](https://docs.rs/praxis-policy-core/latest/praxis_policy_core/prelude/index.html),
which carries the `Plugin`, `PluginFactory`, and `HookHandler` traits, payloads,
results, and CMF types. There is no separate SDK crate.
Declare the plugin's capabilities so it receives only the context it needs (see
[Extensions & Capability-Gating](extensions.md)), register it on a hook, and
reference it from APL by its `kind` or name.

Registration names the `kind:` a policy will write, and takes the factory
boxed:

```rust,ignore
engine.register_factory("validator/my-scan", Box::new(MyScanFactory));
```

An unrecognized `kind` fails the config load, so a factory you forgot to
register is caught at startup rather than at the first request that
needed it.

The bundled plugins and decision points are catalogued in
[Builtins](../reference/builtins.md); their wiring is in
[Configuration](../reference/configuration.md).

## Next

- [Common Message Format](cmf.md): inspect the message envelope passed through
  hooks and policy.
- [Extensions and Capability Gating](extensions.md): control which context each
  plugin may access.
