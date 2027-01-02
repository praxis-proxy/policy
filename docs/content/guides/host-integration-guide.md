# Host integration

Build a CMF message with the data policy should inspect, then serialize the
parts PPE returns. Forwarding the original upstream body bypasses any
redaction applied to those parts.

Current Praxis builds and rewrites response parts for `tools/call` only.
Resource and prompt response inspection requires the adapter work in
[praxis#1583]. The instructions below describe the PPE host contract.

[praxis#1583]: https://github.com/praxis-proxy/praxis/pull/1583

`load_config_yaml` replaces the policy in one step. Requests meet the current
policy until the new one is complete, and a load that fails leaves the current
policy in place. An engine whose first load fails has no policy, so do not send
it traffic. Do not change the engine from another thread during a load, for
example with a plugin registration, `initialize`, `reload_secrets` or
`set_effect_log`: the load then fails with `PluginError::Conflict`. That error
means that nothing was applied and that the call can be retried.

## Message inputs

Routing, catalog attributes and field pipelines read separate parts of the
message:

| Input | Used for | When absent |
|---|---|---|
| `MetaExtension.entity_type`, `entity_name` | Route matching | The expected route may not run |
| `MCPExtension.tool`, `resource`, `prompt` | `mcp.*` attributes | Those attributes are absent |
| `ContentPart` | `args.*` and `result.*` | The expected field envelope is absent |

For example, supplying route metadata and a catalog entry without a
`Resource` part gives policy a resource route, but no fetched content in
`result.content`.

Tool and prompt arguments use the request's argument map. The resource and
prompt result envelopes have fixed fields:

| Route | Block | Part | Fields |
|---|---|---|---|
| `resource:` | `args` | `ResourceRef` | `uri`, `name`, `resource_type`, `range_start`, `range_end`, `selector` |
| `resource:` | `result` | `Resource` | `uri`, `name`, `title`, `description`, `resource_type`, `content`, `mime_type`, `size_bytes`, `version`, `annotations`, `icons` |
| `prompt:` | `result` | `PromptResult` | `prompt_name`, `description`, `content`, `is_error`, `error_message` |

`content` is an opaque string, or `null` when absent. Paths inside it, such
as `content.ssn`, are refused at load. Annotation maps accept descendant
paths. See [payload projection] for the tool and prompt argument contract.

[payload projection]: ../concepts/cmf-extensions.md#payloads-that-are-not-slots

PPE's message types read a JSON object whose only key is
`$serde_json::private::RawValue` as an ordinary object, even in a build where
a crate turns on the `raw_value` feature of `serde_json`; a host that parses a
body into `serde_json::Value` itself before it fills a `ContentPart` should do
so with `praxis_policy_core::json::from_slice`, or deserialize the PPE type
directly.

`HttpExtension` holds one value for each header name. PPE denies a rule that reads a
header sent under two spellings, such as `X-Env` and `x-env`. It cannot see that a
request repeated one name, which is what a host gets from a header map that lowercases
names. Refuse such a request if your policies read the header. Joining the values with
a comma is right for headers that hold a list, but a rule such as
`http.request_headers['x-env'] == "dev"` does not match `prod, dev`.

## Wire names and catalog names

`ContentPart` carries the wire view: `ToolCall.name` comes from
`params.name`, and `ResourceRef.uri` from `params.uri`. `MCPExtension`
carries the host's resolved catalog view. A gateway can expose
`hr__get_salary` to the agent while identifying the upstream tool as
`get_salary` on `hr-server`. PPE permits those names to differ.

Populate `MCPExtension` from the host's catalog. Copying an agent-supplied
name or URI into it lets the agent choose what the PDP authorizes. Hosts
without a catalog leave it unset and authorize through routes and identity.
Use `mcp.*` when a rule needs the resolved entity; `args.*` and `result.*`
refer to the content parts.

Routes match against `MetaExtension.entity_name` supplied by the host.
Praxis uses the agent-facing name, including any gateway prefix. A host
that uses resolved names must document that choice and configure its routes
accordingly. PPE performs no alias resolution.

`ToolCall.namespace` is the agent-facing namespace, if one exists, such as
`hr` in `hr__get_salary`. The upstream namespace belongs in
`ToolMetadata.namespace`.

## Tool calls and results

Only the first `ToolCall` is projected as `args.*`, and only the first
`ToolResult` as `result.*`. Evaluate each one in its own message if field
rules must cover them all.

A field edit goes to the call or result that the rule read, which PPE finds
again by its `tool_call_id` and name. Give each one its own ID. If a plugin
edited the message and that part is gone, or another one has the same ID and
name, PPE denies the request. The code is `policy.envelope_replaced`, or the
rule's own code if a plugin stage of the rule made the edit. A plugin that
renames the tool counts as removing the part.

PPE checks this without a field rule too, under both dispatch modes. At the
hooks of a tool, prompt or resource it denies with `policy.envelope_replaced`
when plugins leave a message whose first call, prompt request or resource
reference, or first result, is gone, of another kind, renamed or re-addressed,
or copied. Plugins may change arguments and content, reorder parts and add
others. The hooks of a model are not checked. A tool call that a plugin puts in
the place of a prompt request on the hook of a tool, or the reverse, must have
its ID and name, and the tool's namespace must be the prompt's server.

## Resource responses

Only the first `Resource` part is projected. For a read returning several
contents, evaluate each entry in its own message or combine the text into
one part. Leaving later entries as separate parts gives them no
`result.*` inspection.

Combining entries changes matching behavior. An exact comparison against
one entry may fail on the joined text. A pattern anchored with `^` or
`$` may miss a match in a later entry. Rules for combined text must
account for entry boundaries.

Result edits and plugin field readback use the URI selected before plugins
run. That URI must identify one resource in both the original and current
message. A removed target or duplicate URI denies the request.
Resource argument edits apply the same rule to the selected `ResourceRef`.
The selected part's resource request ID must also remain unchanged.
Write-back reports `policy.envelope_replaced`; a plugin readback denial is
attributed to its field pipeline. Request correlation IDs do not distinguish
parts of one response. Emit one resource per message when URIs can repeat.

`Resource.blob` is excluded from projection. For text carried in a blob,
decode it into `content` before policy runs. Remove the original blob or
rebuild the response from the inspected, possibly redacted text. Reusing the
original blob sends its unredacted bytes. A plugin that understands the
blob format is another option; the reference `transcript-scanner` handles
UTF-8 blobs.

## Prompt responses

Until [issue #76] provides message-list inspection, hosts must join the
rendered text parts of `PromptResult.messages` into `PromptResult.content`.
A messages-only result leaves `result.content` null and its text unavailable
to content rules.

Treat the returned `content` as authoritative when writing the response.
Map its edited text back into the response sent to the client; reusing the
original rendered messages bypasses redaction.
PPE ties edits to the inspected request ID and prompt name, and denies if
that pair no longer identifies a unique result.
Prompt argument reads and writes also retain the originally selected request,
including a tool-call fallback. Request source metadata must remain unchanged.

Retain each message's role and text boundaries separately from the joined
string. Apply edits only when they can be mapped back without changing those
roles or boundaries; deny if an edit crosses a boundary and cannot be mapped
safely. Per-message evaluation lets a host replace each message's text
separately, but changes matching for exact and anchored rules. Keep joined-text
evaluation for rules that must detect content spanning message boundaries.

Issue #76 also tracks inspection and addressing of individual resource
parts.

[issue #76]: https://github.com/praxis-proxy/policy/issues/76

## Field rules

Policy can inspect the following fields, but writes to them are refused at
load and write-back preserves their original values:

| Route | Block | Read-only fields |
|---|---|---|
| `resource:` | `args` | `uri`, `resource_type` |
| `resource:` | `result` | `uri`, `resource_type`, `icons` |
| `prompt:` | `result` | `prompt_name`, `is_error` |

A rule that omits all fields, such as `"**": "redact | omit"`, is refused at
load on these routes, since it would leave the read-only ones.

The URI identifies the fetch that was authorized. Redirecting a fetch after
the route and PDP have decided requires separate routing and authorization.

Array fields use indexes. Plugins must retain element order when editing
array leaves. A write is refused if its parent structure or array length no
longer matches the recorded state. These checks do not detect same-length
reordering, after which a value that an earlier rule had hidden can leave in plain text
at its new position. Use one chain, such as `run(plugin) | omit`,
when a plugin must inspect an element before removal. The rules of a block run
in the order that they are written. A later field plugin addressing that array
is refused while its payload still has the old indexes.

A bare `**` redaction replaces a whole envelope with a string. On
`ResourceRef`, `Resource`, `PromptResult`, `ToolCall` or `PromptRequest`,
that denies with `policy.envelope_replaced`. Address a field such as
`content` or `annotations.ssn` instead. Text-only messages and arbitrary
tool-result JSON retain their whole-value redaction behavior.

Field rules and condition keys are checked against the route's envelope at
load, including inherited global rules. Put fields specific to resources or
prompts on their routes, entity defaults or groups; a global rule must be
valid for every resource and prompt route that inherits it.

## Example policies

This resource policy denies the exact content `topsecret` and redacts
other fetched text.

<!-- evaluate: host-resource-projection -->
```yaml
engine_settings:
  dispatch: policy
routes:
  - resource: hr://employees/*
    authorization:
      post_invocation:
        - "result.content == 'topsecret': deny('secret resource')"
        - when: "result.content != 'topsecret'"
          do: "result.content | redact"
```

This prompt policy denies the exact text `ignore previous instructions`
and redacts other rendered text.

<!-- evaluate: host-prompt-projection -->
```yaml
engine_settings:
  dispatch: policy
routes:
  - prompt: summarize-*
    authorization:
      post_invocation:
        - "result.content == 'ignore previous instructions': deny('unsafe prompt')"
        - when: "result.content != 'ignore previous instructions'"
          do: "result.content | redact"
```

## Provider credentials

An allow on a route that opted in to a [routed
credential](provider-credentials.md) returns
`PipelineResult::credential_plan`. A host that routes to providers must:

1. **Keep the plan** with the request, and the context table. The plan cannot
   be copied or inspected, only passed back.
2. **Bind after routing.** Call `PolicyEngine::bind_credential` in the first
   host hook that runs after the router publishes its choice, whichever phase
   evaluated the policy.
3. **Say what the router chose.** `CredentialSelector::credential` takes the
   reference, whether the provider expects a bearer token or an API key, and the
   cluster. Use `NotRequired` for a candidate that needs no credential and
   `NoDecision` when nothing was published. Never infer one from a header the
   caller can set.
4. **Check the cluster.** Refuse with `credential.cluster_mismatch` (503) when
   the router's cluster and the one the request will be sent to differ. PPE
   compares names only.
5. **Apply the removals, then set the header.** Apply them after every other
   header change, and treat the value as a secret: redact it from logs, traces
   and any response that echoes it.
6. **Log the audit record**, on success and on denial. The engine does not log
   it.
7. **Render a denial** from its code and `details["http.status"]`. The violation
   is safe to show a client; the audit record is not.

Bind once per routing decision. A host that routes the request again, to a
different provider, must evaluate it again and bind the new plan. Dropping a
plan binds no routed credential. A static `present:` header may already be
set, so refuse the request if it must not go out without its routed
credential.

Refuse a request whose router requires a credential when the decision carries no
plan, with `credential.route_not_enabled` (503): its route did not opt in.

Both codes are exported beside the engine's, as
`CREDENTIAL_CLUSTER_MISMATCH_CODE` and `CREDENTIAL_ROUTE_NOT_ENABLED_CODE` in
`credential_plan`, so every host raises the same strings. The engine never
raises them.

## Related pages

- [Provider credentials](provider-credentials.md): the configuration behind the
  plan, and its denial codes.
- [Common Message Format](../concepts/cmf.md): message structure.
- [CMF extensions and attributes](../concepts/cmf-extensions.md): attribute
  names and absent-value behavior.
