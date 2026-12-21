# Host integration

Build a CMF message with the data policy should inspect, then serialize the
parts PPE returns. Forwarding the original upstream body bypasses any
redaction applied to those parts.

Current Praxis builds and rewrites response parts for `tools/call` only.
Resource and prompt response inspection requires the adapter work in
[praxis#1583]. The instructions below describe the PPE host contract.

[praxis#1583]: https://github.com/praxis-proxy/praxis/pull/1583

If configuration loading fails, stop using that engine. `load_config_yaml`
does not roll back partial loads. Hosts that must retain the current policy
on failure should build and validate a replacement engine before switching
traffic to it.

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

The URI identifies the fetch that was authorized. Redirecting a fetch after
the route and PDP have decided requires separate routing and authorization.

Array fields use indexes. Plugins must retain element order when editing
array leaves. A write is refused if its parent structure or array length no
longer matches the recorded state. These checks do not detect same-length
reordering. Use one chain, such as `run(plugin) | omit`,
when a plugin must inspect an element before removal. Use ordered `do:` steps
for operations that depend on earlier edits; field maps define no execution
order. A later field plugin addressing that array is refused while its
payload still has the old indexes.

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
   reference, whether the provider expects a bearer token, an API key or a
   SigV4 signature, and the cluster. Use `NotRequired` for a candidate that
   needs no credential and `NoDecision` when nothing was published. Never infer
   one from a header the caller can set.
4. **Check the cluster.** Refuse with `credential.cluster_mismatch` (503) when
   the router's cluster and the one the request will be sent to differ. PPE
   compares names only.
5. **Apply the removals, then the presentation.** Apply them after every other
   header change. `BoundPresentation::Header` is set as given; treat its value
   as a secret and redact it from logs, traces and any response that echoes
   it. `BoundPresentation::Signer` is kept with the request and signs it later
   (see below). Refuse a request whose presentation the host does not handle.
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

### Signing with SigV4

A `sigv4` row binds to a `RequestSigner`. The signature covers the final
method, path, query, signed headers and body, and the time, so the host signs
on its send path rather than at bind:

1. **Sign last.** Call `RequestSigner::sign` after every filter that can change
   the method, path, query, body or a signed header, and set each returned
   header, replacing any value already there. `SignableRequest::from_parts`
   builds the request from the outbound head, signing `content-type` and every
   `x-amz-*` header, and takes the rewritten path when the host keeps it apart
   from the URI.
2. **Sign every attempt.** A retry signs again: the time moves, and a rotated
   key is read from the next attempt on.
3. **Send to the signer's host.** The signer sets `Host` to
   `RequestSigner::host`. Point the cluster's endpoints and TLS SNI there.
4. **Buffer the body.** Every service but S3 needs the body's hash. Pass the
   full body as `SignablePayload::Bytes`; `SignablePayload::Unsigned` is
   refused for any service other than `s3`.
5. **Record a signing failure.** `sign` returns a `credential.signing_failed`
   denial (503) after bind has already recorded `credential.bound`, so the host
   logs it beside the bind audit and does not forward the request.

`credential.signing_failed` is exported as `CREDENTIAL_SIGNING_FAILED_CODE`.
For tests, the `test-util` feature adds `RequestSigner::fixed`, which builds a
signer from literal values without an engine.

## Related pages

- [Provider credentials](provider-credentials.md): the configuration behind the
  plan, and its denial codes.
- [Common Message Format](../concepts/cmf.md): message structure.
- [CMF extensions and attributes](../concepts/cmf-extensions.md): attribute
  names and absent-value behavior.
