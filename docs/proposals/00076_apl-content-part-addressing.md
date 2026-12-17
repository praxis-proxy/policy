---
issue: https://github.com/praxis-proxy/policy/issues/76
discussion: >-
  Originally opened as praxis-proxy/policy#76. Design questions were
  discussed in issue comments. Maintainer findings on the proposal
  are decided in this revision.
status: proposed
authors:
  - aviavissar
graduation_criteria:
  - A route with `match:` entries dispatches field pipelines per
    content part, not per message.
  - Write-back targets the specific content part the view was built
    from, never appending a new text part.
  - A route without `match:` behaves identically to today (backward
    compatible).
  - A deny in a match entry halts the whole message before route-level
    approval or delegation runs.
  - View attributes (`view.kind`, `view.name`, `view.action`,
    `view.role`, `view.index`) are present in the bag during match
    evaluation, and `args.*` / `result.*` in that bag come from the
    matched part.
  - Implementation regression tests prove projection isolation,
    structured PDP input, part-side authorization field operations,
    authorization write replay, and HTTP handling.
stakeholders:
  - araujof
  - terylt
---

# APL content-part addressing

## What?

Enable APL routes to target individual content parts within a
multi-part message, instead of treating the whole message as one
flat unit.

A model like Claude returns a response that can contain thinking,
text, and two tool calls — all in one response. Praxis converts
that response into a CMF message — a list of typed content parts.
Today, APL cannot address any of those parts individually.

### Goals

- A `match:` block in a route selects content parts by kind, name,
  or index.
- Field pipelines inside `match:` run per matched content part.
- A match entry can also make a policy decision about that part.
- Write-back targets the specific part, not the first one found.
- View attributes, and that part's own `args` or `result`, are
  available in the bag for predicates.
- No breaking changes to existing configs.

### Non-Goals

- Rewriting the CMF message format itself.
- Adding new content-part types.
- Changing how routes select entities (LLM, tool, resource, prompt).
- Addressing messages nested inside `PromptResult`. That needs a
  nested address and an evaluation model this proposal does not
  define. [Issue #419] tracks that design and implementation. Issue
  #76 stays open until its implementation criteria are met.
- Per-part approval. `require_approval()` remains route-level in v1;
  a follow-up must define ordered resume behavior and how different
  approvers and scopes combine before it is allowed in a match entry.

[Issue #419]: https://github.com/praxis-proxy/policy/issues/419

## Why?

### Motivation

`message_projection.rs` extracts one `args` value and one `result`
value per message. Tool projection takes the **first** tool call or
tool result and otherwise falls back to concatenated text. Since
#305, resource and prompt routes project their selected envelopes
and retain their identity for write-back. Neither path inspects
each part of a multi-part message individually.

That means:

- No way to say "redact the text part, leave thinking alone."
- No way to say "this rule applies to the second tool call."
- No way to scan each message inside a rendered `PromptResult`.
  That case stays on #76; it is not delivered here.
- Write-back lands on the first text part or appends a new one,
  even when the message held a structured part somewhere else.

The read side of the fix is already written: `MessageView` in
`crates/ppe-core/src/cmf/view.rs` provides a zero-copy, uniform
interface over every content-part variant. `iter_views()` decomposes
a message into individually addressable views. Neither has a
production caller.

### User Stories

- As a policy author, I want to redact PII from the text part of
  an LLM response without touching the thinking part, so that
  debugging information is preserved.
- As a policy author, I want to validate tool call arguments per
  tool call, so that a message with two tool calls can have
  different rules for each.
- As a policy author, I want to scan only the thinking part for
  injection attacks, so that scanning is targeted and efficient.
- As a policy author, I want to deny a tool call the model proposed
  unless the caller has `role.hr`, so that per-part addressing can
  govern a part and not only rewrite it.

## How?

### The two-level model

Route-level operations run **once** per message with **shared
state**. Match-level operations run **per matched content part**.
A match entry sees only that part. Decisions from every entry
combine with the route decision under deny-overrides: a deny in
any entry denies the whole message, and a per-part allow does not
override a route-level deny.

<!-- validate: fragment -->
```yaml
routes:
  - llm: "claude-*"

    # --- Route level (once per message, shared state) ---
    authorization:
      pre_invocation:
        - require(authenticated)
        - when: delegation.depth > 3
          do: "deny('delegation chain too deep')"

    # --- Match level (per content part) ---
    match:
      - kind: thinking
        result:
          text: "injection.scan"

      - kind: text
        result:
          text: "str | pii.redact"

      - kind: tool_call
        name: "get_compensation"
        # The model proposes this call in its response, so the
        # decision runs on the post side. The args rules still run
        # because the part is a tool_call.
        authorization:
          post_invocation:
            - when: "!role.hr"
              do: "deny('hr role required')"
        args:
          employee_id: "str | uuid"
          salary: "redact"
```

`authorization:` is the YAML name of the `pre_invocation` /
`post_invocation` effect list. It is not a separate phase. The same
shape is legal on a route and on a match entry.

What lives at each level:

| Concern | Level | Why |
|---------|-------|-----|
| `authorization:` (`require` / `deny` / `when`, and PDP steps `cedar` / `cel` / `opa`) | Route and match | The route decision sees the message bag. A match entry's block sees the per-view bag, so `view.name`, `view.kind`, and that part's own `args.*` or `result.*` are in scope. Deny-overrides across both levels. |
| `taint(label, scope)` | Route and match | Legal inside a match entry. Taints accumulate on the message, not on the part. |
| `require_approval()` / elicitation | Route only | A match entry that contains it is a load error in v1. Route approval keeps its existing dispatch and resume behavior. |
| `delegate()` | Route only | Mints one credential per request. A match entry that contains it is a load error. |
| `restrict()` | Route only | The backend constraint applies to the whole request. A match entry that contains it is a load error. |
| `run()` | Route and match | A match entry's call is the per-part dispatch. It does not see sibling parts. A route-level call keeps the whole payload. |
| `redact` / `mask` / `omit` / `hash` | Match | Per-field, per-part. |
| `injection.scan` | Match | Scans one part at a time. |
| `uuid` / `len(...)` | Match | Validates one field in one part. |

A field pipeline still denies only when a value fails validation
(type, length, range, enum, regex, `validate`, or a plugin's own
denial). Governing the caller or the part as a whole is the match
entry's `authorization:` block, not the field pipeline.

### Who runs the loop

`evaluate_pre` and `evaluate_post` stay in `ppe-apl-core`
(`crates/ppe-apl-core/src/route.rs`). They take a flat
`RoutePayload` — one `args` value and one `result` value — and
never a `Message`. `ppe-apl-core` stays free of `ppe-core`, so it
has no views to iterate. The match loop cannot live inside those
functions.

The loop lives in the runtime, in `AplRouteHandler`
(`ppe-apl-runtime`). That handler already holds the `Message`. For
each matched view it builds a `RoutePayload` from that view and
calls one core function that runs a single set of field rules.

That function is `evaluate_field_rules` in
`ppe-apl-core::route`. It is the field-rule loop factored out of
`evaluate_pre` / `evaluate_post`. Both paths call it.
`evaluate_pre` / `evaluate_post` stay the no-match composition:
field rules, then route authorization, with no view loop. A handler
that has a message does not call them as one shot. It calls the
same pieces itself, with the match loop between the field rules and
the route authorization.

The runtime owns merging the per-view results into one phase
decision: any deny denies the message, taints accumulate, and
`args_modified` / `result_modified` are set if any view's field
rules wrote a value. Match entries cannot request approval in v1.
A route-level pending elicitation suspends the phase as it does today.

### Execution order

Field rules run before the policy phase, which is the order in
`evaluate_pre` today: the `args` loop finishes, then
`evaluate_effects` runs `route.pre_invocation` (`route.rs`, the
`evaluate_effects` call after the args loop). Match entries sit in
the same place a second field-rule pass would: after the
route-level field rules, and before route-level
`pre_invocation` / `post_invocation`.

Stated once. The post side uses `result` and `post_invocation`
where the pre side uses `args` and `pre_invocation`.

```
1. Route-level field rules (once, existing entity projection)
   └─ evaluate_field_rules on route.args (pre) or route.result (post)
   └─ replay the recorded route writes into the shared payload
      using apply_written_paths and the existing identity checks
      deny or EnvelopeReplaced? → halt the message
2. Match entries, in layer order then declaration order
   └─ for each entry, enumerate the current shared message.content, then filter
      for each matching view:
        a. Build the per-view bag and the per-view RoutePayload
        b. evaluate_field_rules on this part
           (args rules or result rules; see below)
           accumulate taints and flags; deny? → halt the message
           replay this part's recorded writes into the shared payload
           EnvelopeReplaced? → halt the message
        c. Refresh the per-view projection and bag from that payload
           then run this entry's authorization
           (pre_invocation on the pre side, post_invocation on the post side)
           against the per-view bag
        d. deny? → halt the message
           replay and drain any writes made by this authorization
           EnvelopeReplaced? → halt the message
           refresh the selected part before the next entry
   Match entries cannot request approval, delegate, or restrict.
3. Route-level authorization (once, shared bag)
   └─ this is route.pre_invocation (pre) or route.post_invocation (post)
   └─ use the existing ordered evaluate_effects behavior, including
      inline delegate() and first-arrival require_approval() dispatch
   └─ deny or pending? → halt or suspend as today
```

Step 3 is the only route-level authorization pass. It is not also
step 1. Every match denial happens before route-level `delegate()`
mints a credential or `require_approval()` dispatches an elicitation.
There is no new decision-only mode, commit step, or second effect
evaluation. Route effects retain their current order, including a
later deny after an earlier route effect has already run.

Which rule block a matched part uses follows the part's content
type, not the hook phase:

- A `tool_call` (and a `prompt_request`) runs the entry's `args:`
  rules. A tool call that appears in an LLM response is still a
  `tool_call`, so it runs `args:` even though the message is a
  response.
- A `tool_result` runs the entry's `result:` rules.
- A `resource_ref` runs `args:` and a `resource` or top-level
  `prompt_result` runs `result:`, using the envelopes from #305.
- Text and thinking are not tool parts. On the pre side they run
  the entry's `args:` rules. On the post side they run `result:`.

Match entries read the current shared payload after route-level
plugin stages and route write replay. A route redaction of `ssn`
therefore becomes the input to a match transform of `ssn`; the
match never starts from the original plaintext. Replay each entry's
writes after its field evaluation and again after its authorization
so later entries see both sets of edits. Drain each write batch once,
including omissions and writes whose output equals their input.
No baseline diff or separate rule for conflicting route and match
values is needed.

Authorization still selects `pre_invocation` or `post_invocation`
by the hook phase. Its `Effect::FieldOp` dispatch instead uses an
explicit selected-part side. On an LLM Post hook, a `tool_call`
match can therefore run `args.ssn | redact` from `post_invocation`.
The existing `dispatch_field_op` would skip it because it requires
Pre for `args.*`; the per-part path must pass the side independently
through the recursive effect evaluator. This applies inside `when`,
sequential groups, and PDP reactions too. Plugin hook selection
keeps the actual hook phase, while field readback and write recording
use the selected side. Routes without matches keep today's phase
gating. Write replay cannot compensate for an operation that never ran.

### Match semantics

Matcher fields:

| Field | Type | Matches against | Example |
|-------|------|-----------------|---------|
| `kind` | string | `ViewKind` | `text`, `thinking`, `tool_call`, `tool_result`, `resource`, `image` |
| `name` | string or glob | `MessageView::name()` | `"get_compensation"`, `"get_*"` |
| `index` | integer | Position in `message.content` | `0`, `1` |

All fields are optional. Unspecified fields match everything.
Multiple specified fields combine as AND.

`name` does not infer a content kind from its value or from the enclosing
route. A selector with `name:` but no `kind:` remains broad: it can select any
named part, including a resource or prompt part with the same name. Therefore,
when an entry addresses a dynamic tool or prompt argument field, it must also
name the applicable kind. For example, a rule for `args.salary` on
`get_compensation` must select `kind: tool_call`; a name-only rule is checked
against every fixed envelope it can select and may be rejected at load.

How matching works:

1. **Enumerate, then filter.** `view.index` and the write-back
   address are the position in `message.content`. The loop counts
   that position before the matcher drops non-matching parts. A
   message whose first part does not match must not number the
   first match as `0`.
2. **All matching entries run**, in layer order and then YAML
   declaration order. No scoring, no specificity ladder.
3. **Deny halts**: a deny in entry N stops entries N+1, N+2, ...
   from running, and denies the whole message.
4. **No match = no-op**: an entry whose matcher selects zero views
   in a given message is silently skipped.

Addressing "the second tool call": two calls to the same tool in
one turn have the same `name`. `name: "get_weather"` matches both.
`index: 3` matches a specific position in `message.content`.
`name` + `index` combine as AND. For v1, `name` is the primary
mechanism and `index` is the escape hatch.

### Layering

`match:` is allowed on a `global`, `default`, tag, or route block.
"Scan every thinking part" is a global rule.

`CompiledRoute::apply_layer` (`crates/ppe-apl-core/src/rules.rs`)
already appends `pre_invocation` / `post_invocation` and replaces
`args` / `result` per field. Match entries append, like effects.
There is nothing to replace: every matching entry runs. Each layer
is applied least-specific first, so the effective list is global,
then default, then tag, then route.

HTTP routes have an `HttpPayload` and no CMF message. Skip inherited
global, default, and tag match entries for HTTP, without letting
them contribute handlers or capabilities; retain the existing HTTP
route evaluation. An explicit `match:` on an `http:` route is a
load error. Guard the payload family before accessing a message or
entering the match loop, so a global content policy does not break
HTTP requests. Until match entries are evaluated, `evaluate_pre` and
`evaluate_post` deny a route that still carries them. HTTP must drop
inherited entries before those calls.

### Interaction with entity routes

A route selects an **entity** (`llm`, `tool`, `resource`, `prompt`,
`http`). A `match:` block selects **content parts within that
entity's message**. These are different scoping levels.

Example: Claude decides to call `get_compensation`.

<!-- validate: fragment -->
```yaml
routes:
  # Tool route — fires when the generated call is invoked
  - tool: "get_compensation"
    authorization:
      pre_invocation:
        - jwt-token

  # LLM route — sees the generated call in the LLM output
  - llm: "claude-*"
    match:
      - kind: tool_call
        name: "get_compensation"
        args:
          salary: "redact"
```

The **LLM route** sees the generated tool call before the tool is
invoked. Its `args:` rules run because the part is a `tool_call`,
including when that part arrives on the LLM response. The **tool
route** then decides whether that invocation is allowed.

Note: the order in the YAML file does not determine execution
order. Each route fires at a different time based on its hook type.

### View attributes in the bag

The handler flattens the v0 first-match projection into the bag
before evaluation (`extract_args` / `extract_result` in
`route_handler.rs`). A match entry must not inherit that
projection. `bag_with_view` clones the message bag, removes every
`args` / `args.*` and `result` / `result.*` key, writes only the
view's own projection under its selected side, and then adds
`view.*`. Clear both namespaces even when only one is populated for
this view: a text match in a response must not retain a sibling
tool call's `args.salary`.

A predicate such as `redact when args.amount > 1000` on the second
tool call then reads that call's amount. A field present only on
the first call is absent. Two calls with different amounts are the
regression case, including a field that exists only on the first.

| Bag key | Source | Example value |
|---------|--------|---------------|
| `view.kind` | `ViewKind` | `"text"`, `"tool_call"` |
| `view.name` | `MessageView::name()` | `"get_compensation"` |
| `view.action` | `ViewAction` | `"execute"`, `"generate"` |
| `view.role` | `Role` | `"assistant"`, `"user"` |
| `view.index` | Position in `message.content` (integer) | `0`, `1`, `2` |
| `args.*` or `result.*` | This view's projection, replacing the message-level keys | the second call's `amount` |

The bag mechanism already supports arbitrary keys and the predicate
evaluator already handles dotted paths. `view.index` must be an
integer so numeric predicates work. The `match:` config block
becomes syntactic sugar over bag-based predicates.

### Structured input for match PDPs

Each per-view `RoutePayload` also carries `StructuredInput`.
Build it with `StructuredInput::new` and the existing metadata
projection, using only the selected part's argument map when that
part is a tool call or prompt request. Select arguments by content
kind, including a generated tool call in an LLM response, rather
than the parent route's entity type. A text or result part has no
structured arguments; do not reuse the route's first tool call or
default an absent value to an empty object.

Retain the applicable host-parsed LLM request from the handler's
capability-filtered `LlmRequestExtension`, and acquired metadata
from the current filtered extensions. These are request context,
not another response part's projection. Preserve the existing
depth limit, missing-request denial, metadata provenance, and PDP
input-option filtering. Never construct the input from flattened
bag keys, which discard nested JSON structure.

Build this input when constructing the selected part's payload and
rebuild it with the refreshed projection before authorization, so
the PDP's arguments and per-view bag describe the same part at
that evaluation boundary. The snapshot stays immutable while that
effect list runs. Existing no-match routes retain their current
pre-pipeline structured-input snapshot.

The visitor's PDP detection and input validation must walk match
authorization too, including nested effects and PDP reactions.
A match-only PDP must enable structured-input construction even
when the route has no PDP. Validate each match with the structured
values its view kind and enclosing hook can supply. Capability and
dispatch-plan collection must also include the effective match
effects, respecting the same read permissions as route-level PDPs
and plugins. HTTP ignores inherited matches before this collection.

### Scalar parts

A text or thinking part projects to a JSON object, `{"text":
"..."}`, not to a bare string. The field path is `text`. The same
shape is what Praxis already uses for a non-JSON tool result, and
it follows #305's use of object envelopes for resources and prompt
results. `text` addresses text and thinking parts; resource and
prompt envelopes retain their existing `content` field and
read-only metadata.

An empty field path (`""`) does not run. `segment_get`
(`route.rs`) returns nothing for any segment of a non-object, so
today the expander emits no path and the pipeline is skipped. The
legacy tool-route loader accepts that key on an `args:` or
`result:` pipeline and keeps the skip. A `match` entry is new config,
and an empty path there is a load error. Existing route-level
behavior stays, including #305's fixed-envelope validation.

<!-- validate: fragment -->
```yaml
match:
  - kind: text
    result:
      text: "str | pii.redact"
  - kind: thinking
    result:
      text: "injection.scan"
```

### Plugins

A field stage today hands the plugin the whole payload.
`PayloadFields::field_value` (`payload_fields.rs`) then reads the
field back through the v0 first-match projection. On a match entry,
`pii.redact` with `kind: text` would see the thinking part and the
sibling tool calls, and the readback would compare against the
first tool call or the concatenated text. On the write side,
`CmfPluginInvoker::invoke` replaces the request's shared payload
with the plugin's returned payload (`*self.payload.lock().await =
modified.clone()` in `cmf_invoker.rs`).

Match-entry field stages use a per-part dispatch mode. The plugin
itself does not change: same hook, same `MessagePayload`.

1. Copy the part at the view's content index from the current shared
   message, retaining its target identity. The shared list stays intact.
2. Wrap it as a one-part message with the same role.
3. Invoke the plugin with that message. The plugin does not see
   sibling parts. That isolation is what the redaction stories
   want. A plugin that needs the whole turn is a route-level stage
   and keeps today's whole-payload dispatch.
4. Require exactly one returned part with the same kind, name, and
   envelope identity, then splice it back at the same index. The
   checks in "Write-back" apply before accepting the payload.
   Inserts, removals, and reordering of the shared content list are
   forbidden during match dispatch, including changes with the same
   list length. A failure produces an `EnvelopeReplaced` denial.
5. Read the field back through the per-view projection, not
   through the first-match projection.

`PluginInvocation::Field` (`ppe-apl-core/src/step.rs`) carries the
content index so the invoker knows which part it took out. Route-level
field stages leave the index unset and keep the current behavior.
Per-part dispatch also carries the selected field side independently
of `DispatchPhase`: the phase chooses the plugin's hook, while the
side chooses its field projection and write batch. An `args:` field
stage on a generated tool call uses the LLM Post hook and that call's
argument map, rather than being dispatched as a Pre hook.

A match entry's `authorization:` can also call `run(check)`. That
dispatches `PluginInvocation::Step`, not `Field`. `Step` carries no
index today, and the invoker then ignores the per-view bag. A check
on the second call would see the first, and a transform could edit a
sibling. `run()` inside a match entry uses the same per-part dispatch
as a field stage, and `PluginInvocation::Step` carries the content
index for that call. A route-level `run()` leaves the index unset.

The envelope projection and write-back in #305 have merged. The
Praxis adapter work in [praxis#1583] implements the corresponding
resource and prompt response paths and rejects unsupported
multi-entry responses. Build on that host contract: preserve part
boundaries and serialize only the policy-evaluated values. Top-level
matching alone does not justify relaxing those rejection paths.

[praxis#1583]: https://github.com/praxis-proxy/praxis/pull/1583

### Write-back

Use #305's write replay mechanism. `record_field_write` records each
successful concrete leaf write, its replacement value (or omission),
and its parent shapes. Extend the invoker's write storage with the
matched content index and projection side. After field evaluation,
replay the batch onto that part's current projection with
`apply_written_paths` (`message_projection.rs`). A plugin's edit to
an unrelated key survives. Route writes to `rows.0.ssn` and match
writes to `rows.0.name` remain separate leaf writes; neither replaces
the array. A changed parent shape, including an array length change,
produces `EnvelopeReplaced` and denies the message.

Replay route writes before the match loop, then replay each matched
part's field writes before its authorization and its authorization
writes before the next entry. The handler publishes each validated
replay to the shared payload and
drains that write batch. It never replays an already applied batch
at the end of the phase or replaces a part with a stale projection.
Route authorization then uses the existing route-effect behavior
against that updated payload.

Reuse and extend `ResultIdentity` in `message_projection.rs` to
capture a selected part at an arbitrary content index; today's
constructors select the first part. Keep the same uniqueness and
envelope checks for field readback, plugin splice, and write replay:

- A resource or resource reference is addressed by URI, which must
  be unique in both the selected and current message. Its resource
  request ID must also remain unchanged. `resource_request_id`
  alone is a correlation ID shared by entries of one response, not
  a per-entry identity. No new resource ID is required from the host.
- A prompt result keeps its request ID and prompt name. A prompt
  request also keeps its source metadata, as #305 requires. This
  identifies only the top-level part, not its nested messages.
- Tool calls and results retain their `tool_call_id` and applicable
  name and namespace. A missing or ambiguous target is refused.
- Text, thinking, and media have no distinct protocol ID. Their
  index is valid only while the content list's structure is fixed.
  Per-part dispatch can replace exactly one part in place; it cannot
  insert, remove, or reorder parts. Kind and name checks and a list
  length comparison alone cannot distinguish identical siblings.

Validate the captured identity and read-only envelope fields before
each splice or replay. A missing, ambiguous, or replaced target
produces `EnvelopeReplaced` with `policy.envelope_replaced`, using
#305's structured diagnostics. Retain the match entry, content index,
side, and field-pipeline source in the diagnostic so the host can
attribute the failure. Reject the write without forwarding the message.

The per-view projection functions:

```
extract_args_from_view(view)    → Value   // object, {"text": ...} for text-like parts
extract_result_from_view(view)  → Value
```

Per-view write-back selects the matched index and uses the existing
envelope writers where applicable. It never reselects the first
matching part. Routes without `match:` keep their existing
projection, identity-aware write-back, and effect ordering; the
earlier replay boundaries apply only to routes with effective
match entries.

The current v0 code appends a new `ContentPart::Text` when no text
part exists. The per-view path never does this. It writes to the
part the view was built from, or it fails closed. An appended text
part on a message that originally held a structured part is the
exact bug this feature exists to fix.

### Requirements

- `CompiledRoute` gains a `matches: Vec<MatchEntry>` field.
  `apply_layer` appends it in layer order.
- New `MatchEntry` struct with optional `kind`, `name`, `index`
  filters, `args` / `result` field rules, and `pre_invocation` /
  `post_invocation` effect lists compiled from the entry's
  `authorization:` block.
- The loader rejects `delegate()` and `restrict()` inside a match
  entry, also rejects `require_approval()` there in v1, and rejects
  an empty field path inside a match entry. A route-level empty path
  retains its current load and runtime behavior.
- Apply #305's `reject_unknown_field_paths` and
  `reject_writes_to_read_only_fields` to match-entry field rules and
  authorization field uses at load, including inherited entries.
  Validate against the applicable resource or prompt envelope for
  the selected view kind and side, rather than treating a match as
  an unconstrained tool map. `result.ssn` on a resource match and
  a rewrite of `result.uri` are load errors, just as on a resource
  route. Broad matchers must pass the checks for every fixed envelope
  they can select. `name:` alone is a broad matcher and does not infer a
  tool kind from its value or enclosing route; dynamic tool and prompt
  argument maps stay open only after the entry selects their applicable
  `kind:`.
- `CompiledRoute::declared_phases()` counts a match entry's `args`
  and `result` rules, and also its `pre_invocation` and
  `post_invocation` effects. `visitor.rs` installs the handler that
  owns the match loop for those phases even when the entry has no
  field rules and the route has no route-level rules. For field
  rules, account for content type as well as hook phase: a tool-call
  match's `args:` must register the LLM Post handler that receives
  generated calls.
- `evaluate_field_rules` is public in `ppe-apl-core`.
  `evaluate_pre` / `evaluate_post` call it for the route-level
  field rules. They do not grow a view loop.
- `AplRouteHandler` owns the match loop, in the order in
  "Execution order". It builds one `RoutePayload` per view, calls
  `evaluate_field_rules`, runs the entry's authorization against
  the per-view bag, and merges the decisions.
- `bag_with_view` replaces `args.*` or `result.*` with the view's
  projection after clearing both namespaces, and adds `view.*`.
- Build `StructuredInput` per view with its own argument map and
  applicable filtered LLM request and metadata. Include match PDPs
  in detection, input validation, and capability collection, even
  when no route-level PDP exists.
- Per-part effect evaluation takes the selected field side
  separately from the hook phase. Thread that side through nested
  `Effect::FieldOp` dispatch, plugin readback, and write recording;
  keep the actual phase for authorization-list and plugin-hook
  selection. No-match routes keep their current phase gating.
- `CmfPluginInvoker` grows the per-part dispatch mode.
  `PluginInvocation::Field` carries the content index, and so does
  `PluginInvocation::Step` when `run()` comes from a match entry.
- `RouteYaml` accepts `match:`, and `compile_policy_block_value`
  compiles it into `CompiledRoute.matches`. The visitor does not
  extract the key before compiling. The same key is legal on
  `global`, `default`, and tag blocks.
- Per-view projection functions in `message_projection.rs`.
- Reuse `record_field_write` / `apply_written_paths` per index and
  extend `ResultIdentity` to select that index. Publish route writes
  before matching, each part's field writes before its authorization,
  and its authorization writes before the next entry. Report
  identity and shape failures through `EnvelopeReplaced`.
- Reject explicit HTTP route matches and skip inherited matches
  for HTTP before message access or handler/capability collection.

### Design

`CompiledRoute` (ppe-apl-core/src/rules.rs):

```rust
pub struct CompiledRoute {
    // ... existing fields ...

    /// Content-part match entries. Empty = v0 behavior.
    /// Appended by apply_layer, global first.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub matches: Vec<MatchEntry>,
}
```

`MatchEntry`:

```rust
pub struct MatchEntry {
    pub kind: Option<ContentKind>,
    pub name: Option<String>,
    pub index: Option<usize>,
    pub args: Vec<FieldRule>,
    pub result: Vec<FieldRule>,
    /// Compiled from the entry's `authorization:` block.
    /// `delegate`, `restrict`, and `require_approval` are rejected at load.
    pub pre_invocation: Vec<Effect>,
    pub post_invocation: Vec<Effect>,
    pub source: String,
}
```

`ContentKind` is an APL-owned enum with the same snake-case values
as `ViewKind`. The runtime maps `MessageView::kind()` to it, keeping
`ppe-apl-core` independent of `ppe-core`. The visitor validates
`name` as an exact name or glob when loading config.

The CMF bridge builds the per-view bag. `clear_prefix` removes the
message-level `args` / `args.*` and `result` / `result.*` keys before
the view's own projection is written, so a field that exists only on
another part does not survive:

```rust
fn bag_with_view(
    base: &AttributeBag,
    view: &MessageView<'_>,
    index: i64,
    projection: &Value,
    side: Side,
) -> AttributeBag {
    let mut bag = base.clone();
    bag.clear_prefix("args");
    bag.clear_prefix("result");
    project_into_bag(side, projection, &mut bag);
    bag.set("view.kind", kind_name(view.kind()));
    if let Some(name) = view.name() {
        bag.set("view.name", name);
    }
    bag.set("view.action", action_name(view.action()));
    bag.set("view.role", role_name(view.role()));
    bag.set("view.index", index);
    bag
}
```

The name helpers emit the enums' snake-case config values. Convert
the content position to `i64` with a checked conversion before
building the bag; an out-of-range index fails closed.

Match loop pseudocode. This runs in `AplRouteHandler`, not in
`evaluate_pre` / `evaluate_post`. `phase` selects the route-level
side. The part's content type selects the entry's rule block. This
composition applies when the effective match list is nonempty;
the no-match path retains the existing evaluation and write-back.

```
// HTTP has no message; inherited matches are ignored for this family.
if payload_family == Http:
    return evaluate_existing_http_route(shared_payload)
if route.matches.is_empty():
    return evaluate_existing_message_route(shared_payload)
needs_pdp = route_or_match_has_pdp(route, phase)  // includes nested effects

// 1. Route-level field rules.
route_payload = project_message_v0(shared_payload.message, phase)
route_fields = evaluate_field_rules(route.field_rules(phase), route_payload, bag, invoker)
merge(route_fields)                          // taints, modified flags
if route_fields.deny: halt
// Existing #305 identity-aware route write-back, moved before matching.
replay_route_writes(shared_payload, drain_route_writes(phase))
    or deny(EnvelopeReplaced)

// 2. Match entries. Enumerate content index before filtering.
// Snapshots avoid holding borrowed views or a payload lock across await.
// Every per-part plugin return preserves the shared list's structure.
for entry in route.matches:                  // global, default, tag, route
    snapshot = clone(shared_payload.message)
    for (index, view) in enumerate(iter_views(snapshot, hook, extensions)):
        if not entry.matcher.accepts(view, index): continue
        side = side_for(view, phase)
        identity = capture_target_identity(snapshot, index)
            or deny(EnvelopeReplaced)        // ResultIdentity rules for fixed envelopes
        projection = project_view(view)      // text-like → {"text": ...}
        view_bag = bag_with_view(bag, view, checked_i64(index), projection, side)
        structured = structured_for_view(view, projection, filtered_extensions, needs_pdp)
        part_payload = RoutePayload::from(projection, side).with_structured(structured)
        // Both Field and Step dispatch use this selected part.
        part_invoker = invoker.for_part(index, identity, hook_phase=phase, field_side=side)
        fields = evaluate_field_rules(entry.field_rules(side), part_payload, view_bag, part_invoker)
        merge(fields)
        if fields.deny: halt                 // taints survive
        current = project_checked_target(shared_payload.message, index, identity)
            or deny(EnvelopeReplaced)
        writes = part_invoker.drain_field_writes(index, side)
        apply_written_paths(current, writes, projection_kind(view), side == Args)
            or deny(EnvelopeReplaced)
        write_checked_target(shared_payload, index, identity, current)
            or deny(EnvelopeReplaced)
        // Authorization plugins and predicates see the field-rule output.
        refreshed_view = snapshot_view(shared_payload.message, index)
        projection = project_view(refreshed_view)
        structured = structured_for_view(refreshed_view, projection, filtered_extensions, needs_pdp)
        part_payload = RoutePayload::from(projection, side).with_structured(structured)
        view_bag = bag_with_view(bag, refreshed_view, checked_i64(index), projection, side)
        // One traversal with part-side FieldOp dispatch; hook phase stays unchanged.
        auth = evaluate_part_effects(entry.authorization(phase), view_bag, part_payload,
                                     part_invoker, hook_phase=phase, field_side=side)
        merge(auth)
        if auth.deny: halt
        current = project_checked_target(shared_payload.message, index, identity)
            or deny(EnvelopeReplaced)
        writes = part_invoker.drain_field_writes(index, side)
        apply_written_paths(current, writes, projection_kind(view), side == Args)
            or deny(EnvelopeReplaced)
        write_checked_target(shared_payload, index, identity, current)
            or deny(EnvelopeReplaced)

// 3. Route authorization runs once with the existing effect semantics.
// No match entry can request approval, delegate, or restrict in v1.
route_payload = project_message_v0(shared_payload.message, phase)
bag = refresh_route_projection(bag, route_payload, phase)
auth = evaluate_effects(route.authorization(phase), bag, route_payload, invoker)
merge(auth)
if auth.deny or auth.pending: halt_or_suspend
// Any writes made within route authorization use existing #305 write-back.
// Previously drained route and match batches are not applied again.
replay_route_writes(shared_payload, drain_route_writes(phase))
    or deny(EnvelopeReplaced)
```

A field plugin invoked from `evaluate_field_rules` for a match entry
uses the per-part dispatch mode. It splices that one part back during
the call. Write replay then applies only the recorded leaf writes
onto whatever the plugin left at that index. The same dispatch mode
isolates `run()` calls in match authorization. The pseudocode's
replay and target helpers compose #305's existing mechanisms; they
are not a new diff algorithm or an effect commit API.
`evaluate_part_effects` is the proposed part-context adapter to the
core effect evaluator: it traverses the list once and passes the
explicit field side into recursive dispatch. Calling today's
`evaluate_effects` unchanged would still skip Post-side `args.*`.

### Migration and backward compatibility

| Scenario | Behavior |
|----------|----------|
| Existing route, no `match:` | Exactly the same as today. Existing entity projection and identity-aware write-back. `evaluate_pre` / `evaluate_post` call `evaluate_field_rules` and then the route authorization. |
| New route with `match:` only | The handler runs match entries after the empty route-level field rules and before route authorization. |
| New route with both `authorization:` and `match:` | Route-level field rules and write replay, then match entries. Route authorization runs once with its existing dispatch and resume behavior. A match deny halts before route approval or delegation. |
| `args:` / `result:` at route level alongside `match:` | Route-level pipelines use the existing entity projection. Their writes are replayed before matching. Entries read the current shared payload, including route redactions and earlier entries' edits. Each write batch is applied once. |
| `match:` on `global` / `default` / tag | Entries append ahead of the route's own entries. |
| Inherited `match:` on HTTP | Skip those entries and use existing HTTP evaluation; explicit `match:` on an HTTP route is a load error. |
| Host rejects multi-entry resource or multi-message prompt responses | Keep that rejection in v1. Top-level `match:` is not a signal that every returned part or nested message has been inspected. |

No existing config breaks. `delegate()`, `restrict()`,
`require_approval()`, or an empty field path inside a match entry
fails at load, including when nested in a conditional effect. A
route-level empty field path keeps its existing behavior; the
fixed-envelope checks from #305 still apply. No new flags or
migration steps.

Hosts build response parts before policy evaluation and cannot infer
coverage from the presence of `match:`. Kind, name, index, and
conditional rules can select only a subset of a particular response;
routes without matches still inspect their first projection. PPE
exposes no complete-coverage capability in this proposal. Praxis
must keep the multi-entry resource and multi-message prompt rejection
from #1583 until a follow-up defines an inspection and host signaling
contract. Hosts already evaluating entries separately can retain
that behavior. Nested prompt addressing is tracked in [Issue #419].
Every emitted byte must come from the inspected output, including
decoded blobs and mapped-back prompt text, as the
[host integration guide] requires.

[host integration guide]: ../content/guides/host-integration-guide.md

### Testing strategy

Unit tests:

- `MatchEntry` filtering: kind-only, name-only, index-only, AND
  combinations, no-match.
- `view.index` is the content position when a non-matching part
  comes first. Enumerate, then filter.
- Match-only routes install Pre and/or Post handlers for their
  declared field pipelines, including Post for generated tool-call
  `args:` rules.
- Per-view projection: extract round-trips for each content-part
  variant. Text and thinking project as `{"text": ...}`, and a
  `text` pipeline runs on both.
- An empty field path inside a match entry is a load error. The
  same path on a legacy tool route still loads and skips at runtime;
  existing resource and prompt envelope validation is retained.
- A match entry with only `authorization:` and no field rules still
  installs the phase handler.
- `delegate()`, `restrict()`, and `require_approval()` inside a
  match entry are load errors, including conditional and inherited
  effects. Route-level approval remains valid.
- Load-time envelope checks reject unknown resource and prompt
  paths and writes to read-only fields in match entries, including
  inherited entries and broad matchers. Valid envelope field rules
  load; dynamic argument maps retain their existing behavior.
- Per-index identity selection follows `ResultIdentity`: resource
  URIs must be unique before and after plugins, and correlation IDs
  cannot identify entries. Missing or ambiguous targets report
  `EnvelopeReplaced` with the match entry and field source.
- Bag: two tool calls with different amounts, and a field present
  only on the first. The second view's predicate reads the second
  amount and does not see the first call's extra field.
- A text match in a Post message clears both projection namespaces:
  no `args.salary` from a sibling tool call survives in its bag.
- Per-part `Effect::FieldOp` uses the selected side inside nested
  conditions and PDP reactions. A generated tool call's `args.*`
  can be changed on Post, while no-match phase gating is unchanged.
- `apply_layer` appends match entries, global first.
- A complete YAML route with `match:` loads and stores its entries
  in `CompiledRoute.matches`. `compile_policy_block_value` accepts
  the key. The visitor does not remove it first.

Integration tests:

- Deny inside a match halts the whole message. A per-part allow
  does not override a route-level deny.
- A match denial happens before route authorization, so
  `delegate()` has not minted a credential and `require_approval()`
  has not dispatched.
- Field-level rewrite lands on the correct content part (not the
  first one, not an appended one). The second part changes and the
  first is untouched.
- The rewrite uses `record_field_write` / `apply_written_paths`
  after field evaluation.
  A plugin edit to a different key on that part survives. A route
  redaction of `rows.ssn` and a match redaction of `rows.name` both
  survive as separate indexed leaf writes. A changed parent shape
  or array length reports `EnvelopeReplaced`. Equal-value writes and
  omissions are replayed once.
- A route redacts `ssn`, then a match plugin normalizes that field.
  The plugin receives the redacted value and the final output never
  restores the original plaintext. Match authorization and later
  entries see the updated value too.
- `run(check)` on the second tool call does not read or edit the
  first.
- Match-only PDPs receive the selected part's nested arguments,
  applicable host LLM request, and permitted acquired metadata.
  Cover a generated tool call on Post and a text match with no
  structured arguments. Missing request and excessive depth retain
  their existing denials; forbidden metadata remains unavailable.
- A match's Post authorization redacts `args.ssn` on a generated
  tool call. The operation runs and its recorded write reaches the
  forwarded part. A subsequent match and route authorization see
  the redacted value; a sibling's arguments remain unchanged.
- A plugin stage on `kind: text` does not read or rewrite the
  thinking part or a sibling tool call. The returned part is
  spliced at the same index. Changed kind, name, URI, or request
  identity, and a return with zero or multiple parts, produce
  `EnvelopeReplaced`. A resource A removed before resource B with
  the same correlation ID never receives A's writes.
- Multi-part message: assistant turn with thinking + text + two
  tool calls.
- A `tool_call` inside an LLM response runs the entry's `args:`
  rules.
- Overlapping match entries both run in order. A global entry runs
  before a route entry.
- Route-level approval and delegation retain their existing ordered
  dispatch and resume behavior when all matches allow.
- Host rejection of unsupported multi-entry resource and
  multi-message prompt responses stays in place, even on a route
  with `match:`. Supported host responses serialize only the
  inspected values.
- A global match policy coexists with an HTTP route: the HTTP
  request keeps its existing allow/deny behavior and no match loop
  reads a message. An explicit HTTP route match fails at load.

Backward compatibility tests:

- Every existing e2e test passes without modification.
- A route with `match: []` (empty) behaves identically to no
  `match:`.

### Open questions

| # | Question | Answer | Status |
|---|----------|--------|--------|
| 1 | Should `match:` support `authorization:` / `deny` inside entries? | Yes. Same `pre_invocation` / `post_invocation` shape as a route. A deny in any entry denies the message. Decisions combine deny-overrides. | Decided |
| 2 | Should taint inside a match entry scope to the part or the message? | Message. Taint is allowed in a match entry and accumulates on the message. | Decided |
| 3 | Should `match:` support `parallel:` blocks? | No for v1 — complexity without clear benefit. | Proposed |
| 4 | Glob syntax for `name` — same as route selectors? | Yes, validate the pattern at load and use the same glob syntax. Reuse `ppe_core::config::Pattern` (wildmatch). Do not add a second glob. The matcher and this check are PR 2. | Proposed |
| 5 | Should `index` be 0-based or 1-based? | 0-based, matching Rust/JSON convention. It is the position in `message.content`. | Decided |
| 6 | How does `args:` target a tool call produced in an LLM output? | By content type. A `tool_call` runs `args:` wherever it appears, including in an LLM response. A `tool_result` runs `result:`. | Decided |
| 7 | Does v1 address messages inside `PromptResult.messages`? | No. [Issue #419] tracks the nested address, evaluation model, implementation, and host serialization contract. #76 stays open for its implementation criteria. | Deferred |
| 8 | May a match entry drop one disallowed, not-yet-executed tool call instead of denying the whole message? | Half a message cannot be forwarded for most parts. An unexecuted tool call is the case where removing the part is meaningful. v1 denies the message. | Open |
| 9 | May a match entry request approval? | No in v1. Reject `require_approval()` at load. A follow-up needs a user story and rules for effect ordering, resume, approvers, and scopes. Route approval is unchanged. | Deferred |
| 10 | Does `match:` let a host accept previously rejected multi-entry responses? | No in v1. A follow-up must define complete inspection and how the host learns it is supported. | Deferred |

### Suggested PR breakdown

1. **PR 1 — Data structures**: `MatchEntry`, `CompiledRoute.matches`,
   `apply_layer` append, `declared_phases()`, load errors for a
   match-entry `""` / `delegate` / `restrict` / `require_approval`,
   envelope checks, unit tests. `evaluate_field_rules` and the
   matcher / `name` glob validation are not in this PR.
   PR 1 includes match-entry `fetch()` sources in duplicate checks,
   source validation, and dispatch planning. A match can select no parts,
   so its fetches cannot satisfy a route's assertion headers.
   PR 1 leaves PDP detection and validation of PDP steps and inputs,
   parallel plugin mode checks, capability collection, and discovery of
   `run()` and field plugins for the dispatch plan to PR 2. These checks
   must cover match authorization and field stages before PR 3 exposes `match:`.
   Route-level field-rule ordering is unchanged. `refuse_unenforced_match`
   stands in for match evaluation.
2. **PR 2 — Runtime**: `evaluate_field_rules`, the matcher, and
   `name` glob validation using `ppe_core::config::Pattern`
   (wildmatch), the same syntax as route selectors. Also per-view
   projection, the match loop in
   `AplRouteHandler`, per-view bag, per-part plugin dispatch for
   field stages and for match-entry `run()`, per-index write storage
   and replay using #305's `apply_written_paths`, and arbitrary-index
   selection using `ResultIdentity`. Define and test field-rule ordering
   against a stable per-part snapshot: do not let a parent omission hide a
   nested validation, and revalidate nested fields after a parent plugin
   replacement. Include per-view structured
   input, part-side effect dispatch, authorization write replay, and
   the HTTP guard. `iter_views` gains production callers. Build on
   #1583's host contract, preserving part identity,
   policy-evaluated serialization, and unsupported multi-entry
   rejection. Do not introduce a separate diff or approval commit API.
3. **PR 3 — Config parsing**: add `match` to core's section APL-key
   registry (and its config-key tests), so route, global, default, and tag
   blocks retain it. `visitor.rs` then passes those blocks to
   `compile_policy_block_value`, which already accepts `match:` without
   extracting the key first. Validation and config-level tests.
4. **PR 4 — E2E tests + docs**: integration tests, backward-compat
   tests, DSL spec update.
