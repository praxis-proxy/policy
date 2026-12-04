---
title: "feat(ratelimit/limitador): M2: Token-based rate limiting"
type: feat
status: in-progress
date: 2026-12-04
---

# feat(ratelimit/limitador): M2: Token-based rate limiting

## Summary

Add a `ratelimit.llm_output` hook and an explicit `unit: requests | tokens` field to `ratelimit/limitador`, enabling token-denominated LLM rate limits. At check time (`ratelimit.llm_input`), the plugin asks Limitador whether the budget is fully exhausted and serializes the resolved counter context into plugin-local state. At report time (`ratelimit.llm_output`), it reads that context back and charges the actual `total_tokens`, falling back to `missing_usage_charge` when usage is absent or zero. A mismatch between `unit` and the declared hooks is a load-time error. Existing `unit: requests` configs are unchanged.

---

## Problem Frame

`ratelimit.llm_input` (merged in #405) charges one request per LLM call regardless of cost. An operator who wants to give each user 100,000 tokens per hour cannot express that limit with a request count. Token-denominated limits require two operations on separate hooks: Check at request time (is the budget fully exhausted?), then Report after the model responds (charge actual tokens). These hooks run in different pipeline phases. The resolved Limitador counter context must be carried from check to report via plugin-local state; route and identity attributes aren't available at output time.

---

## Requirements

- R1. `HOOK_RATELIMIT_LLM_OUTPUT` is declared in `crates/ppe-core/src/ratelimit_hook.rs` with family `CmfHook`, `entity: Some(ENTITY_LLM)`, `phase: Unphased`. It appears in `RATELIMIT_HOOK_METADATA` and is public at `praxis_policy_core::ratelimit_hook::HOOK_RATELIMIT_LLM_OUTPUT`.
- R2. The engine maps `HOOK_RATELIMIT_LLM_OUTPUT` to a new `RateLimitStage::LlmOutput` variant in `StructuralList::for_hook`. `RuntimeSnapshot` gains `declares_llm_output_rate_limits`, computed from `declares_rate_limits_at(HOOK_RATELIMIT_LLM_OUTPUT)`. Dispatch follows the same `rate_limit_entries` path as `ratelimit.llm_input`.
- R3. `ratelimit/limitador` accepts an explicit `unit: requests | tokens` config field (`requests` by default). `hooks:` declares only where the plugin dispatches. A mismatch between `unit` and the hook set is a load-time error:
  - `unit: requests` with both LLM hooks declared rejects with "both LLM hooks require `unit: tokens`".
  - `unit: tokens` without both `ratelimit.llm_input` and `ratelimit.llm_output` rejects with "`unit: tokens` requires both `ratelimit.llm_input` and `ratelimit.llm_output`".
  - `ratelimit.llm_output` declared without `ratelimit.llm_input` is always rejected, with one error naming both what is missing and `unit: tokens`.
- R4. `missing_usage_charge: Option<NonZeroU64>` in config; required when `unit: tokens` and rejected when `unit: requests`. The factory resolves it to `NonZeroU64` for the token handlers. It is the fallback delta charged at output when `CompletionExtension.tokens` is `None` or zero.
- R5. At `ratelimit.llm_input` (token mode): run the same pre-flight as `internal_handle` (capability-filtered bag, bindings with `deny_unbound`, macro-local placeholders, `matching_conditions`, `check_computed_counter_keys`), build the Limitador `Context`, and call `is_rate_limited(namespace, ctx, 1)` inside `catch_unwind`. A check error or panic denies with `ratelimit.check_failed` (503). Deny with 429 and `retry_after_seconds` if the budget is fully exhausted, without writing local state. Otherwise serialize the `HashMap<String, String>` used to build `Context` (counter keys, condition-only values, macro-local placeholders) as a JSON object into `plugin_ctx.local_state["ratelimit.context"]` and allow. A denial ends the request before the model is called, so `ratelimit.llm_output` does not run and the context is discarded with the request.
- R6. At `ratelimit.llm_output` (token mode): take `"ratelimit.context"` from local state at the start, before the charge; the allow path commits the removal. Deserialize the stored JSON object into `HashMap<String, String>` and rebuild `Context` with `.into()`. If the value is absent or malformed, emit an interval-logged accounting error (`tracing::error!` with a stable `ratelimit accounting error` message) and return `allow()`. Charge `total_tokens` from `CompletionExtension`; if absent or zero, emit an interval-logged warn naming `missing_usage_charge` and use it instead. Call `update_counters(namespace, ctx, delta)` inside `catch_unwind`. On counter error or panic, emit an interval-logged accounting error and proceed. Always return `allow()`; the handler contains errors and panics, so the executor's `on_error` policy is not consulted. A second dispatch finds no context and follows the absent-context path (accounting error, allow, counter unchanged).
- R7. Load-time placement rules for `unit: tokens` plugins in `rate_limits:` match those for `unit: requests` on `ratelimit.llm_input`: accepted at `llm:` routes and `global`; rejected on `tool:`, `resource:`, `prompt:` routes and `global.defaults.http`.
- R8. All existing `unit: requests` configs, including `ratelimit.pre_identity`, `ratelimit.post_identity`, and `ratelimit.llm_input` with a single hook, are unchanged and load with no migration required.
- R9. Docs: a "Token-denominated rate limiting" section in `docs/content/guides/rate-limiting.md` with the demo config, the settlement lifecycle table, `missing_usage_charge` rationale, placement rules, and the host dispatch contract. `CHANGELOG.md`, `builtins.md`, `configuration.md`, `pipeline.md` (hook list), plugin `README.md`, and `docs/proposals/00134_limitador-rate-limit-plugin.md` updated.
- R10. Host dispatch contract (documented; the plugin implements none of it):
  - Dispatch `ratelimit.llm_output` whenever the response phase was reached and tokens were produced, including when a response policy such as `cmf.llm_output` denies after generation.
  - Skip when the model never ran: upstream failure before generation, a denied `ratelimit.llm_input`, or a pre-model policy deny.
  - For stream, disconnect, or cancel, dispatch only if the response phase was reached.
  - Carry the same `MetaExtension` (entity `llm`, model name) as `ratelimit.llm_input`, plus `CompletionExtension.tokens`. Without the metadata the engine denies the dispatch with `UnidentifiedRequest`.
  - Pass the `PluginContextTable` returned by the `ratelimit.llm_input` dispatch into the `ratelimit.llm_output` dispatch of the same request. Without it the handler finds no counter context, logs an accounting error and charges nothing.
  - SSE completion that ends without the callback, or a client disconnect before the callback, goes uncharged; documented as a gap.
- R11. Absent context and `update_counters` failure emit a distinct interval-logged accounting error so a lost charge is trackable; the response is still allowed.

---

## Scope Boundaries

- `unit: tokens` is valid only for `ratelimit.llm_input` / `ratelimit.llm_output` (CMF family, LLM entity). Pre/post-identity hooks have no token data and are unaffected.
- Settlement dispatch timing (stream, disconnect, cancel, upstream failure, pre-model deny) is the host contract in R10. The plugin's only report-time input is `CompletionExtension.tokens`; it doesn't inspect lifecycle state.
- SSE completion is not covered. A stream that ends without `ratelimit.llm_output`, or a client disconnect mid-generation, goes uncharged; the fallback cannot apply because the handler never runs. These gaps are documented and deferred.
- Counter storage is in-memory in the embedded `RateLimiter`. Shared/Redis storage is deferred.
- The check tests usage already reported to the counter, not usage in flight. Several concurrent requests can all pass the check before any of them reports tokens, and one completion larger than the remaining budget can take the counter past the limit. Both outcomes are expected for M2 and are mitigated by the reservations in M3 (#404). The docs state this explicitly so operators do not read the limit as a hard ceiling.

### Deferred to Follow-Up Work

- **Host wiring for `ratelimit.llm_output`:** a companion issue for `praxis-proxy/praxis` specifying the full settlement dispatch contract (mirror of praxis-proxy/praxis#1651 for `ratelimit.llm_input`).
- **M3 reservations:** advance-charge at input, settle the difference at output (#404).
- **Limitador 0.16 upgrade and pre-flight removal (#325):** makes `Limit::applies` fallible, removes the plugin's duplicate condition/computed-key evaluation and `catch_unwind` wrappers, and adopts skip semantics for an unresolved computed key. Until then, the check path keeps the current pre-flight.

---

## Context & Research

### Relevant Code and Patterns

- Hook declaration: `crates/ppe-core/src/ratelimit_hook.rs` (`define_hooks!`), `hooks/metadata.rs` (`RATELIMIT_HOOK_METADATA`, `HOOK_TABLES`). `HOOK_RATELIMIT_LLM_OUTPUT` is declared in U1.
- Engine structural dispatch: `crates/ppe-core/src/engine.rs` — `RateLimitStage`, `StructuralList::for_hook` (~l.459), `RuntimeSnapshot` rate-limit flags (~l.956), `rate_limit_entries` (~l.684), hot-path slow path (~l.4552). `HOOK_RATELIMIT_LLM_INPUT` is the pattern for adding the output arm.
- Visitor: `crates/ppe-apl-runtime/src/visitor.rs` — `is_rate_limit_hook` reads `RATELIMIT_HOOK_METADATA` and already covers any hook in that table; no logic change needed.
- Config-load placement: `crates/ppe-core/src/config.rs` `validate_rate_limits` (~l.2851). A plugin declaring both LLM hooks must be accepted at LLM routes and global with the same rules as `ratelimit.llm_input`. Its rate-limit hook set was hardcoded (pre-identity, post-identity, llm-input); U3 added `llm_output` so the output-alone rejection reaches the plugin factory.
- Plugin stage and config: `crates/builtins/src/plugins/ratelimit/config.rs` — `Stage`, `Stage::from_hooks`, `AccountingUnit`, `Mode`, `RateLimitConfig`. U5 added `unit`, `missing_usage_charge` and the `Mode::select` cross-validation.
- Handler: `crates/builtins/src/plugins/ratelimit/handler.rs` — `RateLimit`, `internal_handle`, `HookHandler<CmfHook>` impl. The `CheckHandler` and `ReportHandler` are new types that wrap `Arc<RateLimit>`; the pre-flight becomes a `RateLimit` method both paths share.
- Factory: `crates/builtins/src/plugins/ratelimit/factory.rs` — `create`, `check_dispatch_with`. The token-mode arm registers two handlers on two different hook names.
- Tests: `crates/builtins/tests/ratelimit/main.rs` (2232 lines). Extend the existing binary; do not add a new one.
- Plugin-local state: `PluginContextTable.local_states[plugin_id]` — written by a `HookHandler` impl and read back in a later dispatch of the same plugin instance. The serial path commits on allow via `store_context` and returns before the commit on a blocking denial.
- `CompletionExtension`: `extensions.completion.as_ref().and_then(|c| c.tokens.as_ref()).map(|t| u64::from(t.total_tokens))`.
- `limitador::limit::Context`: built from `HashMap<String, String>` via `into()`; no public accessors and no `Serialize`, so local state stores the flat map.

### Institutional Learnings

- `docs/plans/2026-10-30-001-feat-ratelimit-identity-stage-hooks-plan.md`:
  - hook constants belong in `RATELIMIT_HOOK_METADATA`; `is_rate_limit_hook` in the visitor reads it automatically;
  - factory checks (`on_error`, `mode`, stage validation) must run on every load path;
  - override instances are built once per config snapshot so counters are stable.
- `docs/plans/2026-08-24-002-fix-cmf-hook-registry-plan.md`:
  - `BUILTIN_METADATA` is the only authority for hook names;
  - config-declared hooks are validated against the registry.
- `docs/dev/conventions.md` and `CLAUDE.md`:
  - `dead_code` is denied; delete unused items rather than silencing them;
  - suppress lints at the narrowest scope, with a `reason`;
  - no process or tracking references in durable text (code, tests, docs, CHANGELOG);
  - new capabilities need unit and integration tests covering allow, deny and load failures;
  - extend existing test binaries rather than creating new ones.

---

## Key Technical Decisions

- **Explicit `unit: requests | tokens` over hooks inference:** `hooks:` declares dispatch points only. `unit` decides what gets counted. This prevents a silent accounting change when a hook is added; a mismatch fails at load with a clear error message. M3 reservations reuse the same two hooks, so the hook set cannot encode the accounting mode either; `unit` stays the source of truth.
- **`Stage` stays a dispatch point; `unit` selects the behavior:** `Stage` remains `PreIdentity | PostIdentity | Llm` and is derived from `hooks:`. `Stage::from_hooks` maps both `ratelimit.llm_input` and `ratelimit.llm_output` to `Llm` and rejects multiple dispatch points. `Mode::select(hooks, unit)` combines the two and permits only the valid combinations; `RateLimitConfig::accounting` separately checks the fallback against `unit` and resolves both into `Accounting::Requests | Accounting::Tokens(NonZeroU64)`. The factory selects handlers from `Mode::stage` and `RateLimit::accounting`, so the token arm receives the fallback already unwrapped. `Stage` does not grow a token variant, so the hook set never encodes the accounting mode.
- **`missing_usage_charge` required only for `unit: tokens`:** avoids breaking existing `unit: requests` configs, which carry no token fallback. Setting it with `unit: requests` is a load-time error (meaningless field, catches operator typos).
- **Serialize context after the check allows:** the `HashMap<String, String>` used to build `Context` (counter keys, condition-only values, macro-local placeholders) is written to local state only on the allow path, so `ratelimit.llm_output` always has it when it runs. A denial returns before the write, and the request never reaches the model, so the host does not dispatch `ratelimit.llm_output`.
- **Handlers share `RateLimit`, not a smaller core:** the pre-flight reads the bindings, macro locals, condition and computed-key rules and the interval logs, and the denials read the config. A core holding all of that is `RateLimit` itself, which is already the `Plugin` the factory returns. `CheckHandler` and `ReportHandler` therefore wrap `Arc<RateLimit>` instead of a new extraction.
- **Contain Limitador panics in both handlers:** both calls run inside `catch_unwind(AssertUnwindSafe(...))`, because Limitador 0.14 unwraps condition-evaluation errors. A check panic denies with `ratelimit.check_failed`; a report panic logs, clears the context key, and allows.
- **`is_rate_limited` at check (read-only), `update_counters` at report (unconditional):** `is_rate_limited` does not decrement. `update_counters` always charges the full delta with no retry logic. If the report hook errors, the charge is lost. Errors are transient; the accounting-error log covers auditing.
- **Duplicate-report guard by taking local state:** the report handler takes the context key at the start, before charging; the allow path commits the removal. A second `ratelimit.llm_output` dispatch (accidental double-fire from the host) finds no context, emits an accounting-error log, and returns `allow()` without touching the counter. This path is identical to "output without prior check context".
- **Always `allow()` on `update_counters` failure:** counter errors are transient (Limitador restart, capacity, etc.). Denying a response after the model has already run would be incorrect; the charge is lost but the interaction completes and the accounting-error log records it.
- **Settlement is host-driven and token-only:** the plugin reads `CompletionExtension.tokens` and nothing else. SSE completion, a stream ending without the callback, and a mid-generation disconnect are uncovered; the docs name them as gaps instead of inferring usage.
- **Placement rules for `unit: tokens` match `unit: requests` LLM-input rules:** `llm:` routes and `global` only. The check hook runs in the LLM entity context; placing it on HTTP or tool routes is rejected.

---

## Open Questions

### Resolved During Planning

- *Infer mode from hooks or use an explicit field?* Explicit `unit: requests | tokens` field (user decision). Hooks declare dispatch only; mismatch with `unit` is a load error.
- *Is `missing_usage_charge` always required?* No. Required only when `unit: tokens`; rejected with error when `unit: requests`.
- *What happens on a second `ratelimit.llm_output` dispatch?* Accounting error and allow, counter unchanged. The context is taken at the start of the first report, so the second dispatch follows the absent-context path.
- *Charge on response-policy deny after generation?* Yes. Host must dispatch `ratelimit.llm_output` even when `cmf.llm_output` denies; the model already incurred cost.
- *Does M2 cover SSE completion?* No. The plugin reads `CompletionExtension.tokens` only. A stream that ends without the callback, or a client disconnect mid-generation, is uncharged and documented as a gap.
- *Is the context available at output when the check denies?* Not needed. A denial ends the request before the model, so `ratelimit.llm_output` is never dispatched and the context is discarded with the request.
- *`plugin_ctx` write-back:* confirmed. Rate-limit plugins are forced to `mode: sequential`, so they run through `run_serial_phase`, which commits `local_state` via `store_context` on the allow path. On a blocking denial the phase returns before the commit; the check handler does not write in that path.
- *`ReportHandler` and `on_error: fail`:* the report handler returns `allow()` on every path, so the executor's `on_error` policy is never consulted for it. This is intentional: the hook runs after the model responded, and denying the response would not undo the cost. The factory still requires `on_error: fail` because the check path must deny on failure. Charge failures are logged, not surfaced as violations.

---

## High-Level Technical Design

> *This illustrates the intended approach and is directional guidance, not implementation specification. The implementing agent should treat it as context, not code to reproduce.*

```mermaid
sequenceDiagram
    participant H as Host
    participant E as PolicyEngine
    participant C as CheckHandler (ratelimit.llm_input, unit: tokens)
    participant R as ReportHandler (ratelimit.llm_output, unit: tokens)
    H->>E: invoke ratelimit.llm_input (LLM ext + subject)
    E->>C: handle
    C->>C: resolve all bindings, build Context
    C->>C: is_rate_limited(namespace, ctx, 1)
    alt budget exhausted
        C-->>H: deny 429 + retry_after_seconds
        note over H: request ends before the model runs. No ratelimit.llm_output
    else budget available
        C->>C: serialize full variable map to local_state["ratelimit.context"]
        C-->>H: allow
        note over H: model runs, produces CompletionExtension with total_tokens
        H->>E: invoke ratelimit.llm_output (CompletionExtension)
        E->>R: handle
        R->>R: take local_state["ratelimit.context"] and deserialize
        R->>R: delta = total_tokens ?? missing_usage_charge
        R->>R: update_counters(namespace, ctx, delta)
        R-->>H: allow (always)
    end
```

| `hooks:` | `unit:` | Verdict |
|---|---|---|
| `[ratelimit.llm_input]` | `requests` (default) | OK — request counting, one handler |
| `[ratelimit.llm_input, ratelimit.llm_output]` | `tokens` | OK — token counting, two handlers |
| `[ratelimit.llm_input, ratelimit.llm_output]` | `requests` (default) | Error: "both LLM hooks require `unit: tokens`" |
| `[ratelimit.llm_input]` | `tokens` | Error: "`unit: tokens` requires both hooks" |
| `[ratelimit.llm_output]` | any | Error: requires `ratelimit.llm_input` |
| `[ratelimit.pre_identity]` | `tokens` | Error: "`unit: tokens` requires both LLM hooks" |

---

## Implementation Units

```mermaid
graph TD
    U1 --> U2
    U1 --> U3
    U1 --> U4
    U1 --> U5
    U5 --> U6
    U6 --> U7
    U2 --> U8
    U3 --> U8
    U4 --> U8
    U7 --> U8
    U8 --> U9
```

- U1. **Declare `ratelimit.llm_output` and fix typo**

**Status:** done.

**Goal:** Add the hook constant to `ppe-core` and update the metadata tests.

**Requirements:** R1

**Dependencies:** None

**Files:**

- Modify: `crates/ppe-core/src/ratelimit_hook.rs`
- Modify: `crates/ppe-core/src/lib.rs` (module doc for the hook module)
- Modify: `crates/ppe-core/src/hooks/metadata.rs`
- Modify: `crates/ppe-core/src/revocation/check.rs` (exhaustive hook vector)

**Approach:**

- `HOOK_RATELIMIT_LLM_OUTPUT` is declared with a doc comment describing the post-response dispatch, and the module doc in `crates/ppe-core/src/lib.rs` covers all four hooks.
- In `hooks/metadata.rs` tests: the `RATELIMIT_HOOK_METADATA` and `BUILTIN_HOOK_METADATA` count assertions include the new hook. `HOOK_RATELIMIT_LLM_OUTPUT` is in `every_hook_constant_keeps_its_import_path`, its `CmfHook` family assertion is in `every_builtin_row_names_the_family_its_hooks_carry`, and `a_misspelled_ratelimit_hook_suggests_the_dispatched_one` covers the new hook.
- In `revocation/check.rs`, the exhaustive expected vector includes `("ratelimit.llm_output", INTERNAL)`. `check_points` derives `INTERNAL` from `Unphased`, so no production change.

**Patterns to follow:** `HOOK_RATELIMIT_LLM_INPUT` declaration in the same file.

**Test scenarios:**

- Happy path: `HOOK_RATELIMIT_LLM_OUTPUT` resolves through the hook lookup with family `CmfHook`, entity `ENTITY_LLM`, phase `Unphased`.
- Happy path: a plugin config declaring `hooks: [ratelimit.llm_output]` passes `validate_declared_hooks` (the plugin factory rejects it separately).
- Error path: `a_misspelled_ratelimit_hook_suggests_the_dispatched_one` covers a near-misspelling of the new hook.
- The revocation check-point vector includes `ratelimit.llm_output` as `INTERNAL`.

**Verification:** `cargo test -p praxis-policy-core --lib` passes; the hook count assertions in `metadata.rs` are green.

---

- U2. **Engine dispatch for `ratelimit.llm_output`**

**Status:** done.

**Goal:** The engine dispatches the new hook to the route's `rate_limits:` plugins in list order, with the same structural path as `ratelimit.llm_input`.

**Requirements:** R2

**Dependencies:** U1

**Files:**

- Modify: `crates/ppe-core/src/engine.rs`

**Approach:**

- Add `RateLimitStage::LlmOutput` and map `HOOK_RATELIMIT_LLM_OUTPUT` in `StructuralList::for_hook` (~l.459).
- Add `declares_llm_output_rate_limits: bool` to `RuntimeSnapshot` (struct ~l.956, construction ~l.1739, default ~l.1796), built with `declares_rate_limits_at(HOOK_RATELIMIT_LLM_OUTPUT)`.
- `declares_structural_steps` (~l.1004, called by `has_nothing_to_dispatch`): add the `LlmOutput` arm so the empty-registry gate stays closed for configured output limits.
- Slow path (~l.4552): extend the `PostIdentity | LLMInput` arm to include `LlmOutput`, which already passes `Some(entity_type)` to `rate_limit_entries`.
- Update the `is_rate_limits` doc comment (`engine.rs:476`) so it no longer says "one of the two rate-limit hooks".
- Fix every exhaustive `match` on `RateLimitStage` and `StructuralList::RateLimits(_)` the compiler flags.
- Extend the test limiter factory to register a handler for the output hook. Extend `rate_limit_requests` and `rate_limit_gate_config` so the host-gate tests cover the new stage; the gate fixture declares both LLM hooks for the output case, because a plugin declaring `ratelimit.llm_output` alone is not a valid configuration.

**Patterns to follow:** the `RateLimitStage::LlmInput` arm throughout `engine.rs`.

**Test scenarios:**

Engine dispatch tests use the crate's `test/limiter`. The builtin plugin's token handlers arrive in U5–U7 and are covered end to end in U8.

- Happy path: both LLM hooks run only the plugins declaring them, in `rate_limits:` list order.
- Happy path: a denying `ratelimit.llm_input` stops the list, so later checks in that sequence do not run. The host skipping the output call is the R10 contract, not engine state.
- Edge case: a config with no token limiter lets `ratelimit.llm_output` through with nothing dispatched, and `has_hooks_for` is false.
- Edge case: a per-step `config:` override selects its own instance for the output hook.
- Edge case: `replace_inherited: true` drops the global output plugin and only the route's step runs. The load-time `rate_limits_replaced_inherited` warning is covered by the existing rate-limit warning test.
- Integration: `invoke_by_name`, typed `invoke`, and `invoke_named` all run the new arm.
- Regression: the host-gate vectors include the output hook, so unregistration, override survival, and removal coverage applies to it too.

**Verification:** `cargo test -p praxis-policy-core --lib` passes; existing `ratelimit.llm_input` and `pre/post_identity` dispatch tests are unchanged.

---

- U3. **Config-load placement for `unit: tokens` plugins**

**Status:** done.

**Goal:** Extend `validate_rate_limits` to recognize `ratelimit.llm_output` and cover token-mode placement with regression tests.

**Requirements:** R7

**Dependencies:** U1

**Files:**

- Modify: `crates/ppe-core/src/config.rs` (validation and tests)

**Approach:**

- A token plugin declares `ratelimit.llm_input`, so the existing `llm_input` placement check already accepts it at LLM routes and global and rejects it elsewhere.
- `validate_rate_limits` (`config.rs` ~l.2874) recognizes only `pre_identity`, `post_identity`, and `llm_input` as rate-limit hooks. Add `llm_output` to that set, and apply the same non-LLM placement rejection to it. Without this, a plugin declaring only `ratelimit.llm_output` fails at parse time with "declares no rate-limit hook" and never reaches the plugin factory's `Mode::select` rejection (U5), making that error unreachable.

**Patterns to follow:** existing `llm_input` placement check in `validate_rate_limits`.

**Test scenarios:**

- Happy path: `unit: tokens` plugin accepted at `global`, `global.defaults.llm`, `llm:` route, group with `llm:` route.
- Error path: `unit: tokens` plugin rejected on `tool:` route, `resource:` route, `global.defaults.http`.
- Error path: a plugin declaring only `ratelimit.llm_output` passes `validate_rate_limits`; the plugin factory (`Mode::select`, U5) is what rejects it.
- Error path: a plugin declaring `ratelimit.llm_output` under a non-LLM scope is rejected with the same placement message as `llm_input`.
- Regression: existing `Stage::LlmInput` and `Stage::PreIdentity` / `Stage::PostIdentity` placement tests unchanged.

**Verification:** `cargo test -p praxis-policy-core --lib` passes.

---

- U4. **Visitor**

**Status:** done.

**Goal:** The visitor counts `unit: tokens` plugins as reachable via `rate_limits:` and rejects `run()` naming them.

**Requirements:** R2 (reachability)

**Dependencies:** U1

**Files:**

- Modify: `crates/ppe-apl-runtime/tests/dispatch_mode_e2e.rs` (tests only). `crates/ppe-apl-runtime/src/visitor.rs` needs no change: `is_rate_limit_hook` reads `RATELIMIT_HOOK_METADATA`, which now covers the new hook.

**Approach:**

- No logic change. Add tests beside the existing `llm_input` reachability cases.

**Test scenarios:**

- Happy path: a `unit: tokens` plugin declaring both LLM hooks and reached only by `rate_limits:` loads at global, the LLM default, an LLM group and an `llm:` route with no narrowed/unreachable alarm.
- Happy path: an output-only plugin reached by `rate_limits:` loads the same way, proving `is_rate_limit_hook` covers the new hook on its own.
- Error path: `run(token-limit)` and `run(model-output)` fail with "List it under `rate_limits:`".
- Regression: existing `ratelimit.llm_input` and pre/post-identity visitor tests unchanged.

**Verification:** `cargo nextest run -p praxis-policy-apl-runtime` passes.

---

- U5. **Plugin config: `AccountingUnit`, `unit`, `missing_usage_charge`, cross-validation**

**Status:** done.

**Goal:** `RateLimitConfig` gains `unit` and `missing_usage_charge`; `Stage` stays a dispatch point; `Mode::select` enforces unit/hooks consistency.

**Requirements:** R3, R4, R8

**Dependencies:** U1

**Files:**

- Modify: `crates/builtins/src/plugins/ratelimit/config.rs`
- Modify: `crates/builtins/src/plugins/ratelimit/handler.rs` (`check_stage_bindings`)
- Modify: `crates/builtins/src/plugins/ratelimit/factory.rs` (`RateLimit::new` signature)

**Approach:**

- Add `AccountingUnit { Requests, Tokens }` with `#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq)]` and `#[serde(rename_all = "lowercase")]`.
- Add `#[serde(default)] pub unit: AccountingUnit` to `RateLimitConfig`.
- Add `#[serde(default)] pub missing_usage_charge: Option<NonZeroU64>`.
- Keep `Stage` as `PreIdentity | PostIdentity | Llm`; do not add a token variant. `Stage::from_hooks` maps both `ratelimit.llm_input` and `ratelimit.llm_output` to `Llm`, collects the distinct dispatch points, and rejects multiple dispatch points and any `cmf.*` hook.
- Add `Mode::select(hooks, unit) -> Result<Mode, String>` combining the axes. `Mode` holds the `stage`; `unit` is used only to validate the combination. Accepted combinations:
  - `PreIdentity` / `PostIdentity` require `Requests`;
  - `Llm` + `Requests` requires exactly `{ratelimit.llm_input}`;
  - `Llm` + `Tokens` requires exactly `{ratelimit.llm_input, ratelimit.llm_output}`.
- Add hook/unit cross-validation errors in `Mode::select`:
  - `unit: Requests` with both LLM hooks declared → "both LLM hooks require `unit: tokens`"
  - `unit: Tokens` without both hooks → "`unit: tokens` requires both `ratelimit.llm_input` and `ratelimit.llm_output`"
  - `ratelimit.llm_output` without `ratelimit.llm_input` → rejected by `Mode::select`, checked before the `unit` rules, with "`ratelimit.llm_output` requires `ratelimit.llm_input` and `unit: tokens`"
- Add `RateLimitConfig::accounting() -> Result<Accounting, String>` for the fallback rules; on success it carries the resolved `NonZeroU64` for token mode:
  - `unit: Tokens` + `missing_usage_charge.is_none()` → "`missing_usage_charge` is required when `unit: tokens`"
  - `unit: Requests` + `missing_usage_charge.is_some()` → "`missing_usage_charge` requires `unit: tokens`"
- `RateLimit::new` runs `RateLimitConfig::validate`, then `Mode::select`, then `accounting`. The order reports a hook mismatch before a missing fallback.
- `build_step_overrides` builds each override instance from the merged config, so `Mode::select` also guards a step `config:` override that changes `unit`.
- `check_stage_bindings` takes the selected `Mode`: identity-derived bindings are allowed (available at input time). In every mode, reject any binding under `llm.output.` or its legacy alias `completion.` with an error that bindings resolve before the response, because the model has not responded when they are read. Note in docs that `llm.output.tokens.*` are unavailable at input time.

**Patterns to follow:** `Stage::from_hooks` and `RateLimitConfig::validate()` in the same file; `AccountingUnit` mirrors the serde pattern of other enums in the builtins crate.

**Test scenarios:**

- Happy path: `unit: tokens` with both hooks and a `missing_usage_charge` parses and validates.
- Happy path: `unit: requests` (default, field absent) with a single `ratelimit.llm_input` hook parses and validates; no `missing_usage_charge` needed.
- Error path: `hooks: [ratelimit.llm_input, ratelimit.llm_output]` with no `unit:` (defaults to `requests`) → "both LLM hooks require `unit: tokens`".
- Error path: `unit: tokens` + `hooks: [ratelimit.llm_input]` → "`unit: tokens` requires both hooks".
- Error path: `unit: tokens` + `hooks: [ratelimit.pre_identity]` → "`unit: tokens` requires both hooks".
- Error path: `unit: tokens` + both hooks + no `missing_usage_charge` → `accounting` error.
- Error path: `unit: requests` + `hooks: [ratelimit.llm_input]` + `missing_usage_charge` set → `accounting` error.
- Error path: `hooks: [ratelimit.llm_output]` alone → rejected by `Mode::select` regardless of `unit`.
- Error path: a binding under `llm.output.` or `completion.` → load error, in token and request modes.

**Verification:** `make check` clean; inline config unit tests pass.

---

- U6. **Plugin handler: shared pre-flight, `CheckHandler`, `ReportHandler`**

**Status:** done.

**Goal:** Implement the Check/Report logic for token mode with duplicate-report guard.

**Requirements:** R5, R6

**Dependencies:** U5

**Files:**

- Modify: `crates/builtins/src/plugins/ratelimit/handler.rs`

**Approach:**

- Split the `internal_handle` pre-flight into two `RateLimit` methods: `resolve_values` builds the flat variable map (bindings plus macro-local placeholders), and `check_context` evaluates conditions and computed keys and builds the Limitador `Context` from it. `internal_handle` calls both in a row; `CheckHandler` serializes the map between them, so no copy of it is kept. `CheckHandler` and `ReportHandler` hold an `Arc<RateLimit>`; the token factory resolves `missing_usage_charge` to `NonZeroU64` and passes it to `ReportHandler`. Keep existing `HookHandler<HttpHook>` and `HookHandler<CmfHook>` for `Stage::Llm` as thin adapters, unchanged.
- Add `CheckHandler` (`HookHandler<CmfHook>`) in token mode:
  1. Run the same pre-flight as `internal_handle`: build the capability-filtered bag, resolve every binding (deny on a missing or non-string attribute), add macro-local placeholders, evaluate `matching_conditions`, and run `check_computed_counter_keys`. This yields the Limitador `Context` and the full resolved values map.
  2. `catch_unwind(AssertUnwindSafe(|| limiter.is_rate_limited(&namespace, &ctx, 1)))`.
  3. Error or panic → `deny_check_failed` (503, `ratelimit.check_failed`) with the interval-log treatment; return without writing local state.
  4. Rate limited → `PluginResult::deny(violation with 429 + retry_after_seconds)`; return without writing local state.
  5. Ok → serialize the `HashMap<String, String>` used to build `Context` (counter keys, condition-only values, macro-local placeholders) as a JSON object → `plugin_ctx.local_state["ratelimit.context"]`.
  6. `PluginResult::allow()`.
- Add `ReportHandler` (`HookHandler<CmfHook>`) in token mode. Its only input is `CompletionExtension.tokens`; it does not inspect lifecycle state:
  1. Read and remove `plugin_ctx.local_state["ratelimit.context"]`; deserialize the JSON object into `HashMap<String, String>` and rebuild `Context` with `.into()`.
  2. If absent or malformed → interval-logged accounting error → `allow()`.
  3. `delta = extensions.completion.as_ref().and_then(|c| c.tokens.as_ref()).map(|t| u64::from(t.total_tokens)).filter(|total| *total > 0).unwrap_or(missing_usage_charge.get())`.
  4. If no positive token total was found → interval-logged warn that names `missing_usage_charge` and carries the charged amount as a field.
  5. `catch_unwind(AssertUnwindSafe(|| limiter.update_counters(&namespace, &ctx, delta)))`; error or panic → interval-logged accounting error. The key was removed in step 1, so returning allow commits the removal and prevents a retry from re-charging.
  6. Always `PluginResult::allow()`; errors and panics are contained, so `on_error` is not consulted.

**Patterns to follow:** the full `internal_handle` pre-flight (bag, bindings, macro locals, `matching_conditions`, `check_computed_counter_keys`) and `deny_check_failed`; `IntervalLog` for rate-limited error logging; the existing `catch_unwind` pattern for Limitador condition panics (`handler.rs:514-543`).

The pre-flight is transitional. The Limitador upgrade tracked in #325 makes condition and counter evaluation fallible and removes this duplicate CEL pass; `CheckHandler` then calls `is_rate_limited` directly.

**Test scenarios:** covered in U8.

**Verification:** `make check` clean.

---

- U7. **Factory: wire token mode**

**Status:** done.

**Goal:** The factory builds one `RateLimit` and registers `CheckHandler` and `ReportHandler` on their respective hooks.

**Requirements:** R3

**Dependencies:** U6

**Files:**

- Modify: `crates/builtins/src/plugins/ratelimit/factory.rs`

**Approach:**

- `RateLimit::new` parses and validates `RateLimitConfig` once and keeps the selected `Mode` and the resolved `Accounting`. The factory reads both back from the built `RateLimit` to choose its handlers, so it neither re-parses the config nor selects the mode again.
- Add the `(Stage::Llm, Accounting::Tokens(charge))` arm in `create`, where `charge` is the already-resolved `NonZeroU64`: share the `Arc<RateLimit>`, register `CheckHandler` on `HOOK_RATELIMIT_LLM_INPUT` as `TypedHandlerAdapter::<CmfHook, _>` and `ReportHandler` on `HOOK_RATELIMIT_LLM_OUTPUT` as `TypedHandlerAdapter::<CmfHook, _>`. Return `PluginInstance` with two handler entries.
- Extend the factory unit test: the token-mode arm registers exactly two handlers on the two hook names.

**Patterns to follow:** `Stage::Llm` arm in the same file.

**Verification:** `make check` clean; factory unit tests pass.

---

- U8. **Tests**

**Status:** done.

**Goal:** Cover the full token-accounting behavior and all load-time validation paths.

**Requirements:** R3, R4, R5, R6, R7, R8, R10, R11

**Dependencies:** U2, U3, U4, U7

**Files:**

- Modify: `crates/builtins/tests/ratelimit/main.rs`

**Approach:** Use `invoke_named::<CmfHook>("ratelimit.llm_input", ...)` and `invoke_named::<CmfHook>("ratelimit.llm_output", ...)` with `meta` entity `llm`/`<model>`, `LLMExtension.model_id`, resolved subject, and `CompletionExtension` with token counts.

**Test scenarios:**

Runtime:

- Budget exhausted at check → denied 429 with `retry_after_seconds`.
- Check allows → output reports `total_tokens`; next check reflects reduced budget.
- `missing_usage_charge` applied when `extensions.completion.tokens` is `None` or `total_tokens` is zero; interval-logged warn fires.
- Context carry: context resolved at input is reused at output; counter decremented by the correct amount.
- Output without prior check context → allow, tracing warn, counter unchanged.
- Duplicate dispatch: `ratelimit.llm_output` called twice for the same request; second call → warn, counter unchanged (not double-charged).
- Settlement outcomes (one case each):
  - Upstream failure: host does not dispatch output → counter unchanged.
  - Response-policy deny after generation: output dispatched → counter decremented.
  - Stream / cancel: output dispatched → counter decremented.

Load failures:

- `hooks: [ratelimit.llm_output]` alone — always rejected.
- Any `cmf.*` hook in the hooks list.
- `hooks: [ratelimit.llm_input, ratelimit.llm_output]` with no `unit:` → "both LLM hooks require `unit: tokens`".
- `hooks: [ratelimit.llm_input]` with `unit: tokens` → error.
- `unit: tokens` without `missing_usage_charge` → error.
- `unit: requests` with `missing_usage_charge` set → error.
- A binding under `llm.output.` or `completion.` → error, in token and request modes.
- A step `config:` override that changes `unit` incompatibly with the base plugin's `hooks:` → load error.

Regression:

- Existing `Stage::Llm` (request-count, delta=1) tests pass unchanged.
- Existing `Stage::PreIdentity` and `Stage::PostIdentity` tests pass unchanged.

**Verification:** `cargo test -p praxis-policy-builtins --features experimental-ratelimit` passes; no assertion weakened or removed.

---

- U9. **Docs and settlement contract**

**Goal:** Every user-facing surface describes the token accounting mode, `unit:`, `missing_usage_charge`, and the host dispatch contract.

**Requirements:** R9

**Dependencies:** U8

**Files:**

- Modify: `docs/content/guides/rate-limiting.md` (new section), `docs/content/reference/builtins.md`, `docs/content/reference/configuration.md`, `docs/content/concepts/pipeline.md` (hook table), `crates/builtins/src/plugins/ratelimit/README.md`, `docs/proposals/00134_limitador-rate-limit-plugin.md`, `CHANGELOG.md`

**Approach:**

- **Rate-limiting guide:** add a "Token-denominated rate limiting" section with the demo config (`unit: tokens`, `missing_usage_charge`, both hooks), the settlement lifecycle table (normal, missing usage, stream, disconnect, cancel, upstream failure, denied input check / pre-model deny, response-policy deny), `missing_usage_charge` rationale, and placement rules.
- **Host contract:** document the full dispatch contract from R10: dispatch after generation even when `cmf.llm_output` denies; skip when the model never ran (upstream failure, denied input check, pre-model policy deny); dispatch on stream / disconnect / cancel only if the response phase was reached; carry the same `MetaExtension` as input or the engine denies with `UnidentifiedRequest`. Thread the plugin context table from the input dispatch to the output dispatch; a report without it is logged and uncharged.
- **Pipeline:** add `ratelimit.llm_output` to the hook table with its phase and entity.
- **Proposal:** amend M2 section (Check/Report with token delta, `unit` field, `missing_usage_charge`).
- **CHANGELOG:** an Added entry for `unit: tokens`, `ratelimit.llm_output`, and `missing_usage_charge`. No issue or PR links.

**Test expectation:** the YAML blocks in the new section parse under both default and all-feature builds.

**Verification:** `make doc` clean; `make lint` clean; no process or tracking references in added lines.

---

## System-Wide Impact

- **Interaction graph:** `StructuralList::for_hook` now serves four rate-limit hook names. The APL visitor's `is_rate_limit_hook` gains coverage automatically via `RATELIMIT_HOOK_METADATA`.
- **Error propagation:** counter errors never reach the host. The report handler always returns allow.
- **State lifecycle risks:** context state lives in `plugin_ctx.local_state` for the duration of one request (from `ratelimit.llm_input` to `ratelimit.llm_output`). The duplicate-report guard takes it before the first charge. If the report hook is never dispatched (upstream failure), the stale entry is discarded with the request context.
- **API surface:** new public items are `HOOK_RATELIMIT_LLM_OUTPUT` (hook constant), `AccountingUnit` enum, and `missing_usage_charge` on the config type. Existing public items are unchanged.
- **Unchanged invariants:** APL semantics, `Decision::Deny`, `run()` dispatch, `authentication:`, and all `unit: requests` behavior and messages.

---

## Risks & Dependencies

| Risk | Mitigation |
|------|------------|
| `plugin_ctx.local_state` writes not committed on the serial rate-limit path | Confirmed during planning: `run_serial_phase` commits on allow and returns before the commit on a blocking denial. The U8 assertion guards the allow path. |
| Host dispatches `ratelimit.llm_output` without a prior `ratelimit.llm_input` | Absent-context path: warn and allow; counter unchanged |
| Host double-fires `ratelimit.llm_output` | Duplicate-report guard: context taken before the first charge; second dispatch is warn + allow |
| `update_counters` failure silently loses a charge | Accounting-error log covers auditing; always-allow is intentional (model already responded) |
| Limitador panics on condition evaluation | Both handlers wrap the calls in `catch_unwind`; check → `ratelimit.check_failed`, report → log, clear context, allow |
| `unit: tokens` on a pre-identity or post-identity plugin | Rejected at load by cross-validation: "requires both `ratelimit.llm_input` and `ratelimit.llm_output`" |
| Existing configs break when `missing_usage_charge` becomes a recognized field | Field is `Option`, default `None`; absent in `unit: requests` configs; no parse failure |
| New test cases added to the existing binary exceed acceptable link time | Extend `crates/builtins/tests/ratelimit/main.rs`; no new binary |

---

## Conventions (apply to every unit)

From `docs/dev/conventions.md`, `.claude/CLAUDE.md`:

- **Comments say why, not what.** Runtime narration goes in `tracing` calls. Comment only non-obvious constraints or invariants.
- **Short and plain.** Rustdoc, comments, CHANGELOG prose and commit subjects are one or two sentences each. No em dashes.
- **No process or tracking references in durable text.** Code, test names, assertion messages, docs and CHANGELOG carry no plan, issue or PR IDs. Grep added lines before each commit.
- **Tests:** put the explanation in the assertion message, not in an inline comment.
- **File layout:** every new source file starts with the SPDX and copyright header; `mod.rs` style in `crates/builtins`.
- **Lints:** add no new violations; suppress at the narrowest scope, with a `reason`; `dead_code` is denied.
- **Commits:** short Conventional Commit subjects; always `git commit -s`; no AI tool trailers or co-authors.

---

## Sources & References

- Issue: `ratelimit/limitador` Check/Report [#336](https://github.com/praxis-proxy/policy/issues/336)
- Tokenomics proposal: `docs/proposals/00121_tokenomics.md` (or `praxis-proxy/enhancements`)
- Prior plan: `docs/plans/2026-10-30-001-feat-ratelimit-identity-stage-hooks-plan.md`
- Related code: `crates/ppe-core/src/engine.rs`, `crates/ppe-core/src/ratelimit_hook.rs`, `crates/builtins/src/plugins/ratelimit/`
