<!--
SPDX-License-Identifier: Apache-2.0
Copyright (c) 2026 Praxis Contributors
-->

# Safety invariants

PPE's core promise is that every degraded path resolves to deny, or to
the configured default, and never fails open. This document is that
promise as a list of testable claims. The suite that pins them is the
fault-injection catalog: a plugin and a PDP resolver that can panic,
return an error, or hang, driven across every seam.

A claim that is only a comment is not an invariant. Each item below
names the test that fails if the claim is violated.

## Containment versus halt

A panic, error, or timeout is **contained** when it does not unwind
`Executor::execute` / `evaluate_effects` and is routed through the
configured error policy. Whether the pipeline then **halts** follows
`PluginMode::can_block`, the same rule that already governed error and
timeout before panic was contained in every phase:

| Mode | `can_block` | `on_error: fail` on panic / error / timeout |
| --- | --- | --- |
| Sequential, Concurrent | yes | **Deny**, violation code `plugin_panic` / `plugin_error` / `plugin_timeout` |
| Transform, Audit | no | Continue; the failure is recorded on `PipelineResult.errors` |
| Fire-and-forget | no | The pipeline has already allowed; `wait_for_background_tasks` records a panic. Error and timeout are logged on the task and do not change the verdict |

That difference is deliberate. Transform and audit cannot halt: a
redactor or a logger that panics must not become an enforcement point,
and must not skip the rest of the pipeline by unwinding. **A transform
that fails under `on_error: fail` therefore continues with the original,
unredacted payload** — the panic, error, timeout, or unreadable result
is recorded on `PipelineResult.errors`, `payload_modified` stays false,
and later phases see the bytes the redactor did not rewrite. That is
the configured non-blocking policy, not a fail-open hole in sequential
enforcement. Fire-and-forget cannot block by construction. Sequential
and concurrent *are* enforcement points, so fail-closed means deny.

There is no `PluginMode::Ref`. Audit is the read-only serial phase,
dispatched through `run_ref_phase`. Containing panics there is the
audit cell.

`Disabled` is not a dispatch phase. `group_by_mode` skips it.

## Claims

**I1. A plugin panic is contained in every dispatch phase.** It does not
unwind `execute()`. Sequential and concurrent with `on_error: fail`
deny with code `plugin_panic`. Transform and audit continue and record
code `panic`. A transform failure leaves the original payload in place
(`payload_modified` is false). Fire-and-forget allows; after
`wait_for_background_tasks` the panic is an error, not a test unwind. A
sequential panic under `on_error: ignore` still runs later audit; a
sequential panic under `on_error: fail` does not.
Tests: `plugin_fault_catalog_asserts_the_safe_verdict`,
`a_contained_serial_panic_under_ignore_still_runs_audit`,
`a_serial_fail_panic_does_not_run_audit`,
`a_transform_fail_panic_keeps_the_original_payload`, and
`a_contained_serial_panic_keeps_prior_local_state` in
`crates/ppe-core/tests/safety_invariants.rs`.

**I2. A plugin error is fail-closed in blocking phases.** Sequential and
concurrent with `on_error: fail` deny with code `plugin_error`.
Transform and audit continue and record the error. Fire-and-forget
allows.
Same catalog.

**I3. A plugin timeout is fail-closed in blocking phases.** Sequential
and concurrent with `on_error: fail` deny with code `plugin_timeout`.
Transform and audit continue and record code `timeout`. Fire-and-forget
allows.
Same catalog.

**I4. `on_error: ignore` and `on_error: disable` are the configured
default for that plugin.** They continue in concurrent (and, for
panic/error/timeout, in serial, transform, and audit). Disable marks the
plugin so it is not dispatched again. Two outcomes are not failures that
`on_error` decides about, and deny in a blocking phase whatever it says: a
plugin that returns `PluginError::Violation` has denied, and a concurrent
plugin whose task is lost gave no answer.
Tests: the concurrent nine-cell matrix in `crates/ppe-core/src/executor.rs`
(`a_concurrent_*_under_ignore_*`, `a_concurrent_*_under_disable_*`) and
`a_concurrent_plugin_whose_task_is_lost_denies` in the same file,
`an_error_that_reports_a_denial_is_a_denial` in
`crates/ppe-core/src/engine.rs`, and
`plugin_ignore_and_disable_do_not_halt_serial_transform_or_audit` in
`crates/ppe-core/tests/safety_invariants.rs`.

**I5. `OnError` defaults to `Fail`.** An unset `on_error` is fail-closed.
Pinned by `#[default]` on `OnError` and by `omitted_on_error_in_yaml_is_fail`
in `crates/ppe-core/tests/safety_invariants.rs`.

**I6. An empty plugin list allows.** No plugin means nothing denied.
Test: `empty_plugin_list_allows` in `crates/ppe-core/tests/safety_invariants.rs`.

**I7. A PDP panic, error, or timeout is a deny.** The evaluator spawns
the resolver call with a 30s budget (`PDP_EVALUATE_TIMEOUT`) around the
resolver future itself, so a timeout drops the call rather than
detaching a hung task. Panic and timeout become `PdpError::Dispatch`;
the `Effect::Pdp` arm already maps that to `Decision::Deny`. The control
(`InjectedFailure::None`) allows.
Test: `pdp_fault_catalog_asserts_the_safe_verdict` in
`crates/ppe-apl-core/tests/safety_invariants.rs`, driven once per shipped
dialect so a new dialect without a cell fails to compile.

**I8. CEL eval errors default to deny.** `CelResolver`'s `OnError`
defaults to `Deny`. `on_error: allow` is an operator-chosen default for
runtime eval errors only; compile errors still deny. No CEL or OPA
decision produced by an error is cacheable, so a decision cache never
extends an `on_error: allow` fallback past the request that hit the error.
Test: `membership_on_absent_key_denies_but_empty_set_evaluates` and
`error_decisions_are_not_cacheable` in
`crates/builtins/src/pdps/cel/resolver.rs`, `error_decisions_are_not_cacheable`
in `crates/builtins/src/pdps/opa/resolver.rs`, and the missing-attribute cells
below.

**I9. A missing attribute is not an allow.** Each shipped dialect's
verdict may be deny-by-eval-error, deny-by-default, or a dispatch error;
none of those is `Allow`. The cell pins the allowlist row
`missing-subject-id` (Cedar dispatch error, CEL eval error, OPA default
deny), not merely that the verdict is not allow.
Test: `every_dialect_missing_attribute_is_not_allow` in
`crates/ppe-pdp-diff/src/safety.rs`.

**I10. Malformed config does not start an engine.** An unknown key, a
misspelled block, or unparseable YAML fails the load. No request is
allowed because no engine is running that config.
Test: `malformed_config_fails_the_load` in
`crates/ppe-core/tests/safety_invariants.rs` (unknown key, misspelled
`pluginss:`, unparseable YAML).

**I11. Malformed PDP policy is not an allow.** Garbage Cedar, CEL, or
OPA text yields deny or dispatch error, not permit. Cedar is a dispatch
error; CEL is a compile error; OPA is compile or dispatch.
Test: `every_dialect_malformed_policy_is_not_allow` in
`crates/ppe-pdp-diff/src/safety.rs`.

**I12. Adding a dispatch phase without a catalog cell fails the build.**
`PluginMode` matches in `is_dispatch_phase`, `group_by_mode`,
`all_plugin_modes`, and `expected_plugin_verdict` are exhaustive inside
`ppe-core`. That compile-time match is the guard.
`plugin_fault_catalog_every_dispatch_mode_has_a_non_allow_cell` then
asserts that every dispatched mode has at least one injected failure
that is not Allow, so a new phase cannot land as all-Allow.

**I13. Adding a shipped PDP dialect without a catalog cell fails the
build.** `ppe-pdp-diff::drivers::Dialect::all` and the safety catalog
match on `Dialect` are exhaustive. The facade test
`every_builtin_pdp_kind_is_in_the_differential_harness` still requires
the dialect on `HARNESS_PDP_KINDS`. AuthZen and NeMo are
`PdpDialect` variants without an in-tree resolver; they are not shipped
harness dialects.

**I14. Both rate-limit hooks fail closed in each dispatch mode.**
`ratelimit.pre_identity` and `ratelimit.post_identity` have one cell per
dispatch mode:

| Hook | `dispatch: policy` | `dispatch: hooks` |
| --- | --- | --- |
| `ratelimit.pre_identity` | runs the request's `rate_limits:` list; a limiter deny is returned unchanged; a step whose override instance is missing, or whose limiter is turned off after the load, denies `ratelimit.unavailable` (503) | `rate_limits:` fails the load; a plugin on the hook runs by its own `conditions:` |
| `ratelimit.post_identity` | the same, for the route the request matched | the same as pre-identity |

`ratelimit/limitador` refuses `on_error` other than `fail` and `mode` other
than `sequential` at load, in both modes, so no I4 configured default can
admit a request the limiter did not check. If Limitador returns a condition evaluation
error, the plugin denies with `ratelimit.check_failed` (503) before any
counter changes. This also applies to conditions that use `limit` metadata.
Tests: `a_rate_limit_denial_returns_the_plugin_violation_unchanged` and
`an_override_config_the_factory_rejects_fails_the_load` in
`crates/ppe-core/src/engine.rs`; `a_typed_policy_scope_is_rejected_in_hook_mode`
in `crates/ppe-core/src/config.rs`;
`on_error_other_than_fail_and_non_sequential_modes_fail_to_load`,
`a_condition_evaluation_error_denies_as_check_failed`,
and `a_missing_client_address_denies_before_any_counter_changes` in
`crates/builtins/tests/ratelimit/main.rs`.

`quota/limitador` refuses the same `on_error` and `mode` values at load,
on its own entry and in a route `plugins:` override.
Tests: `a_mode_or_on_error_that_cannot_enforce_fails_the_factory` in
`crates/builtins/src/plugins/quota/factory.rs` and
`a_quota_that_cannot_enforce_fails_the_load` in
`crates/builtins/tests/quota/main.rs`.

**I15. A failed `credential_bind:` step never releases a credential.** A
selected step in `concurrent` mode that errors, panics, hangs past its
timeout, is disabled or is no longer registered denies with
`credential.bind_unavailable` (503), and no header value is returned. A step
listed in `sequential`, `transform` or `disabled` mode, or with `on_error`
other than `fail` on a `concurrent` one, fails the load. If a host registers
the plugin of a `concurrent` step again with another mode or `on_error`, the
bind denies with the same code. `audit` and `fire_and_forget` steps observe, so
their failure changes no outcome.
Tests: `an_enforcing_step_that_fails_refuses_the_bind`,
`a_missing_enforcing_step_refuses_and_a_missing_observer_does_not`,
`an_enforcing_step_registered_again_must_still_be_able_to_refuse` and
`a_bind_step_that_cannot_enforce_or_observe_safely_is_refused` in
`crates/ppe-core/tests/assertions_e2e.rs`.

## Catalog

Plugin axis, `on_error: fail`, one cell per
`{Sequential, Transform, Audit, Concurrent, FireAndForget}` ×
`{panic, error, timeout, wrong-type}`
plus a `None` control per mode. Each cell asserts the decision (deny
with a named code, or continue with a named record, or allow plus the
background-task observation), not merely that no allow was returned.
Audit discards handler results, so `WrongType` is allow there.

PDP axis, one cell per `{cedar, cel, opa} × {panic, error, timeout}`
plus a `None` control, missing-attribute, and malformed policy.

Rate-limit axis, one cell per
`{ratelimit.pre_identity, ratelimit.post_identity} × {policy, hooks}`, as
I14 lists.

Credential-bind axis, one `concurrent` cell per
`{error, hang, panic, disabled, unregistered}`, as I15 lists.

## What is not an invariant

CEL `on_error: allow` fails *open* for runtime eval errors because the
operator configured that default. The invariant is "deny or the
configured default", not "deny always".

A fire-and-forget plugin cannot change a verdict that has already been
returned. A hang there is bounded by the per-plugin timeout inside the
spawned task; it does not hold the request.

APL predicates treat a missing attribute as `false`. That is not a
permit: a `when` that does not match simply does not fire. A deny rule
that does match still denies. Missing-attribute *PDP* behaviour is I9.
