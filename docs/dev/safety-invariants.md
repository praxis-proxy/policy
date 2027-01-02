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

A wider claim (decision-point-denial): If a decision point denies, or its call
fails, PPE does not let the request go on. The `on_deny` steps can change the
reason or ask for an approval first, but even an approval does not undo the
denial.
Tests: `a_policy_decides_as_its_steps_say` in
`crates/ppe-apl-core/src/evaluator/policy_tests.rs`;
`a_decision_point_that_fails_denies_the_request` and
`a_decision_point_that_never_ends_denies_the_request` in
`crates/ppe-apl-runtime/tests/end_to_end_route.rs`;
`only_the_same_question_is_answered_from_the_cache` in
`crates/ppe-core/src/pdp/decision_cache/wrapper.rs`.
Limits: the `on_deny` steps do not run if the call fails. With a setting of its
own, such as `on_error: allow`, a decision point can answer its own errors and
its own time limit with an allow, and PPE goes by that. With a `cache:`, PPE
can use an earlier answer to the same question until its time is up. Whether a
decision point decides rightly is not covered. The limits at the start of [How
a policy decides](#how-a-policy-decides) also apply.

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

## Proved claims, and claims with a wider search

These say what holds for every input, or for many random ones, instead of for one
fault at a time. Each says how it is backed:

- **Proved**: Verus proves the contract of the named function for every input.
  `make prove` checks it, and a CI job reports it. What the proofs believe
  without proving is listed in `verification/trusted.toml`, with a test for each
  entry.
- **Tests**: the main tests.
- **Checked on a model**: TLC checked every state of a small model.

The name in brackets after a title is a folder in `verification/broken/`. It
holds broken versions of PPE, and each must fail a proof or a test of that
claim.

### What a plugin result can change

A plugin returns a copy of the request's extensions, and one function, `apply`,
decides which of its changes the request takes. The limits below hold for I17,
I33 and every claim that `apply` proves:

- They cover an engine that is set up once: its plugins are registered in code,
  its policy, if it has one, is loaded, and neither changes after that. They do
  not cover an application that runs policy steps through code of its own.
- They cover the extensions that a plugin returns. Other code applies an
  identity or delegation result that a plugin returns as a payload, and what an
  assertion, a `taint` or a `restrict` step adds. Only I23 and I24 say something
  about such a result, and only about a delegation. Extensions returned by a
  revocation check, a metadata source, a `delegate` step or an elicitation step
  do not reach the rest of the request.
- A change takes effect only if the whole update is accepted, the plugin is in
  a mode that can modify, and it let the request go on.
- That the function gets the permissions of the right plugin, and that its
  result is what later plugins and the host see, is tested, not proved. The
  tests are listed under I17 and I33.

**I16. Some slots never change.** (slots-without-a-grant) No plugin result
changes the request, agent, MCP, completion, provenance, LLM, LLM request,
framework or `meta` slots.
Proved: `fn apply` in `crates/ppe-core/src/extensions/update.rs`.
Limits: That no slot can change behind its pointer is checked by `make prove`,
by reading the types.

**I17. Only the registration and the policy give a plugin power.** (own-grants)
PPE decides which changes to accept from the extensions a plugin returns by
that plugin's own registration and the capabilities the policy gives it. What
the plugin says about itself, a write token it returns, and what other plugins
hold make no difference.
Tests: `a_registered_plugin_holds_only_what_its_own_registration_grants` in
`crates/ppe-core/src/executor.rs`;
`only_what_the_policy_gives_counts_however_a_plugin_is_installed` and
`a_write_token_is_neither_needed_nor_enough` in
`crates/ppe-core/src/engine.rs`;
`routes_that_share_a_plugin_do_not_share_its_capabilities` in
`crates/ppe-core/tests/plugin_authority_e2e.rs`;
`route_capabilities_hold_beside_route_settings` in
`crates/ppe-apl-runtime/tests/capability_gating.rs`.
Limits: It does not describe how the parts of a policy combine into the
capabilities that a plugin holds. A host that registers a plugin in code
supplies its capabilities itself. I34 covers an application that merges a
plugin's extensions on its own.

**I18. Labels only grow.** (labels) Without `append_labels`, labels never
change. With it, labels can only be added. An update from a plugin holding
`read_labels` that returns a security slot missing a label is rejected. Leaving
the slot out removes nothing.
Proved: `fn apply` in `crates/ppe-core/src/extensions/update.rs`.
Limits: A `taint` step and loaded session labels add labels through other code.

**I19. Secret headers stay.** (headers) Without `write_headers`, headers never
change. With it, headers may be replaced, except request headers marked secret.
Proved: `fn apply` in `crates/ppe-core/src/extensions/update.rs`.
Tests: `a_header_lookup_folds_only_ascii_case` in
`crates/ppe-core/src/extensions/http.rs`;
`every_secret_header_of_one_contract_is_marked` in
`crates/ppe-core/src/assertions/apply.rs`.
Limits: Only a header that an assertion fills from a `secret.*` source is
marked. A plugin with `write_headers` can replace any other, including the
client's own `Authorization`. An application that builds a new HTTP slot for a
later hook must copy the marks. A name that only looks like a marked one,
because it uses a non-ASCII letter, is a different header.

**I20. The request line stays.** (request-line) No plugin result changes the
request line, status or client address.
Proved: `fn apply` in `crates/ppe-core/src/extensions/update.rs`.

**I21. The identity stays.** (security-identity) No extensions that a plugin
returns change any security field other than labels, including the session.
Proved: `fn apply` in `crates/ppe-core/src/extensions/update.rs`.
Limits: I22 covers publishing a session, which goes through a separate result
field.

**I22. Only a framework handler publishes a session.** (session-publication) A
configured plugin cannot publish a session. Only a handler installed through
`annotate_route` or `annotate_entity_catchall`, with the publish capability,
can.
Tests: `no_kind_mode_or_hook_lets_a_plugin_publish_a_session` and
`a_host_session_is_cleared_on_every_hook_in_both_dispatch_modes` in
`crates/ppe-core/tests/plugin_authority_e2e.rs`;
`a_configured_plugin_cannot_publish_a_session` in
`crates/ppe-core/src/executor.rs`;
`no_configured_plugin_may_list_a_framework_capability` in
`crates/ppe-core/src/engine.rs`.
Limits: Any code that the application gives the engine to, including a plugin,
can install a handler. An application that calls `Executor::execute` directly
must clear a session that came with the request itself. How the session is
derived from the identities is not covered.

**I23. The delegation chain only grows.** (delegation-chain) A plugin without
`append_delegation` never changes the chain. With it, every existing hop keeps
every field except `from_cache`, and hops may be added. The origin changes only
with a new hop, and only if there was none. Depth and the delegated flag are
recomputed from the chain. The chain that a delegator returns in a `delegate`
step follows the same rules as with `append_delegation`, which it does not need.
Proved: `fn apply` and `fn extended_delegation` in
`crates/ppe-core/src/extensions/update.rs`.
Tests: `a_delegator_can_only_extend_the_chain` in
`crates/ppe-core/src/delegation/payload.rs`;
`a_delegate_step_can_only_extend_the_chain` in
`crates/ppe-apl-runtime/tests/delegate_step_e2e.rs`.
Limits: Authentication sets the chain anew. PPE does not check that a new hop or
the first origin is true, or that a hop grants no more than the one before. The
host sees a delegator's hops only if a plugin that the route uses, or the
application's `base_capabilities`, holds `append_delegation`. The comparison of
two hops is tested, not proved, and numbers that compare equal count as the
same. If the returned chain drops or changes a hop, nothing in the returned
delegation slot is taken. That PPE merges a delegator's chain by the proved
function is tested, not proved.

**I24. The actor and age follow the chain.** (delegation-actor-age) A plugin
without `append_delegation` never changes the delegation actor or age. With it,
they change only when the plugin adds a hop. The actor then changes only if the
plugin names one, and there was none or the first new hop names the standing
actor as the one who delegated. A plugin that names no actor leaves the standing
one. The age never falls. The actor and age that a delegator returns in a
`delegate` step follow the same rules as with `append_delegation`, which it does
not need.
Proved: `fn apply` and `fn extended_delegation` in
`crates/ppe-core/src/extensions/update.rs`.
Tests: `the_older_age_is_the_greater_one` in
`crates/ppe-core/src/extensions/update.rs`;
`a_delegator_can_only_extend_the_chain` in
`crates/ppe-core/src/delegation/payload.rs`.
Limits: As for I23. Which of two ages is greater is tested, not proved. PPE
takes the name of the new actor from the plugin or delegator and does not check
it. Only the first new hop is compared with the standing actor, so the actor
that a plugin names need not appear in any hop. If the request has no
delegation, a plugin that returns an empty one gives it the age 0.

**I25. An unmet delegation stays unmet.** (delegation-unmet) Any plugin may
turn `delegation_unmet` on. No plugin can turn it off.
Proved: `fn apply` in `crates/ppe-core/src/extensions/update.rs`.
Test: `any_plugin_can_report_an_unmet_delegation` in
`crates/ppe-core/src/executor.rs`.

**I26. A plugin can only narrow the backends.** (backend-constraint) Without
`write_candidate_constraint`, the backend constraint never changes. With it, a
plugin can set one if there is none, and otherwise only narrow it: no backend
becomes eligible that the standing constraint keeps out, and a constraint that
refuses when no backend is left still does.
Proved: `fn apply` in `crates/ppe-core/src/extensions/update.rs`.
Tests: `a_backend_meets_a_narrowed_constraint_if_it_meets_both` in
`crates/ppe-core/src/extensions/routing.rs`;
`a_plugin_narrows_an_existing_constraint_and_cannot_drop_its_limits` and
`a_route_restrict_narrows_a_plugins_constraint_in_either_order` in
`crates/ppe-apl-runtime/tests/restrict_e2e.rs`.
Limits: That adding limits lets no other backend in is tested, not proved.
Of two model patterns only the narrower is kept, so two that overlap only in
part, such as `vllm/*` and `*/llama-3`, allow no model. If no backend is left and
both sides say `on_empty: fallback`, the host may use any, even one that the
standing constraint keeps out.

**I27. Only the framework narrows the credentials.** (credential-constraint)
Only the framework may change the credential constraint, and only to narrow it
or set it when absent.
Proved: `fn apply` in `crates/ppe-core/src/extensions/update.rs`.
Limits: An application that embeds PPE can install a handler that counts as the
framework.

**I28. The caller's credentials stay.** (inbound-credentials) No plugin result
changes the caller's inbound credentials.
Proved: `fn apply` in `crates/ppe-core/src/extensions/update.rs`.

**I29. Delegated tokens stay.** (delegated-tokens) Existing delegated tokens
never change. Only the framework may add new ones.
Proved: `fn apply` in `crates/ppe-core/src/extensions/update.rs`.
Limits: The step that adds new tokens and keeps existing ones is tested, not
proved. An application that embeds PPE can install a handler that counts as the
framework.

**I30. A new field is closed until a rule opens it.** (later-fields) When a
field is added directly to the credentials or delegation slot, no extensions
that a plugin returns change its value until a rule names it. If the request
had no such slot and the plugin's result creates one, the field gets its
default.
Proved: `fn apply` in `crates/ppe-core/src/extensions/update.rs`.
Limits: Covers fields added directly to these two slots, not ones inside a hop,
a token or its key. That a copied slot keeps the new field is believed, not
proved, so its tests must be extended.

**I31. Metadata records stay.** (metadata) Only the framework may add metadata
records. Existing records never change.
Proved: `fn apply` in `crates/ppe-core/src/extensions/update.rs`.
Limits: The comparison of two records is tested, not proved. It leaves out an
internal validation marker, and numbers that compare equal count as the same.
Other code installs the records that a metadata source returns. An application
that embeds PPE can install a handler that counts as the framework.

**I32. `custom` is open to all.** (custom) Any plugin may replace or clear
`custom`.
Proved: `fn apply` in `crates/ppe-core/src/extensions/update.rs`.
Test: `any_plugin_can_change_custom` in `crates/ppe-core/src/executor.rs`.
Limits: Do not base a decision on `custom` unless every plugin before it is
trusted.

**I33. One function makes every change.** (plugin-step) When a sequential or
transform plugin finishes, one function makes every change to the request's
extensions. For every slot, rules say what it then holds, given what it held
before, what the plugin returned, whether the plugin let the request continue,
whether its phase accepts changes, and what the plugin's own registration and
capabilities permit.
Proved: `fn settle` in `crates/ppe-core/src/extensions/update/step.rs`.
Tests: `the_executor_changes_a_request_only_as_settle_says` and
`a_plugin_whose_task_is_lost_changes_nothing` in
`crates/ppe-core/src/extensions/update.rs`;
`an_accepted_change_reaches_every_later_step_and_the_host` in
`crates/ppe-apl-runtime/tests/fetch_metadata_e2e.rs`.
Limits: The proof is about the function, `settle`. That the executor calls it
once for each plugin that finishes, and passes its result on, is tested, not
proved. The rules say when a plugin's changes may be refused, not when they
must be.

**I34. A merge by the application needs write tokens.** (direct-merge)
`merge_owned` takes labels, headers and delegation changes only from a value
that carries the write token for each. New delegated tokens, the backend
constraint, `custom` and turning `delegation_unmet` on need no token. Nothing
else on the request changes. No label is removed. No request header marked
secret and no existing delegated token is changed, nor is any existing hop,
apart from its `from_cache` flag.
Proved: `impl Extensions > fn merge_owned` in
`crates/ppe-core/src/extensions/container.rs`.
Tests: `a_direct_merge_behaves_as_it_did` in
`crates/ppe-core/src/extensions/update.rs`;
`raw_credentials_merge_cannot_clear_or_replace_host_credentials` in
`crates/ppe-core/src/extensions/container.rs`.
Limits: PPE's engine does not call it. It does not check who made the value or
where its tokens come from, and does not say which changes it left out. With
the headers token, any unmarked request header and any response header that the
value's HTTP slot leaves out is removed.

**I35. Write tokens come from two places.** (write-tokens) PPE makes a write
token in two places only. The executor gives a sequential or transform plugin
one for each of `write_headers`, `append_labels` and `append_delegation` that
it holds. `cow_copy` gives a copy one for each token that the original carries.
A clone carries none.
Tests: `neither_the_transport_nor_a_write_token_survives_a_clone` in
`crates/ppe-core/src/extensions/filter.rs`;
`test_cow_copy_propagates_write_tokens` in
`crates/ppe-core/src/extensions/container.rs`.
Limits: `make prove` also checks this by reading the source of `ppe-core`. It
does not follow a token that is moved, and a plugin that holds one can move it
to another value. For a plugin's result, PPE's engine does not look at tokens;
see I17.

**I36. A plugin sees what its capabilities open.** (plugin-view) In every
phase, the executor shows a plugin each part of the request's extensions that
is open to all or that one of the plugin's capabilities opens. It shows that
part unchanged, except that the value of a request header marked secret is
replaced by its marker. It leaves out every other part.
Test: `a_plugin_sees_exactly_what_its_capabilities_open` in
`crates/ppe-core/src/extensions/filter.rs`.
Limits: The table of parts and capabilities is in the test. A secret that also
stands in a part that is open to all, such as `custom`, is shown. The payload,
the plugin context and what audit sinks see are not covered.

### How plugin results decide a request

These say in general what I1 to I5 say for each fault.

**I37. One function rules on a finished plugin.** (plugin-ruling) The function
that rules on a finished plugin answers "deny" only in a phase that can block,
and there in exactly three cases: the plugin denied, it failed and its
`on_error` is `fail`, or its task was lost. If a plugin failed or its task was
lost and the answer is not "deny", the answer is to report it, and to turn the
plugin off exactly if its `on_error` is `disable`. In every other case the
answer is to go on.
Proved: `fn rule` in `crates/ppe-core/src/executor/ruling.rs`.
Limits: What the executor does with the answer is tested under I39. The
sequential and concurrent phases can block. The fire-and-forget phase does not
ask this function. A plugin failed if it returned an error, panicked, ran out
of time or returned a result that cannot be read, except that an audit plugin
with an unreadable result counts as having allowed. A `delegate` or approval
step has an `on_error` of its own.

**I38. Every concurrent plugin has a say.** (concurrent-ruling) When the
plugins of the concurrent phase have ended, one function rules on all of them.
It lets the request go on exactly when every plugin allowed it, or failed and
its `on_error` is `ignore` or `disable`. Otherwise it names one that did
neither. It names a cancelled plugin only if no other one denies the request.
Proved: `fn first_halt` in `crates/ppe-core/src/executor/ruling.rs`.
Limits: That the executor reports correctly how each plugin ended is tested
under I39.

**I39. The executor denies when a plugin does.** (pipeline-verdict) The
executor allows a request only if every sequential and concurrent plugin that
it was given, except those that are turned off, has run, and none of them
denied, failed with `on_error: fail`, or lost its task.
Tests: `a_pipeline_rules_as_mode_and_on_error_say` and
`stopping_at_the_first_denial_changes_no_verdict` in
`crates/ppe-core/src/executor/verdict_tests.rs`;
`an_error_that_reports_a_denial_is_a_denial` in
`crates/ppe-core/src/engine.rs`.
Limits: It is about the plugins that the executor is given; the route and the
hook decide which those are. Turned off means `mode: disabled`, an earlier
failure with `on_error: disable`, or a call to `disable`. The random pipelines
hold at most six plugins.

### How a policy decides

The random policies behind I43 to I45, and behind the wider claim under I7, are
built in code, with stand-ins for plugins, approvals and decision points. PPE
tells the application that a request is denied; that the application then stops
it is not covered. In `post_invocation` the tool has already run, and PPE
withholds its response. An application that calls the evaluator itself must
check for a request that waits.

**I40. A missing answer never changes a given one.** (condition-answers) If a
policy condition has an answer, that is what `&`, `|` and `!` make of its
parts, and it would be the same whatever the parts without an answer had said.
If it has no answer, at least one of its parts has none.
Proved: `fn eval_expression` in `crates/ppe-apl-core/src/evaluator.rs`.
Test: `an_answer_does_not_depend_on_a_condition_without_one` in
`crates/ppe-apl-core/src/evaluator.rs`.
Limits: What a single condition says is believed, not proved: only that it is
the same every time. [Comparison
types](../content/apl/apl-grammar.md#comparison-types) says when one has no
answer. The proof does not show that PPE finds an answer whenever the other
parts settle it; tests do. Conditions that a decision point evaluates are not
covered.

**I41. An authentication condition needs every answer.**
(authentication-condition-answers) A condition that chooses how to authenticate
a request has an answer exactly when every one of its parts has one, even if
the others would settle it. That answer is what `&`, `|` and `!` make of its
parts.
Proved: `fn eval_strict` in `crates/ppe-apl-core/src/evaluator.rs`.
Limits: What a single condition says is believed, as in I40. Conditions that a
decision point evaluates are not covered. That reading a header the request
carries under two spellings is an error is tested, not proved.

**I42. No answer means deny.** (unanswered-conditions) PPE denies the request
when a condition that it needs has no answer: the condition of a rule or a
`when` step, the scope of an approval, the condition of a `redact`, or one that
chooses how to authenticate the request.
Tests: `a_condition_without_an_answer_denies_in_every_place` in
`crates/ppe-apl-core/src/route.rs`;
`a_condition_without_an_answer_denies_the_request` in
`crates/ppe-apl-runtime/tests/end_to_end_route.rs`;
`a_condition_error_denies_before_any_resolver_runs` in
`crates/ppe-apl-runtime/tests/conditional_authentication_e2e.rs`;
`elicit_scope_without_an_answer_denies_even_when_approved` in
`crates/ppe-apl-core/src/evaluator.rs`.
Limits: PPE needs a condition when it reaches it, so not the steps inside a
`when` that did not hold, for example. A missing attribute is an answer, and so
is most often a value of another type. Outside `args`, `result` and `metadata`,
a list that cannot be searched counts as missing.

**I43. A denial stands.** (step-denial) When a step of a policy denies, the
policy denies the request. No later step turns that into an allow, and none of
them runs, except the `on_deny` steps of a decision point and what a `parallel:`
block has already started. A `run(...)` step also denies if the host turned off
its plugin and the plugin has `on_error: fail`, or if the host registered the
plugin again with a weaker setting: a `mode` that can no longer stop a request
as declared, another `on_error` in place of `fail`, or `disable` in place of
`ignore`.
Tests: `a_policy_decides_as_its_steps_say` in
`crates/ppe-apl-core/src/evaluator/policy_tests.rs`;
`a_denial_stands_after_a_field_was_changed` in
`crates/ppe-apl-runtime/tests/end_to_end_route.rs`;
`a_gate_registered_again_that_cannot_refuse_denies`,
`a_gate_that_the_host_turns_off_denies` and
`a_route_with_its_own_settings_keeps_a_gate_that_the_host_turns_off` in
`crates/ppe-apl-runtime/tests/registered_again_e2e.rs`;
`a_plugin_turned_off_before_it_can_run_denies` in
`crates/ppe-apl-runtime/tests/cmf_invoker_dispatch.rs`;
`delegate_step_default_on_error_denies_route` in
`crates/ppe-apl-runtime/tests/delegate_step_e2e.rs`;
`failed_source_publishes_nothing_and_stops` in
`crates/ppe-apl-runtime/tests/fetch_metadata_e2e.rs`.
Limits: A step whose `on_error` lets the request go on does not deny when it
fails. A route with its own `plugins:` settings for a plugin runs its own copy,
which stays on when the host turns the plugin off, and an `on_error` that it
sets counts instead. A plugin whose declared `mode` cannot stop a request does
not have to be able to. If a plugin with another `on_error` than `fail` is off,
its `run(...)` steps are skipped. If an `on_deny` step asks for an approval, the
request waits, and is denied once the approval is granted or refused.

**I44. A parallel block needs every step.** (parallel-block) A `parallel:`
block lets the policy go on only if every step in it finished and none of them
denied. A step that panics, or whose task is lost, counts as a denial.
Tests: `parallel_panicked_branch_fails_closed` and
`parallel_lost_branch_fails_closed` in `crates/ppe-apl-core/src/evaluator.rs`;
`parallel_rejects_every_effect_that_a_branch_would_lose` in
`crates/ppe-apl-core/src/parser.rs`.
Limits: When a step denies, PPE cancels the others, but what they already did
outside PPE stays done. The block has no time limit of its own.

**I45. A pending approval is not an approval.** (pending-approval) PPE does not
let a request go on while it waits for an approval, nor when the approver
refused, whatever the step's `on_error` says. No later step of the policy runs.
Tests: `a_request_goes_on_only_once_its_approval_is_granted` in
`crates/ppe-apl-runtime/tests/elicit_step_e2e.rs`;
`elicit_denied_halts_regardless_of_on_error` and
`unavailable_approval_state_halts_at_every_operation` in
`crates/ppe-apl-core/src/evaluator.rs`;
`an_approver_that_is_not_registered_denies_the_calls_that_need_it`,
`an_approver_turned_off_by_an_error_denies_the_calls_that_need_it` and
`an_approver_turned_off_meanwhile_denies_too` in
`crates/ppe-apl-runtime/tests/elicit_step_e2e.rs`;
`an_approver_that_cannot_start_for_a_route_denies` in
`crates/ppe-apl-runtime/tests/secret_narrowing.rs`;
`an_approval_plugin_whose_mode_can_drop_its_answer_is_rejected` in
`crates/ppe-apl-runtime/tests/visitor_config_errors.rs`.
Limits: With `on_error: continue`, the request can go on without an approval if
asking for it fails, which includes a plugin that denies when it is asked. It can
also go on if the channel cannot be reached, or if the plugin has
`mode: disabled`. If the plugin is not registered, if an error in an earlier
request turned it off, or if the route's own copy of it could not start, PPE
denies instead. Whether the
plugin reports the approver's answer rightly is not covered.

**I46. No route lifts a global denial.** (global-denial) If an `authorization:`
step of the `global` policy denies a request, no more specific policy lets it
go on: not the default for its entity type, not a group and not a route. The
`authorization:` steps of `global` run before theirs.
Tests: `no_route_lifts_a_denial_of_the_global_policy` and
`a_route_that_replaces_inherited_steps_keeps_the_policy_of_global` in
`crates/ppe-apl-runtime/tests/global_policy_e2e.rs`;
`an_override_reaches_the_steps_of_the_global_policy` in
`crates/ppe-apl-runtime/tests/config_override.rs`.
Limits: It is about steps that deny when they run, under `dispatch: policy`. A
more specific policy can change what those steps do: its `plugins:` entry also
applies to the plugins that `global` runs, and its `authentication:` can decide
who the caller is. Its `args:` and `result:` rules run first and can change
what those plugins see. An entity that the application installed a handler of
its own for is not covered.

### Which policy applies

**I50. The closest route decides.** (route-choice) When several routes match a
request, the policy of the one that describes it most closely applies. For an
HTTP request, an exact path comes before a prefix, and a longer prefix before a
shorter one. For a tool, resource, prompt or model, a full name comes before a
list, a list before a pattern, and a pattern before `*`. After that comes a
route for the request's scope, then one that accepts fewer methods, then one
with more header conditions, then one with more exact ones. The first declared
route wins a tie.
Proved: `fn choose` in `crates/ppe-core/src/config/route_choice.rs`.
Tests: `the_longer_prefix_wins_in_either_declaration_order` and
`a_method_narrowed_route_wins_its_methods_in_either_declaration_order` in
`crates/ppe-apl-runtime/tests/http_route_e2e.rs`;
`header_matchers_filter_and_order_http_routes` in
`crates/ppe-core/src/config.rs`;
`a_scoped_list_route_does_not_outrank_an_unscoped_exact_route` and
`a_scoped_exact_route_replaces_the_unscoped_one_in_its_scope` in
`crates/ppe-apl-runtime/src/visitor.rs`.
Limits: The proof is about the choice between the routes that match. Whether a
route matches, and that its policy is the one that runs, is tested, not proved.
The order is proved on 64-bit machines, for up to 50 methods and for prefixes
shorter than 4 GiB. Two patterns count as equally close, however long they are.
The engine chooses again at each hook, so a host that passes other headers can
put one request under two routes. An HTTP request without a path matches no
route. An entity that the application installed a handler of its own for is not
covered.

**I51. A more specific layer drops only what it may.** (policy-layers) The
policy layers of a route stack in this order: `global`, the default for its
entity type, its groups, and the route itself. A layer never removes, changes or
moves an earlier layer's `authorization:` steps, so those of `global` always
come first. Its `args:` and `result:` rules replace earlier ones only for the
same field. In `authentication:`, `rate_limits:`, `revocation:` and
`credential_bind:`, a layer drops the earlier steps only if it says
`replace_inherited: true`.
Proved: `fn apply_layer` in `crates/ppe-apl-core/src/rules/layering.rs`,
`fn in_force` in `crates/ppe-core/src/config/layers.rs`.
Tests: `the_layers_of_a_policy_run_from_general_to_specific` and
`a_route_that_replaces_inherited_steps_keeps_the_policy_of_global` in
`crates/ppe-apl-runtime/tests/global_policy_e2e.rs`;
`rate_limits_stack_global_then_default_then_group_then_route` and
`resolve_identity_bundle_replace_inherited_drops_the_layers_before_it` in
`crates/ppe-core/src/config.rs`.
Limits: The proof is about stacking the layers. That each one is found and
stacked in this order is tested. The steps stay, but a later layer can change
what they do, as the limits of I46 say: its `plugins:` entry also applies to the
plugins that they run. An entity that the application installed a handler of its
own for is not covered. An `args:` or `result:` rule of a route can be weaker
than the one of a default or a group that it replaces. A request that matches no
route gets `global` and the default for its entity type, but an HTTP request
gets no `authorization:` or `authentication:` from that default. `assertions:`
are not covered.

### What a host must do

**I47. A decision sees the labels saved before it.** (session-freshness) With
one session store shared by all replicas, responses held until their labels are
saved, and no session expiry, a decision sees every label saved before its
request started. This includes the labels of every response the client had
already received.
Checked on a model with TLC, and tested.
Tests: `saved_labels_decide_the_next_request_on_another_replica` and
`append_failure_fails_request_closed` in
`crates/ppe-apl-runtime/tests/end_to_end_route.rs`;
`a_response_belongs_to_the_session_of_its_request` in
`crates/ppe-apl-runtime/tests/session_labels.rs`.
Limits: It holds for a [model](../../verification/models/session/README.md) of
two requests on two replicas in one session, written by reading the code.
Requests that overlap may miss the labels of each other. A client that can
choose its own session avoids the rule, and so does a store that loses labels.
The host must hold a response until PPE has run its rules and saved its labels.
Whether a host does that for every kind of response is not covered.

**I48. A host sends what PPE allowed.** (dispatch) For a recorded call, the
checker accepts an allowed call only if no step failed and exactly one request
was sent, matching the authorized request ID, method, tool, arguments, backend
and credential, without the caller's own credential unless policy allows it. It
accepts a denied call only if nothing was sent.
Proved: `fn check` in `verification/dispatch-checker/src/lib.rs`.
Limits: The verdict is only as good as the recording. The
[checker](../../verification/dispatch-checker/README.md) says what a recording
holds and what it does not compare. A host that wants this checked records its
own calls.

**I60. A call that may have arrived is repeated only if that is safe.**
(safe-retry) When an outbound HTTP call fails, PPE makes it again only if the
failed attempt never reached the server, or if the caller in PPE or in a plugin
declared the call safe to repeat. A timeout or a broken connection counts as a
call that may have arrived. PPE never repeats a call after an error that would
come again: the host refused the call, the request is malformed, the answer is too
large, or the body of a `401` broke off. It makes at most `max_attempts` attempts,
all with the same request, and starts none after the time for the call is over.
Proved: `fn may_have_reached_peer` in `crates/ppe-core/src/http/error.rs`,
`fn is_worth_repeating` and `fn goes_again` in
`crates/ppe-core/src/http_retry/choice.rs`.
Tests: `a_call_is_repeated_only_when_that_is_safe` in
`crates/ppe-core/src/http_retry/random_tests.rs`.
Limits: The proof is about the decision after one failed attempt. The loop around
it is tested with random runs. The first attempt is always made if there is time,
also with `max_attempts: 0`. A timeout too large for the clock leaves no time. An
attempt that runs out of time counts as a timeout, even if a `401` or an answer
that is too large had begun to arrive. The error that the caller gets speaks only
for the last attempt. That a call never arrived is what the transport of the host
says, by reporting `Connect`. The built-in one reports it only if nothing of the
request was sent. Which calls are safe to repeat is each caller's own choice. The
built-in ones declare it for reads, for the Kubernetes reviews and for a Vault
token renewal, but not for logins, token exchanges and CIBA requests. An HTTP
answer such as `503` is an answer, so PPE does not repeat that call here. Only the
timeouts may differ from one attempt to the next. If a plugin makes a call twice
itself, or the host's transport repeats one, that is not covered. The HTTP
metadata source does so: after a `401` it asks once more with a new token, also
with `POST`.

### How PPE reads an identity

**I49. A delegated token never passes as direct.** (actor-chain) When the JWT or
the introspection resolver accepts a user's token that has an `act` claim, it
records every actor that the claim names, in order, and a depth that counts them
all. It refuses the request if one of them has no name, or if the token gives no
subject to start the chain. PPE keeps a chain only for the user, so it refuses a
client's or a workload's token that has an `act` claim, rather than ignore the
claim.
Proved: `fn read` in `crates/builtins/src/actor_chain.rs`.
Tests: `a_nested_act_claim_fills_the_delegation_chain`,
`a_malformed_act_claim_denies_instead_of_passing_as_direct` and
`the_client_and_workload_roles_refuse_act` in
`crates/builtins/tests/jwt/jwt_e2e.rs`;
`an_act_claim_in_the_answer_becomes_the_delegation_chain`,
`a_malformed_act_in_the_answer_denies` and
`an_answer_carrying_act_denies_a_client_and_a_workload` in
`crates/builtins/src/plugins/oauth_introspection/resolver.rs`.
Limits: The proof is about the function that reads the claim. How it finds the
parts of the claim in the JSON, and what the two resolvers do with the result,
is tested, not proved. The times of the chain are not covered. A JSON `null`
counts as no claim. Only the `sub` of an actor is recorded, so actors of two
issuers with the same `sub` look like one. If a later resolver accepts another
credential for the user, such as an API key, its chain replaces this one, also
when it has none. Only these two resolvers look for the claim. The issuer
decides what the claim says, and can leave actors out.

**I59. A token bound to a key needs a fresh proof by that key.** (key-proof)
Where `dpop.mode` is `optional` or `required` for the issuer, the JWT resolver
accepts a token with a `cnf` claim only with a DPoP proof that is signed by the key
that the token names. The proof must be for the method and URL of the request and
for this token, and its time at most `iat_window_seconds` from now. In one replay
store, each proof counts for one request. The store remembers a used one for as
long as the resolver that accepted it could accept it again. It never drops one
early to make room, and PPE denies when there is no room for a new one. With
`required`, PPE also denies a token without a `cnf`.
Proved: `fn demand`, `fn misfit`, `fn remember_until`, `fn reusable` of
`ProofRecord` and `fn use_once` of `UsedProofs` in
`crates/builtins/src/fresh_proof.rs`.
Tests: `every_role_needs_the_proof_and_records_the_binding`,
`a_bound_token_without_a_proof_is_denied_in_either_mode`,
`a_cnf_without_a_usable_jkt_is_denied_rather_than_treated_as_unbound`,
`a_proof_from_a_different_key_is_a_key_mismatch`,
`a_proof_whose_signature_does_not_match_its_key_is_denied`,
`a_proof_whose_header_names_two_keys_is_denied`,
`a_proof_for_another_method_url_time_or_token_is_denied`,
`a_replayed_proof_is_denied_the_second_time`,
`a_proof_used_with_one_resolver_is_a_replay_with_another` and
`a_refused_replay_is_not_recorded_as_accepted` in
`crates/builtins/tests/jwt/dpop_e2e.rs`.
Limits: The proof is about these rules, given what the token and the DPoP proof
say. How they are read, the order of the steps, the comparison of the keys and the
limit per key are tested. Signatures and hashes are trusted. With `mode: off`, the
default, a token that is bound to a key is accepted without a proof, unless it
comes with the `DPoP` scheme. Other resolvers, such as token introspection, do not
look at `cnf`. If `cnf` also names a certificate, only the key is checked. The
comparison of the URL leaves out the query and the fragment. The scheme, host and
path of the request are what the host says they are, or `external_base_url`. If
another route or a reload gives the same issuer a longer window, a proof can count
again there once its first window is over. PPE's own store is one per issuer and
process, or one per resolver if the host builds the resolvers itself. A restart
empties it. So with several processes a proof counts once in each, unless they
share a store such as Valkey. What such a store does is not covered. If the clock
is set back, a proof that was forgotten can count again. When a host resolves the
identity of one request twice with the same context table, the second time accepts
the same proof. PPE trusts what the host and other plugins put into that table.

**I52. A cached sign-in ends on time.** (cached-lookup) When the cache of the
API key, Kubernetes token or Basic resolver answers for its directory, it gives
the directory's own answer for that same credential, and only until the
configured TTL ends. A Kubernetes token or a Basic credential that has expired
by then no longer signs the caller in. A full cache never drops an accepted
credential that is still in its TTL to make room, so a flood of wrong ones
cannot push it out. A directory that fails to answer is asked again the next
time.
Proved: `fn get` and `fn put` of `Shelf` in `crates/builtins/src/shelf.rs`.
Tests: `two_credentials_do_not_share_an_entry`,
`an_entry_stops_being_reused_once_it_expires`,
`the_ttl_counts_from_when_the_directory_was_asked`,
`a_flood_of_guesses_does_not_evict_a_resolved_record` and
`a_directory_failure_is_never_cached` in
`crates/builtins/tests/api_key/caching.rs`;
`a_key_that_expires_while_cached_stops_working` and
`a_key_that_is_renewed_while_cached_keeps_working` in
`crates/builtins/tests/api_key/expiry.rs`;
`a_cached_token_is_refused_once_it_expires` in
`crates/builtins/tests/token_review/resolver.rs`;
`an_acceptance_older_than_a_stored_refusal_is_not_cached`,
`an_entry_does_not_outlive_its_records_expiry` and
`a_failure_is_never_cached` in
`crates/builtins/tests/identity_basic/caching.rs`;
`a_cached_record_the_wall_clock_has_passed_is_asked_for_again` in
`crates/builtins/src/plugins/identity_basic/cache.rs`.
Limits: The proof is about the map that holds the answers. How the resolvers
derive the key, read the clock and use the map is tested, not proved. A
credential revoked at the directory keeps working until the TTL ends. The TTL
counts from just before the directory is asked, but for Basic from when it
answers, and there it does not advance while the machine is suspended. An API
key also stops at the expiry that an HTTP directory sends with its answer. If the
directory sends none, or under `expiry: directory`, a key that expires there
works until the TTL ends. For API keys and Kubernetes tokens, a slow acceptance
can replace a newer refusal, until the TTL of that acceptance ends. When the API
server reports that its own authenticator failed, that counts as a refusal and
is remembered as one. The cache tells credentials apart by their SHA-256 digest,
and for Basic by a keyed one. The caches of the introspection resolver, of
delegated tokens and of metadata are not covered.

**I53. No identity passes unchecked.** (revocation-coverage) If a route has
revocation checkers, a request passes a check only when a checker has vouched
for every identity that it carries: the user, the client and the calling
workload. A checker that denies, fails, times out or did not run stops the
request, and so does an identity that no checker vouched for. The engine checks
before the policy of a request hook runs, again after that policy allowed the
request, and after the policy of a response hook allowed the response.
Proved: `fn populated` and `fn rule` in
`crates/ppe-core/src/revocation/coverage.rs`.
Tests: `a_slot_no_checker_vouched_for_denies_as_unavailable`,
`an_unvouched_workload_denies_like_any_other_identity`,
`a_checker_cannot_narrow_the_question`,
`a_deny_wins_over_another_checkers_vouch`,
`a_failing_checker_denies_as_unavailable_without_its_detail`,
`a_checker_that_hangs_or_panics_denies_as_unavailable`,
`an_unregistered_checker_denies_as_unavailable`,
`a_disabled_checker_denies_as_unavailable`,
`a_checker_disabled_after_selection_cannot_be_skipped`,
`a_checker_registered_again_must_still_be_able_to_deny`,
`a_revoked_request_never_reaches_the_policy`,
`a_revocation_during_the_pipeline_is_caught_before_dispatch`,
`a_reload_during_the_policy_does_not_lift_the_next_check` and
`a_response_is_checked_once_before_release` in
`crates/ppe-core/src/revocation/check.rs`;
`an_active_token_vouches_for_no_other_slot`,
`a_recorded_issuer_outranks_the_one_a_jwt_names` and
`each_failed_lookup_denies_as_unavailable_with_no_detail` in
`crates/builtins/src/plugins/oauth_introspection/checker.rs`.
Limits: The proof is about which identities a request carries and how the
engine rules on an answer. When it asks, whom, and what it passes on is tested,
not proved. PPE believes a checker that vouches. A credential revoked after the
last check, or one that a checker still has in its cache, passes. A request
without an identity is not checked, nor is one on a route that excludes every
checker. The host has to call the hooks and pass the identities and, for HTTP,
the request path: without a path, the checkers of an `http:` route do not run.
`invoke_entries`, `bind_credential` and hooks that are not for a request or a
response are not checked. A handler that the host installs for
`revocation.check` replaces the checkers of its route.

**I54. A hidden field does not keep its value.** (hidden-fields) A field rule
reads one part of a message: the first tool call, tool result, resource or
prompt, or else the whole text. If the request or response goes on, every field
that the rule found there holds what its stages made of it, or is empty if it
cannot hold that. `mask(N)` leaves only the last N characters and puts `*` for
the others, `redact`, if its condition holds, and `pii.redact` leave
`[REDACTED]`, `hash` leaves a digest, and `omit` removes the field. If a plugin
writes the field later, in the same rule, a later one or a step, what the stages
before it hid is hidden in the new value as well. If a plugin removes the field
from a tool call or result, it stays removed. PPE denies if `mask` meets a value
that is not text, if a condition of `redact` has no answer, if `omit` meets a
message that is a single value, or if a plugin edit makes it unclear which part
the rule read or where a hidden or checked value went. A plugin stage that
denies or fails also denies the request, if the plugin's `mode` and, for a
failure, its `on_error` let it block. A built-in check that denies does not show
the value.
Proved: `fn run`, `fn replace_and_hide`, `fn mask`, `fn replace` and `fn finish`
in `crates/ppe-apl-core/src/evaluator/field_edit.rs`.
Tests: `a_hidden_value_does_not_leave` in
`crates/ppe-apl-core/src/evaluator/field_tests.rs`;
`a_stage_that_only_looks_leaves_the_value` and
`a_condition_without_an_answer_denies` in
`crates/ppe-apl-core/src/evaluator/field_edit.rs`;
`what_a_stage_hides_stays_hidden_after_a_plugin` and
`a_refused_value_is_not_in_the_reason` in
`crates/ppe-apl-core/src/evaluator.rs`;
`omitting_a_whole_value_denies_or_empties_it` and
`an_omitted_item_does_not_take_the_next_one_with_it` in
`crates/ppe-apl-core/src/route.rs`;
`an_item_is_found_where_it_stood_before_the_omissions` in
`crates/ppe-apl-core/src/route/hiding.rs`;
`a_redacted_prompt_result_content_differs_in_that_field_only`,
`a_redacted_resource_size_bytes_is_cleared`,
`redacted_annotations_clear_the_map` and
`resource_ref_range_clears_on_a_non_u64_write` in
`crates/ppe-apl-runtime/src/message_projection.rs`;
`an_earlier_stages_redaction_is_not_undone_by_the_readback` in
`crates/ppe-apl-runtime/tests/cmf_invoker_dispatch.rs`;
`a_plugin_stage_denies_if_its_settings_let_it_block`,
`a_plugin_stage_does_not_undo_an_earlier_mask_in_the_same_chain`,
`a_plugin_that_edits_a_hidden_field_does_not_bring_the_value_back`,
`a_redaction_stays_with_the_part_that_the_rule_read` and
`an_idempotent_policy_redaction_overrides_a_later_plugin_edit` in
`crates/ppe-apl-runtime/tests/payload_mutation_propagation.rs`;
`a_text_redaction_covers_every_text_part` and
`resource_post_fetch_redact_content` in
`crates/ppe-apl-runtime/tests/visitor_e2e.rs`;
`omitting_all_fields_is_refused_where_some_are_read_only` in
`crates/ppe-apl-runtime/tests/visitor_config_errors.rs`;
`what_a_rule_hides_stays_hidden_after_a_plugin_in_a_later_rule`,
`a_field_that_a_plugin_removes_stays_removed`,
`a_rule_goes_on_from_what_a_plugin_wrote_elsewhere`,
`rules_and_the_message_agree_after_every_plugin`,
`the_rules_of_a_block_run_as_written`,
`a_redacted_whole_is_not_taken_for_a_removed_field`,
`what_a_plugin_writes_over_an_omitted_empty_value_is_hidden` and
`a_rule_after_a_plugin_needs_to_find_its_call` in
`crates/ppe-apl-runtime/tests/field_rule_plugins.rs`.
Limits: The proof is about one stage and one value. Which fields a rule finds,
the order of the stages and the way into the message are tested, not proved.
Other parts of the message, `Resource.blob`, `PromptResult.messages` and JSON
inside a text are not searched, and the same value in another field stays. Only
a rule with `redact` finds a name in another case. A step of one phase does not
change a field of the other phase. A later rule or plugin may change the field
again. If a plugin changes a value that a rule found and checked, the checks
after the last plugin of that rule, or all of them if it runs none, look at the
new value again. Each of them sees the value as the rules and stages before it
hid it. PPE denies if a list around the value changed its length, or if an
object or list around it became another kind of value. A check before the last
plugin of its rule is not made again. A value that a plugin adds where the rule
found none, or under another name, is not checked. That is tested, not proved,
in `what_a_rule_checked_is_checked_again_after_a_later_plugin` in
`crates/ppe-apl-runtime/tests/field_rule_plugins.rs`. A rule reads the fields as
the plugins before it left them, but conditions read the request as PPE received
it. A field that a plugin adds where the rule had found none keeps its value,
unless the rule omits all fields with `**`. A `content` that a plugin clears in
a resource or prompt result counts as `null`, and `redact` and `hash` fill it
again. If a plugin writes a value that is not text over one that an earlier rule
masked, PPE redacts it, or leaves it `null`. After a rule omits an item of a
list, a later rule that runs a plugin on the items of that list denies. PPE does
not notice if a plugin reorders a list of the same length or renames a field. A
plugin gets the message as it was before the policy's edits, so it can see a
hidden value. A plugin that may edit the message can copy it elsewhere. A host
with its own `PluginInvoker` has to report what plugins changed, or rules read
the fields as they came. The rules of one `args:` or `result:` block run in the
order written. Inherited rules run before them, and one that the block redefines
runs with the block. `mask(N)` shows a value of N characters or fewer in full. A
condition on a missing attribute has an answer, so `redact` may not apply then.
The digest is not cryptographic, so a value that is easy to guess can be found
from it. `pii.detect` and `injection.scan` only add a label. A denial shows the
length of a text that `len` refused, and what a plugin says in its denial or
error. The host has to forward the message that PPE returns.

**I58. An edit stays in the part that the rule read.** (edit-target) A field
rule reads one part of a message, as in I54. If the rule edits a field and the
request or response goes on, the edit is in that part and in no other, at the
path where the rule found the field. The rule changes nothing else, so all other
parts and fields leave as the plugins left them. PPE knows the part by its kind,
ID and name, for a resource its URI instead of the name, and a tool call or
prompt request also by its namespace or server. So plugins may move the part or
put others before it. If there is an edit to write, or a field rule has yet to
run, PPE denies when the part is gone, when one of these changed, or when
another part looks the same. If the message has no part for the rule, a rule on
`**` edits the text parts as one text: the first one takes the new text, and the
others are removed. If a plugin adds a part that the rules can read to a message
that had none, or puts one in the place of the text, the rules that start after
the plugin read that part, or the first one if there are several. If an earlier
rule had already edited or hidden a value in the text, such a rule denies. The
same goes for a tool call that a plugin adds to a message with only a prompt
request on a tool route, and the reverse on a prompt route.
Tests: `an_edit_reaches_only_the_part_that_the_rule_read` in
`crates/ppe-apl-runtime/tests/edit_target_e2e.rs`;
`a_rule_after_a_plugin_reads_the_part_that_the_plugin_added`,
`a_rule_after_an_edit_of_the_text_cannot_read_an_added_part`,
`a_rule_reads_a_part_that_replaces_what_stood_in_for_it`,
`a_part_cannot_replace_what_a_rule_has_edited`,
`an_added_part_of_the_preferred_kind_is_read_instead`,
`an_added_prompt_request_is_read_instead_of_a_tool_call`,
`a_hidden_value_does_not_leave_with_an_added_part`,
`an_omitted_empty_value_stays_hidden_when_a_part_is_added`,
`a_rule_reads_the_last_of_two_parts_that_plugins_add` and
`two_added_parts_need_their_own_ids` in
`crates/ppe-apl-runtime/tests/added_part_e2e.rs`;
`array_leaf_replay_preserves_sibling_redaction_and_denies_removal` in
`crates/ppe-apl-runtime/tests/payload_mutation_propagation.rs`.
Limits: This is tested with random messages, not proved. They hold at most four
parts at first, a rule with `redact`, a second one with `redact` or `omit`, and
one plugin. In a list, PPE knows an item by its position. It denies if the
length changed after a rule hid or omitted an item, but not after a rule that
only checked or ran a plugin. If a plugin reorders the items, the edit goes to
the one that is now at that position, and the one that the rule read keeps its
value. A rule that only checks, or finds no field, does not make PPE deny if a
later plugin replaces the part. If a plugin puts in another part of the same
kind, ID and name, the edit goes to that one. Two resources with the same URI
look the same even if their IDs differ. Two parts that look the same are not
refused as long as no plugin edits the message and, for a resource or prompt, no
rule edits it or runs a plugin on a field: the rule reads the first. A rule that
names a field does nothing to a message without a part for it, and the text
leaves as it is. A part that a plugin adds leaves as the plugin wrote it if no
rule starts after that. If one does, it no longer reads the text or the part
that stood in for the added one, which then leaves as it is. PPE also denies if
a rule on `**` omitted an empty value and a plugin then removes that part or
changes its ID or name. If there is no text part either, a rule on `**` adds
one. Thinking parts are not read.

**I55. A cached decision answers only the same question.** (decision-cache) A
policy decision point with a `cache:` reuses a decision only for a question that
is the same in the step's arguments, the request's attributes and its structured
input. It does so only within `ttl_seconds`, and only while the configuration is
the one that the question was asked under. Using a decision does not extend its
time. PPE does not cache an error, nor a decision that the decision point marks
as not cacheable. The built-in ones mark every denial from an evaluation error
and every `on_error` answer so.
Proved: `fn lookup` and `fn insert` of `Store` in
`crates/ppe-core/src/pdp/decision_cache/store.rs`.
Tests: `only_the_same_question_is_hashed_from_the_same_bytes`,
`tagged_yaml_is_part_of_the_digest` and
`what_a_bag_notes_beside_its_values_changes_the_digest` in
`crates/ppe-core/src/pdp/decision_cache/key.rs`;
`only_the_same_question_is_answered_from_the_cache`,
`a_decision_is_kept_for_the_configured_time`,
`using_an_answer_does_not_extend_its_time`,
`a_decision_that_expires_while_a_lookup_waits_is_not_used`,
`an_expired_answer_does_not_stand_in_for_a_failure`,
`a_reload_while_a_lookup_waits_is_noticed`,
`a_reload_while_an_insert_waits_is_noticed`,
`a_decision_in_flight_across_a_reload_is_not_cached`,
`a_file_loaded_cache_drops_its_answers_when_the_generation_moves` and
`decision_cacheability_controls_reuse_for_allow_and_deny` in
`crates/ppe-core/src/pdp/decision_cache/wrapper.rs`;
`error_decisions_are_not_cacheable` in
`crates/builtins/src/pdps/cel/resolver.rs` and
`crates/builtins/src/pdps/opa/resolver.rs`;
`evaluation_error_denies_even_when_a_permit_fired` in
`crates/builtins/tests/cedar/basic_allow_deny.rs`;
`a_denial_with_an_evaluation_error_is_not_cached` and
`outage_fallbacks_are_not_cached_and_recovered_verdicts_are` in
`crates/builtins/tests/kubernetes_sar/main.rs`.
Limits: The proof is about the store. That its key covers the whole question,
that a decision gets the configured time, and that a lookup reads the clock and
the configuration only once it holds the store, is tested. The key is a SHA-256
digest, so two questions with the same digest would share a decision. The time
counts from when the decision came, and time that the machine spends suspended
may not count. Until it ends, the cache does not notice a policy or data that
changed outside PPE, nor a policy that reads the clock. A request that began
before a reload finishes with the policy it began with, and such requests can
share decisions made with it after the reload. A Kubernetes review that allows
is cached even if it also reports an error. An application's decision point that
wrongly marks a decision as cacheable is not covered.

**I56. A cached delegated token serves only the same delegation.**
(delegated-token-reuse) With a `cache:`, `delegator/oauth` and `delegator/vault`
reuse a token only for a request that brings the same credential and asks for
the same thing. For OAuth that is the same delegator, subject mode, actor,
target, audience, permissions and narrowing by the route. For Vault it is the
same subject mode, secret path and audience. With `this_workload` no caller's
credential is involved, so all callers share the token. An OAuth token is not
reused once its remaining life is under `staleness.floor_seconds`, nor longer
than `ttl_ceiling_seconds`, and a Vault secret is read again after `ttl_seconds`.
Use does not extend these times. A failed exchange is not cached.
Proved: `fn delegation` of `Encoder` in `crates/builtins/src/delegation_key.rs`:
two different OAuth delegations never give the HMAC the same bytes.
Tests: `a_value_counts_only_in_its_own_part`,
`a_credential_counts_to_its_last_byte`, `every_variant_has_its_own_key`,
`every_item_and_every_lifetime_counts` and the `varying_*` tests in
`crates/builtins/src/plugins/delegator_oauth/cache/key.rs`;
`an_entry_past_its_wall_clock_expiry_is_discarded`,
`an_entry_past_its_serve_window_is_discarded_though_its_token_lives_on`,
`use_does_not_extend_the_life_of_an_entry` and
`a_token_the_margin_swallows_is_never_served` in
`crates/builtins/src/plugins/delegator_oauth/cache/store.rs`;
`two_callers_are_never_handed_each_others_token`,
`another_audience_or_scope_is_another_exchange` and
`a_rejected_exchange_is_not_cached` in `crates/builtins/tests/oauth/cache_e2e.rs`;
`a_jwt_for_someone_or_somewhere_else_is_refused_and_not_cached` in
`crates/builtins/tests/oauth/oauth_e2e.rs`;
`only_the_same_read_has_the_same_key`, `a_credential_counts_to_its_last_byte`,
`an_expired_credential_is_read_again`, `use_does_not_extend_the_life_of_an_entry`
and `failed_mint_not_cached` in
`crates/builtins/src/plugins/delegator_vault/cache.rs`;
`cache_isolates_callers`, `cache_rejects_different_jwt_for_same_identity` and
`cache_isolates_identities_audiences_and_subject_modes` in
`crates/builtins/tests/vault/vault_e2e.rs`.
Limits: The proof is about the bytes that the OAuth key is made from. That every
part of a delegation is among them, the Vault key, the times and the store are
tested. The OAuth key is an HMAC and the Vault key holds a SHA-256 digest of the
credential, so two delegations with the same hash would share a token. Texts of
4 GiB or more are not covered. Requests that wait for one exchange share its
token, even one that is too short-lived to be kept. For OAuth, PPE goes by
`expires_in`, or 300 seconds without it, and does not read `exp` in the token.
The times count from when the exchange or read is complete, which for Vault
includes revoking the login token. Until an entry ends, the cache does not notice
that the token, the secret or the caller's credential was revoked or has expired.
PPE's own checks of the caller still run on each request, but a hit skips those
that belong to an exchange. The subject of the OAuth token is not compared again
with the identity that PPE resolved, which matters if the caller's own token does
not name its subject. A route that overrides only `capabilities:` or `on_error:`
can share the cache with other routes, and then gets a token that it might not
have been allowed to fetch. A hit needs no entry in the effect log.

**I57. The branch that a request's conditions choose authenticates it alone.**
(branch-choice) A `first_applicable:` group runs the first branch that applies: one
whose `when:` holds, or that has none. In an `exclusive: true` group, a request on
which more than one `when:` holds is denied. The request is also denied if no
branch applies, or if a `when:` that was evaluated has no answer. The chosen
branch has the last word. If one of its resolvers refuses, declines, fails, is
`mode: disabled` or does not run, or if the slot that `fills:` names stays empty,
the request is denied and no other branch is tried.
Proved: `fn settled`, `fn choose` and `fn fault` in
`crates/ppe-core/src/identity/conditional/choice.rs`.
Tests: `the_chosen_branch_decides_alone`,
`every_resolver_of_every_chosen_group_has_to_accept`,
`a_resolver_turned_off_while_a_request_waits_denies`,
`a_group_whose_only_resolver_is_unregistered_still_denies`,
`a_branch_resolver_registered_in_audit_mode_is_unavailable` and
`a_slot_filled_twice_in_a_list_with_a_group_is_a_collision` in
`crates/ppe-apl-runtime/tests/conditional_authentication_e2e.rs`;
`an_exclusive_group_evaluates_every_condition`,
`a_group_with_no_branch_that_holds_is_denied_even_beside_an_unconditional_entry`,
`a_branch_is_kept_only_when_its_own_resolver_completed` and
`a_resolver_completes_only_by_accepting` in
`crates/ppe-core/src/identity/conditional.rs`.
Limits: The proof is about the choice and the final check, given what each
condition answered and what each resolver did. How the engine finds those out,
and that every resolver of every chosen branch reaches the final check, is
tested. What a condition answers is I41. This is about groups only: the entries
beside a group run as well, and outside a group a declined credential goes on to
the next resolver. Once the choice is made, later conditions are not evaluated, so
an error in one goes unnoticed. Without `fills:`, a branch counts as done when its
resolvers accept the request, also if they set no identity. A step with its own
`config:` runs as an instance of its own, so disabling the plugin at run time does
not disable that step. A handler that a host annotates on `identity.resolve`
replaces the list, groups included. A host can ask again with another credential.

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
