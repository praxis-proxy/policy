// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

// The engine's revocation check: where it runs, what it asks a route's
// checkers, and how their answer becomes pass or deny. The engine dispatches
// the question itself, on the snapshot of the dispatch being checked.
//
// The pipeline is sequential and chained, so the first checker to deny, in
// list order, stops it, and on allow the final payload's `vouched` holds every
// checker's vouches. A checker can only add to that set through
// `RevocationCheck::vouch`; one that discards the payload can only remove
// vouches, which denies. PPE believes a checker that vouches, for any slot.

use std::collections::BTreeSet;

use tracing::warn;

use super::coverage::{Ruling, rule};
use super::payload::{CheckPoint, IdentitySlot, RevocationCheck};
use super::{REVOCATION_UNAVAILABLE_CODE, REVOCATION_UNAVAILABLE_REASON, REVOKED_CODE};
use crate::error::PluginViolation;
use crate::executor::PipelineResult;
use crate::extensions::Extensions;
use crate::hooks::HookPhase;

// -----------------------------------------------------------------------------
// Constants
// -----------------------------------------------------------------------------

/// The codes the executor gives a checker that failed rather than answered:
/// an error, a timeout, a panic. Their reasons name the plugin and the
/// underlying failure, so they are replaced before reaching the caller.
const EXECUTION_FAILURE_CODES: [&str; 3] = ["plugin_error", "plugin_timeout", "plugin_panic"];

const UNAVAILABLE_STATUS: i64 = 503;

// -----------------------------------------------------------------------------
// Check Points
// -----------------------------------------------------------------------------

/// Where the engine checks revocation around one dispatch of `hook_name`:
/// before its pipeline runs, and after the pipeline allowed.
///
/// Keyed on the hook's registered phase, so no hook is named here. A `Pre`
/// hook is the request on its way to the upstream and is checked on both
/// sides of its pipeline. A `Post` hook is the response on its way back and
/// is checked once it allowed. Any other hook (identity resolution, rate
/// limits, delegation, the revocation hook itself) is not a wire boundary and
/// is not checked.
pub(crate) fn check_points(hook_name: &str) -> (Option<CheckPoint>, Option<CheckPoint>) {
    match crate::hooks::lookup_hook_metadata(hook_name).map(|meta| meta.phase) {
        Some(HookPhase::Pre) => (
            Some(CheckPoint::AfterAuthentication),
            Some(CheckPoint::BeforeDispatch),
        ),
        Some(HookPhase::Post) => (None, Some(CheckPoint::BeforeRelease)),
        Some(HookPhase::Unphased) | None => (None, None),
    }
}

// -----------------------------------------------------------------------------
// Question and Verdict
// -----------------------------------------------------------------------------

/// The question to put to a route's checkers at `check_point`: every identity
/// slot `extensions` has populated. `None` when the request resolved no
/// identity, which passes without asking.
pub(crate) fn question(
    extensions: &Extensions,
    check_point: CheckPoint,
) -> Option<RevocationCheck> {
    let slots = IdentitySlot::populated(extensions.security.as_deref());
    if slots.is_empty() {
        return None;
    }
    Some(RevocationCheck::new(check_point, slots))
}

/// Refuse an allowed check that did not execute every selected checker.
pub(crate) fn skipped_checkers(
    selected: usize,
    result: &PipelineResult,
) -> Option<PluginViolation> {
    let executed = result.decision_log.steps().len();
    if !result.is_denied() && executed < selected {
        warn!(
            selected,
            executed, "a selected revocation checker did not run; denying request"
        );
        return Some(unavailable());
    }
    None
}

/// Turn the checkers' answer to `asked` into pass (`None`) or the violation to
/// deny with.
///
/// Passes when no checker ran, because the route runs none: the engine refuses
/// a route whose checker is missing, disabled or skipped. Denies when a
/// checker denies, when a checker fails ([`REVOCATION_UNAVAILABLE_CODE`], with
/// a fixed reason), and when a slot `asked` names was vouched for by no
/// checker.
pub(crate) fn verdict(asked: &RevocationCheck, result: PipelineResult) -> Option<PluginViolation> {
    let check_point = asked.check_point();
    let checker_ran = !result.decision_log.steps().is_empty();
    let denied = result.is_denied() || result.violation.is_some();
    let nothing_vouched = BTreeSet::new();
    let vouched = RevocationCheck::from_pipeline_result(&result)
        .map_or(&nothing_vouched, RevocationCheck::vouched);

    match rule(asked.slots(), vouched, checker_ran, denied) {
        Ruling::Pass => None,
        Ruling::Refused => {
            let violation = result.violation.unwrap_or_else(unavailable);
            // When no checker ran, the engine refused the dispatch itself, for
            // a route it could not resolve or a checker missing from the
            // snapshot. That violation is already the caller's.
            Some(if checker_ran {
                caller_facing(violation, check_point)
            } else {
                violation
            })
        },
        Ruling::Unvouched(slots) => {
            warn!(
                check_point = ?check_point,
                slots = ?slots,
                "no revocation checker vouched for these identities, so the request is denied; \
                 the route needs a checker that covers how they authenticate, or an exclusion",
            );
            Some(unavailable())
        },
    }
}

// -----------------------------------------------------------------------------
// Utilities
// -----------------------------------------------------------------------------

/// The violation a checker's deny becomes for the caller.
///
/// A checker that failed instead of answering becomes
/// [`REVOCATION_UNAVAILABLE_CODE`] with the fixed reason, logged with what the
/// executor reported. A deny under any code but the two revocation codes still
/// denies, with a warning.
fn caller_facing(violation: PluginViolation, check_point: CheckPoint) -> PluginViolation {
    if EXECUTION_FAILURE_CODES.contains(&violation.code.as_str()) {
        warn!(
            check_point = ?check_point,
            plugin = violation.plugin_name.as_deref().unwrap_or_default(),
            code = %violation.code,
            reason = %violation.reason,
            "a revocation checker failed, so the request is denied as unavailable",
        );
        let mut replaced = unavailable();
        replaced.plugin_name = violation.plugin_name;
        return replaced;
    }
    if violation.code != REVOKED_CODE && violation.code != REVOCATION_UNAVAILABLE_CODE {
        warn!(
            check_point = ?check_point,
            plugin = violation.plugin_name.as_deref().unwrap_or_default(),
            code = %violation.code,
            "a revocation checker denied with a code other than auth.revoked or \
             auth.revocation_unavailable; the request is denied, but callers and audit expect \
             one of those two",
        );
    }
    violation
}

/// The violation for a revocation status that could not be established.
pub(crate) fn unavailable() -> PluginViolation {
    PluginViolation::new(REVOCATION_UNAVAILABLE_CODE, REVOCATION_UNAVAILABLE_REASON)
        .with_details(std::collections::HashMap::from([(
            "http.status".to_owned(),
            serde_json::json!(UNAVAILABLE_STATUS),
        )]))
        .with_proto_error_code(UNAVAILABLE_STATUS)
}

#[cfg(test)]
#[expect(clippy::expect_used, reason = "tests")]
mod tests {
    use super::*;

    // -------------------------------------------------------------------------
    // Tests
    // -------------------------------------------------------------------------

    #[test]
    fn a_failed_checker_is_reported_as_unavailable_without_its_reason() {
        for code in EXECUTION_FAILURE_CODES {
            let mut failed = PluginViolation::new(code, "Plugin 'kc' failed: https://kc.internal");
            failed.plugin_name = Some("kc".to_owned());

            let shown = caller_facing(failed, CheckPoint::AfterAuthentication);

            assert_eq!(shown.code, REVOCATION_UNAVAILABLE_CODE, "{code}");
            assert_eq!(shown.reason, REVOCATION_UNAVAILABLE_REASON, "{code}");
            assert_eq!(shown.plugin_name.as_deref(), Some("kc"), "{code}");
        }
    }

    #[test]
    fn a_checker_deny_passes_through_unchanged() {
        for code in [REVOKED_CODE, REVOCATION_UNAVAILABLE_CODE, "custom.blocked"] {
            let denied = PluginViolation::new(code, "reason");

            let shown = caller_facing(denied.clone(), CheckPoint::BeforeDispatch);

            assert_eq!(shown, denied, "{code} denies as the checker wrote it");
        }
    }

    #[test]
    fn a_refusal_without_a_violation_still_denies() {
        let asked = RevocationCheck::new(CheckPoint::BeforeDispatch, [IdentitySlot::Subject]);
        let mut refused = PipelineResult::allowed_with(
            Box::new(asked.clone()),
            Extensions::default(),
            crate::context::PluginContextTable::new(),
        );
        refused.continue_processing = false;

        let violation = verdict(&asked, refused).expect("the check was refused");

        assert_eq!(violation.code, REVOCATION_UNAVAILABLE_CODE);
    }

    #[tokio::test]
    async fn a_config_without_revocation_never_dispatches_the_hook() {
        let (engine, calls) = engine("routes:\n  - tool: t\n").await;

        let outcome = check(&engine, both_slots()).await;

        assert_eq!(outcome, None, "no checker configured, nothing to deny");
        assert_eq!(calls.load(Ordering::Acquire), 0, "the hook is never called");
    }

    #[tokio::test]
    async fn a_request_with_no_identity_is_not_checked() {
        let (engine, calls) = engine(&format!(
            "{}global:\n  revocation: [kc]\nroutes:\n  - tool: t\n",
            checker("kc", "{ vouch: [subject] }")
        ))
        .await;

        let outcome = check(&engine, Extensions::default().with_meta()).await;

        assert_eq!(outcome, None, "an anonymous request has no slot to check");
        assert_eq!(calls.load(Ordering::Acquire), 0, "the hook is never called");
    }

    #[tokio::test]
    async fn every_slot_vouched_for_passes() {
        let (engine, _) = engine(&format!(
            "{}global:\n  revocation: [kc]\nroutes:\n  - tool: t\n",
            checker("kc", "{ vouch: [subject, client] }")
        ))
        .await;

        assert_eq!(
            check(&engine, both_slots()).await,
            None,
            "both slots vouched"
        );
    }

    #[tokio::test]
    async fn a_slot_no_checker_vouched_for_denies_as_unavailable() {
        let (engine, _) = engine(&format!(
            "{}global:\n  revocation: [kc]\nroutes:\n  - tool: t\n",
            checker("kc", "{ vouch: [client] }")
        ))
        .await;

        let denied = check(&engine, both_slots())
            .await
            .expect("the subject was vouched for by no checker");

        assert_eq!(
            denied.code, REVOCATION_UNAVAILABLE_CODE,
            "unclaimed is unavailable"
        );
        assert_eq!(
            denied.reason, REVOCATION_UNAVAILABLE_REASON,
            "the fixed reason"
        );
    }

    #[tokio::test]
    async fn two_checkers_together_cover_both_slots() {
        let (engine, _) = engine(&format!(
            "{}{}global:\n  revocation: [users, agents]\nroutes:\n  - tool: t\n",
            checker("users", "{ vouch: [subject] }"),
            checker("agents", "{ vouch: [client] }")
        ))
        .await;

        assert_eq!(
            check(&engine, both_slots()).await,
            None,
            "each checker's vouch survives the next checker"
        );
    }

    #[tokio::test]
    async fn a_deny_wins_over_another_checkers_vouch() {
        let (engine, _) = engine(&format!(
            "{}{}global:\n  revocation: [kc, kill-list]\nroutes:\n  - tool: t\n",
            checker("kc", "{ vouch: [subject, client] }"),
            checker("kill-list", "{ deny: auth.revoked }")
        ))
        .await;

        let denied = check(&engine, both_slots())
            .await
            .expect("the kill list denies");

        assert_eq!(
            denied.code, REVOKED_CODE,
            "the checker's own code reaches the caller"
        );
    }

    #[tokio::test]
    async fn a_failing_checker_denies_as_unavailable_without_its_detail() {
        let (engine, _) = engine(&format!(
            "{}global:\n  revocation: [kc]\nroutes:\n  - tool: t\n",
            checker("kc", "{ fail: true }")
        ))
        .await;

        let denied = check(&engine, both_slots())
            .await
            .expect("a failed check denies");

        assert_eq!(
            denied.code, REVOCATION_UNAVAILABLE_CODE,
            "a failure is unavailable"
        );
        assert_eq!(
            denied.reason, REVOCATION_UNAVAILABLE_REASON,
            "the executor's reason, which names the plugin and its error, is replaced"
        );
    }

    #[tokio::test]
    async fn a_step_config_runs_its_own_instance() {
        let (engine, _) = engine(&format!(
            "{}global:\n  revocation: [kc]\nroutes:\n  - tool: t\n    revocation:\n      \
             replace_inherited: true\n      steps:\n        - name: kc\n          config: {{ \
             vouch: [subject, client] }}\n",
            checker("kc", "{ vouch: [] }")
        ))
        .await;

        assert_eq!(
            check(&engine, both_slots()).await,
            None,
            "the route's step vouches through its own config, not the base instance's"
        );
    }

    #[tokio::test]
    async fn an_unregistered_checker_denies_as_unavailable() {
        let (engine, _) = engine(&format!(
            "{}global:\n  revocation: [kc]\nroutes:\n  - tool: t\n",
            checker("kc", "{ vouch: [subject, client] }")
        ))
        .await;
        engine.unregister("kc");

        let denied = check(&engine, both_slots())
            .await
            .expect("a configured checker that is gone must not let requests through");

        assert_eq!(denied.code, REVOCATION_UNAVAILABLE_CODE, "missing checker");
    }

    #[tokio::test]
    async fn a_checker_registered_again_must_still_be_able_to_deny() {
        use crate::plugin::{OnError, PluginMode};

        for (mode, on_error, passes) in [
            (PluginMode::Sequential, OnError::Fail, true),
            (PluginMode::Sequential, OnError::Ignore, false),
            (PluginMode::Sequential, OnError::Disable, false),
            (PluginMode::Transform, OnError::Fail, false),
            (PluginMode::Audit, OnError::Fail, false),
            (PluginMode::Concurrent, OnError::Fail, false),
            (PluginMode::FireAndForget, OnError::Fail, false),
        ] {
            let (engine, calls) = engine(&format!(
                "{}global:\n  revocation: [kc]\nroutes:\n  - tool: t\n",
                checker("kc", "{ vouch: [subject, client] }")
            ))
            .await;
            let removed = engine.unregister("kc").expect("registered");
            let case = format!("{mode:?} with on_error: {on_error}");
            let config = PluginConfig {
                mode,
                on_error,
                ..removed.trusted_config().clone()
            };
            let again = Arc::new(Checker {
                calls: Arc::clone(&calls),
                cfg: config.clone(),
            });
            engine
                .register_raw::<crate::revocation::RevocationHook>(
                    Arc::<Checker>::clone(&again),
                    config,
                    Arc::new(CheckerHandler(again)),
                )
                .expect("the name is free");

            let denied = check(&engine, both_slots()).await;

            assert_eq!(
                denied.map(|violation| violation.code).as_deref(),
                (!passes).then_some(REVOCATION_UNAVAILABLE_CODE),
                "{case}"
            );
        }
    }

    #[tokio::test]
    async fn a_request_with_no_route_metadata_is_refused_when_only_revocation_is_configured() {
        let (engine, _) = engine(&format!(
            "{}global:\n  revocation: [kc]\n",
            checker("kc", "{ vouch: [subject, client] }")
        ))
        .await;
        engine.unregister("kc");
        let identified_but_unrouted = Extensions {
            security: both_slots().security,
            ..Extensions::default()
        };

        let denied = check(&engine, identified_but_unrouted)
            .await
            .expect("with its checker gone, the request must not pass on the unrouted path");

        assert_eq!(
            denied.code,
            crate::engine::VIOLATION_UNIDENTIFIED_REQUEST,
            "refused like any request a policy cannot route"
        );
    }

    #[tokio::test]
    async fn a_disabled_checker_denies_as_unavailable() {
        let (engine, calls) = engine(&format!(
            "{}{}engine_settings:\n  require_revocation: true\nglobal:\n  revocation: [kc, \
             kill-list]\nroutes:\n  - tool: t\n",
            checker("kc", "{ vouch: [subject, client] }"),
            checker("kill-list", "{ deny: auth.revoked }")
        ))
        .await;
        engine
            .get_plugin("kill-list")
            .expect("registered")
            .disable();

        let (events, sink) = crate::trace_capture::capturing();
        for _ in 0..2 {
            let denied = check(&engine, both_slots())
                .await
                .expect("a configured checker that cannot run must not let requests through");
            assert_eq!(denied.code, REVOCATION_UNAVAILABLE_CODE, "disabled checker");
        }
        let logged = events.matching("a revocation checker on this route is disabled");
        assert_eq!(logged.len(), 1, "logged once: {logged:?}");
        drop(sink);
        assert_eq!(
            calls.load(Ordering::Acquire),
            0,
            "the route is refused before any checker runs, so kc cannot vouch alone"
        );
    }

    #[tokio::test]
    async fn a_missing_checker_is_logged_once() {
        for steps in [
            "[kc]",
            "[{ name: kc, config: { vouch: [subject, client] } }]",
        ] {
            let (engine, _) = engine(&format!(
                "{}global:\n  revocation: {steps}\nroutes:\n  - tool: t\n",
                checker("kc", "{ vouch: [subject, client] }")
            ))
            .await;
            engine.unregister("kc");

            let (events, sink) = capturing();
            for _ in 0..3 {
                let denied = check(&engine, both_slots())
                    .await
                    .expect("a configured checker that is gone must not let requests through");
                assert_eq!(denied.code, REVOCATION_UNAVAILABLE_CODE, "{steps}");
            }
            let logged = events.matching("a revocation step has no checker");
            assert_eq!(logged.len(), 1, "logged once for {steps}: {logged:?}");
            drop(sink);
        }
    }

    #[tokio::test]
    async fn a_lenient_checker_is_logged_once() {
        use crate::plugin::{OnError, PluginMode};

        for (mode, on_error) in [
            (PluginMode::Sequential, OnError::Ignore),
            (PluginMode::Audit, OnError::Fail),
        ] {
            let (engine, calls) = engine(&format!(
                "{}global:\n  revocation: [kc]\nroutes:\n  - tool: t\n",
                checker("kc", "{ vouch: [subject, client] }")
            ))
            .await;
            let removed = engine.unregister("kc").expect("registered");
            let config = PluginConfig {
                mode,
                on_error,
                ..removed.trusted_config().clone()
            };
            let again = Arc::new(Checker {
                calls,
                cfg: config.clone(),
            });
            engine
                .register_raw::<crate::revocation::RevocationHook>(
                    Arc::<Checker>::clone(&again),
                    config,
                    Arc::new(CheckerHandler(again)),
                )
                .expect("the name is free");

            let (events, sink) = capturing();
            for _ in 0..3 {
                let denied = check(&engine, both_slots()).await.expect(
                    "a checker whose denial could be ignored must not let requests through",
                );
                assert_eq!(denied.code, REVOCATION_UNAVAILABLE_CODE, "{mode:?}");
            }
            let logged = events.matching("is not registered as `sequential`");
            assert_eq!(logged.len(), 1, "logged once for {mode:?}: {logged:?}");
            drop(sink);
        }
    }

    #[tokio::test]
    async fn unavailable_engine_denials_report_service_unavailable() {
        for (behavior, disable) in [
            ("{ fail: true }", false),
            ("{ vouch: [client] }", false),
            ("{ vouch: [subject, client] }", true),
        ] {
            let (engine, _) = engine(&format!(
                "{}global:\n  revocation: [kc]\nroutes:\n  - tool: t\n",
                checker("kc", behavior)
            ))
            .await;
            if disable {
                engine.get_plugin("kc").expect("registered").disable();
            }

            let denied = check(&engine, both_slots()).await.expect("unavailable");

            assert_eq!(denied.code, REVOCATION_UNAVAILABLE_CODE, "{behavior}");
            assert_eq!(
                denied.proto_error_code,
                Some(503),
                "host status for {behavior}"
            );
            assert_eq!(
                denied.details,
                HashMap::from([("http.status".to_owned(), serde_json::json!(503))]),
                "only the status is exposed for {behavior}"
            );
        }
    }

    #[tokio::test]
    async fn a_checker_disabled_after_selection_cannot_be_skipped() {
        for disable_all in [false, true] {
            let calls = Arc::new(AtomicUsize::new(0));
            let factory = CheckerFactory(Arc::clone(&calls));
            let entries: Vec<_> = ["kc", "kill-list"]
                .into_iter()
                .map(|name| {
                    let cfg = PluginConfig {
                        name: name.to_owned(),
                        hooks: vec![HOOK_REVOCATION_CHECK.to_owned()],
                        config: Some(if name == "kc" {
                            serde_json::json!({"vouch": ["subject", "client"]})
                        } else {
                            serde_json::json!({"deny": REVOKED_CODE})
                        }),
                        ..Default::default()
                    };
                    let instance = factory.create(&cfg).expect("the checker builds");
                    crate::registry::HookEntry {
                        plugin_ref: Arc::new(crate::registry::PluginRef::new(instance.plugin, cfg)),
                        handler: instance.handlers.into_iter().next().expect("one handler").1,
                    }
                })
                .collect();
            assert!(
                entries.iter().all(|entry| !entry.plugin_ref.is_disabled()),
                "route selection accepts enabled checkers"
            );
            for entry in entries.iter().skip(usize::from(!disable_all)) {
                entry.plugin_ref.disable();
            }

            let (result, _) = crate::executor::Executor::default()
                .execute(
                    &entries,
                    Box::new(RevocationCheck::new(
                        CheckPoint::BeforeRelease,
                        [IdentitySlot::Subject, IdentitySlot::Client],
                    )),
                    both_slots(),
                    None,
                    &tokio_util::task::TaskTracker::new(),
                )
                .await;
            let denied = skipped_checkers(entries.len(), &result)
                .expect("every selected checker must run before an allow");

            assert_eq!(denied.code, REVOCATION_UNAVAILABLE_CODE, "skipped checker");
            assert_eq!(denied.reason, REVOCATION_UNAVAILABLE_REASON, "fixed reason");
            assert_eq!(
                denied.proto_error_code,
                Some(503),
                "the skipped checker has the same wire status as a disabled checker"
            );
            assert_eq!(
                denied.details,
                HashMap::from([("http.status".to_owned(), serde_json::json!(503))]),
                "only the status reaches the caller"
            );
            assert_eq!(
                calls.load(Ordering::Acquire),
                usize::from(!disable_all),
                "the executor skips disabled entries, even when another checker vouches"
            );
        }
    }

    /// Every built-in hook, and where revocation is checked around it. A hook
    /// added to the metadata tables fails this until someone decides whether
    /// it is a request, a response, or internal to the engine, because an
    /// unphased boundary would let a revoked identity through unchecked.
    #[test]
    fn every_built_in_hook_has_its_check_points_decided() {
        const REQUEST: (Option<CheckPoint>, Option<CheckPoint>) = (
            Some(CheckPoint::AfterAuthentication),
            Some(CheckPoint::BeforeDispatch),
        );
        const RESPONSE: (Option<CheckPoint>, Option<CheckPoint>) =
            (None, Some(CheckPoint::BeforeRelease));
        const INTERNAL: (Option<CheckPoint>, Option<CheckPoint>) = (None, None);

        let decided: Vec<_> = BUILTIN_HOOK_METADATA
            .iter()
            .map(|(name, _)| (*name, check_points(name)))
            .collect();

        assert_eq!(
            decided,
            vec![
                ("cmf.tool_pre_invoke", REQUEST),
                ("cmf.tool_post_invoke", RESPONSE),
                ("cmf.llm_input", REQUEST),
                ("cmf.llm_output", RESPONSE),
                ("cmf.prompt_pre_invoke", REQUEST),
                ("cmf.prompt_post_invoke", RESPONSE),
                ("cmf.resource_pre_fetch", REQUEST),
                ("cmf.resource_post_fetch", RESPONSE),
                ("http.request", REQUEST),
                ("http.response", RESPONSE),
                ("identity.resolve", INTERNAL),
                ("token.delegate", INTERNAL),
                ("elicit", INTERNAL),
                ("metadata.fetch", INTERNAL),
                ("ratelimit.pre_identity", INTERNAL),
                ("ratelimit.post_identity", INTERNAL),
                ("ratelimit.llm_input", INTERNAL),
                ("ratelimit.llm_output", INTERNAL),
                ("revocation.check", INTERNAL),
                ("credential.bind", INTERNAL),
            ],
            "the revocation check points of the built-in hooks changed"
        );
        assert_eq!(
            check_points("no.such.hook"),
            INTERNAL,
            "a hook with no metadata"
        );
    }

    #[tokio::test]
    async fn a_revoked_request_is_denied_on_a_hook_with_no_plugin() {
        let (engine, calls) = engine(&format!(
            "{}global:\n  revocation: [kill-list]\nroutes:\n  - tool: t\n",
            checker("kill-list", "{ deny: auth.revoked }")
        ))
        .await;

        let result = invoke(&engine, HOOK_CMF_TOOL_PRE_INVOKE).await;

        assert_eq!(
            result.violation.map(|v| v.code).as_deref(),
            Some(REVOKED_CODE),
            "the route has no plugin on the hook, and the request is still refused"
        );
        assert_eq!(
            calls.load(Ordering::Acquire),
            1,
            "refused before the pipeline"
        );
    }

    #[tokio::test]
    async fn a_revoked_request_never_reaches_the_policy() {
        for (answer, runs) in [("vouch: [subject, client]", 1), ("deny: auth.revoked", 0)] {
            let (engine, _) = engine(&format!(
                "{}global:\n  revocation: [kc]\nroutes:\n  - tool: t\n",
                checker("kc", &format!("{{ {answer} }}"))
            ))
            .await;
            let reached = Arc::new(AtomicUsize::new(0));
            let config = PluginConfig {
                name: "policy".to_owned(),
                kind: "test/policy".to_owned(),
                hooks: vec![HOOK_CMF_TOOL_PRE_INVOKE.to_owned()],
                ..Default::default()
            };
            let counter = Arc::clone(&reached);
            let policy = Arc::new(Policy {
                config: config.clone(),
                run: Box::new(move || {
                    counter.fetch_add(1, Ordering::AcqRel);
                }),
            });
            engine.annotate_route("tool", "t", None, HOOK_CMF_TOOL_PRE_INVOKE, policy, config);

            let result = invoke(&engine, HOOK_CMF_TOOL_PRE_INVOKE).await;

            assert_eq!(result.is_denied(), runs == 0, "{answer}");
            assert_eq!(reached.load(Ordering::Acquire), runs, "{answer}");
        }
    }

    #[tokio::test]
    async fn an_allowed_request_is_checked_before_and_after_its_pipeline() {
        let (engine, calls) = engine(&format!(
            "{}global:\n  revocation: [kc]\nroutes:\n  - tool: t\n",
            checker("kc", "{ vouch: [subject, client] }")
        ))
        .await;

        let result = invoke(&engine, HOOK_CMF_TOOL_PRE_INVOKE).await;

        assert!(!result.is_denied(), "both slots vouched at both points");
        assert_eq!(calls.load(Ordering::Acquire), 2, "two check points");
    }

    #[tokio::test]
    async fn checks_share_the_request_context_table() {
        let (engine, _) = engine(&format!(
            "{}global:\n  revocation: [kc]\nroutes:\n  - tool: t\n",
            checker("kc", "{ vouch: [subject, client], tally: true }")
        ))
        .await;
        let kc = engine.get_plugin("kc").expect("registered").id();
        let mut seeded = PluginContextTable::default();
        seeded
            .local_states
            .insert(kc, HashMap::from([("tally".to_owned(), 10.into())]));

        let (result, _) = engine
            .invoke_by_name(
                HOOK_CMF_TOOL_PRE_INVOKE,
                Box::new(RevocationCheck::new(CheckPoint::AfterAuthentication, [])),
                both_slots(),
                Some(seeded),
            )
            .await;

        assert!(!result.is_denied(), "vouched at both points");
        assert_eq!(
            result
                .context_table
                .local_states
                .get(&kc)
                .and_then(|s| s.get("tally")),
            Some(&12.into()),
            "the check before the pipeline saw the host's 10, the check after it saw 11, and \
             the host gets 12 back"
        );
    }

    #[tokio::test]
    async fn an_unvouched_workload_denies_like_any_other_identity() {
        for (vouch, passes) in [
            ("[subject, client, workload]", true),
            ("[subject, client]", false),
        ] {
            let (engine, _) = engine(&format!(
                "{}global:\n  revocation: [kc]\nroutes:\n  - tool: t\n",
                checker("kc", &format!("{{ vouch: {vouch} }}"))
            ))
            .await;
            let mut extensions = both_slots();
            extensions.security = Some(Arc::new(SecurityExtension {
                caller_workload: Some(WorkloadIdentity::default()),
                client: Some(ClientExtension::default()),
                subject: Some(SubjectExtension::default()),
                ..SecurityExtension::default()
            }));

            for hook in [HOOK_CMF_TOOL_PRE_INVOKE, HOOK_CMF_TOOL_POST_INVOKE] {
                let result = dispatch(&engine, hook, extensions.clone()).await;

                assert_eq!(!result.is_denied(), passes, "{vouch} on {hook}");
            }
        }
    }

    #[tokio::test]
    async fn a_checker_cannot_narrow_the_question() {
        let (engine, _) = engine(&format!(
            "{}global:\n  revocation: [kc]\nroutes:\n  - tool: t\n",
            checker("kc", "{ asks_nothing: true }")
        ))
        .await;

        let denied = check(&engine, both_slots())
            .await
            .expect("the engine still asks about both identities");

        assert_eq!(denied.code, REVOCATION_UNAVAILABLE_CODE);
    }

    #[tokio::test]
    async fn a_checker_that_hangs_or_panics_denies_as_unavailable() {
        for fault in ["hang", "panic"] {
            let (engine, _) = engine(&format!(
                "engine_settings: {{ dispatch: policy, plugin_timeout: 1 }}\n{}global:\n  \
                 revocation: [kc]\nroutes:\n  - tool: t\n",
                checker("kc", &format!("{{ {fault}: true }}"))
            ))
            .await;

            let denied = check(&engine, both_slots()).await.expect("no answer came");

            assert_eq!(denied.code, "auth.revocation_unavailable", "{fault}");
            assert_eq!(denied.reason, "revocation status unavailable", "{fault}");
        }
    }

    /// The check after the policy asks the checkers of the configuration that
    /// the request started under.
    #[tokio::test]
    async fn a_reload_during_the_policy_does_not_lift_the_next_check() {
        let (engine, calls) = engine(&format!(
            "{}global:\n  revocation: [kc]\nroutes:\n  - tool: t\n",
            checker("kc", "{ vouch: [subject, client], revoke_from_call: 2 }")
        ))
        .await;
        let engine = Arc::new(engine);
        let config = PluginConfig {
            name: "policy".to_owned(),
            kind: "test/policy".to_owned(),
            hooks: vec![HOOK_CMF_TOOL_PRE_INVOKE.to_owned()],
            ..Default::default()
        };
        let reloaded = Arc::clone(&engine);
        let policy = Arc::new(Policy {
            config: config.clone(),
            run: Box::new(move || {
                let without = "engine_settings: { dispatch: policy }\nroutes:\n  - tool: t\n";
                reloaded
                    .load_config(crate::config::parse_config(without).expect("it parses"))
                    .expect("it loads");
            }),
        });
        engine.annotate_route("tool", "t", None, HOOK_CMF_TOOL_PRE_INVOKE, policy, config);

        let result = invoke(&engine, HOOK_CMF_TOOL_PRE_INVOKE).await;

        assert_eq!(
            result.violation.map(|v| v.code).as_deref(),
            Some(REVOKED_CODE),
            "the reload dropped the checker, but not for this request"
        );
        assert_eq!(calls.load(Ordering::Acquire), 2, "two check points");
        assert!(
            !invoke(&engine, HOOK_CMF_TOOL_PRE_INVOKE).await.is_denied(),
            "the next request runs under the new configuration"
        );
    }

    #[tokio::test]
    async fn a_revocation_during_the_pipeline_is_caught_before_dispatch() {
        let (engine, calls) = engine(&format!(
            "{}global:\n  revocation: [kc]\nroutes:\n  - tool: t\n",
            checker("kc", "{ vouch: [subject, client], revoke_from_call: 2 }")
        ))
        .await;

        let result = invoke(&engine, HOOK_CMF_TOOL_PRE_INVOKE).await;

        assert_eq!(
            result.violation.map(|v| v.code).as_deref(),
            Some(REVOKED_CODE),
            "the pipeline allowed, and the check after it denied"
        );
        assert!(
            result.modified_payload.is_none(),
            "a denial carries no payload"
        );
        assert_eq!(calls.load(Ordering::Acquire), 2, "two check points");
    }

    #[tokio::test]
    async fn a_response_is_checked_once_before_release() {
        let (engine, calls) = engine(&format!(
            "{}global:\n  revocation: [kc]\nroutes:\n  - tool: t\n",
            checker("kc", "{ vouch: [subject, client], revoke_from_call: 1 }")
        ))
        .await;

        let result = invoke(&engine, HOOK_CMF_TOOL_POST_INVOKE).await;

        assert_eq!(
            result.violation.map(|v| v.code).as_deref(),
            Some(REVOKED_CODE),
            "the response is withheld"
        );
        assert_eq!(calls.load(Ordering::Acquire), 1, "one check point");
    }

    #[tokio::test]
    async fn response_revocation_uses_the_selected_route_after_a_header_is_removed() {
        let routes = "
engine_settings:
  dispatch: policy
routes:
  - http:
      path_prefix: /v1
      headers: { x-route-select: selected }
    revocation: [kc]
  - http: { path_prefix: /v1 }
";
        let yaml = format!("{}{}", checker("kc", "{ deny: auth.revoked }"), routes);
        let parsed = crate::config::parse_config(&merge_plugin_lists(&yaml))
            .expect("the route fixture parses");
        let selected_route = parsed
            .routes
            .first()
            .expect("the selected route is configured");
        let (entity_type, mut names) = crate::config::route_entity_identity(selected_route)
            .expect("the selected HTTP route has an identity");
        let route_name = names.remove(0);
        let (engine, calls) = engine(&yaml).await;
        SetSelectorHeader::annotate(&engine, entity_type, &route_name, None);

        let mut extensions = response_without_path();
        let http = Arc::make_mut(extensions.http.as_mut().expect("HTTP response extension"));
        http.method = Some("GET".to_owned());
        http.path = Some("/v1/private".to_owned());
        http.request_headers
            .insert("x-route-select".to_owned(), "selected".to_owned());
        let result = engine
            .invoke_named::<HttpHook>(HOOK_HTTP_RESPONSE, HttpPayload, extensions, None)
            .await
            .0;

        assert_eq!(
            result.violation.map(|violation| violation.code).as_deref(),
            Some(REVOKED_CODE),
            "the selected route's checker still refuses after the response handler removes its selector header"
        );
        assert_eq!(
            calls.load(Ordering::Acquire),
            1,
            "the selected checker runs"
        );
    }

    #[tokio::test]
    async fn response_revocation_stays_global_after_a_header_is_added() {
        let (engine, calls) = engine(&format!(
            "{}engine_settings:\n  dispatch: policy\nglobal:\n  revocation: [kc]\nroutes:\n  \
             - http:\n      path_prefix: /v1\n      headers: {{ x-route-select: selected }}\n    \
             revocation:\n      replace_inherited: true\n      steps: []\n",
            checker("kc", "{ deny: auth.revoked }")
        ))
        .await;
        SetSelectorHeader::annotate(&engine, ENTITY_HTTP, ENTITY_NAME_GLOBAL, Some("selected"));

        let mut extensions = response_without_path();
        let http = Arc::make_mut(extensions.http.as_mut().expect("HTTP response extension"));
        http.method = Some("GET".to_owned());
        http.path = Some("/v1/private".to_owned());
        let result = engine
            .invoke_named::<HttpHook>(HOOK_HTTP_RESPONSE, HttpPayload, extensions, None)
            .await
            .0;

        assert_eq!(
            result.violation.map(|violation| violation.code).as_deref(),
            Some(REVOKED_CODE),
            "a response that matched no route stays under the global checker after a handler \
             adds the header of a route that opts out of revocation"
        );
        assert!(
            calls.load(Ordering::Acquire) >= 1,
            "the global checker runs"
        );
    }

    #[tokio::test]
    async fn an_unphased_hook_is_never_checked() {
        let (engine, calls) = engine(&format!(
            "{}global:\n  revocation: [kill-list]\nroutes:\n  - tool: t\n",
            checker("kill-list", "{ deny: auth.revoked }")
        ))
        .await;

        let result = invoke(&engine, HOOK_IDENTITY_RESOLVE).await;

        assert!(!result.is_denied(), "identity resolution is not a boundary");
        assert_eq!(calls.load(Ordering::Acquire), 0, "never asked");
    }

    #[tokio::test]
    async fn an_http_route_checker_with_no_path_warns_once() {
        let (engine, _) = engine(&format!(
            "{}{}global:\n  revocation: [kc]\nroutes:\n  - http: {{ path_prefix: /v1 }}\n    \
             revocation: [kill-list]\n",
            checker("kc", "{ vouch: [subject, client] }"),
            checker("kill-list", "{ deny: auth.revoked }")
        ))
        .await;
        let (events, sink) = capturing();

        for _ in 0..3 {
            let result = dispatch(&engine, HOOK_HTTP_RESPONSE, response_without_path()).await;
            assert!(
                !result.is_denied(),
                "without a path only the global checker can run"
            );
        }

        let warnings = events.matching("declares revocation:");
        assert_eq!(warnings.len(), 1, "the warning latches: {warnings:?}");
        assert!(
            warnings
                .first()
                .is_some_and(|warning| warning.contains("/v1")),
            "the warning names the route whose checkers could not run: {warnings:?}"
        );
        drop(sink);
    }

    #[tokio::test]
    async fn checker_entries_never_enter_the_route_cache() {
        let (engine, calls) = engine(&format!(
            "{}global:\n  revocation: [kc]\nroutes:\n  - tool: t\n",
            checker("kc", "{ vouch: [subject, client] }")
        ))
        .await;

        let result = invoke(&engine, HOOK_CMF_TOOL_PRE_INVOKE).await;

        assert!(!result.is_denied(), "both slots vouched");
        assert_eq!(calls.load(Ordering::Acquire), 2, "both check points ran");
        assert_eq!(
            engine.routing_cache_size(),
            0,
            "a fill from a request on an older snapshot would outlive a reload's clear and keep \
             serving that generation's checkers"
        );
    }

    #[tokio::test]
    async fn a_host_is_told_to_call_every_checked_hook() {
        let (engine, _) = engine(&format!(
            "{}global:\n  revocation: [kc]\nroutes:\n  - tool: t\n",
            checker("kc", "{ vouch: [subject, client] }")
        ))
        .await;

        let reported: Vec<_> = BUILTIN_HOOK_METADATA
            .iter()
            .filter(|(name, _)| engine.has_hooks_for(name))
            .map(|(name, _)| *name)
            .collect();

        assert_eq!(
            reported,
            vec![
                "cmf.tool_pre_invoke",
                "cmf.tool_post_invoke",
                "cmf.llm_input",
                "cmf.llm_output",
                "cmf.prompt_pre_invoke",
                "cmf.prompt_post_invoke",
                "cmf.resource_pre_fetch",
                "cmf.resource_post_fetch",
                "http.request",
                "http.response",
                "revocation.check",
            ],
            "a host that skips a hook has_hooks_for denies would skip its revocation check"
        );
    }

    #[tokio::test]
    async fn without_revocation_no_hook_is_reported_for_it() {
        let (engine, _) = engine("routes:\n  - tool: t\n").await;

        let reported: Vec<_> = BUILTIN_HOOK_METADATA
            .iter()
            .filter(|(name, _)| engine.has_hooks_for(name))
            .map(|(name, _)| *name)
            .collect();

        assert!(reported.is_empty(), "nothing is configured: {reported:?}");
    }

    // -------------------------------------------------------------------------
    // Test Utilities
    // -------------------------------------------------------------------------

    use std::collections::HashMap;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use async_trait::async_trait;

    use crate::cmf::constants::{
        ENTITY_HTTP, ENTITY_NAME_GLOBAL, HOOK_CMF_TOOL_POST_INVOKE, HOOK_CMF_TOOL_PRE_INVOKE,
    };
    use crate::context::{PluginContext, PluginContextTable};
    use crate::engine::PolicyEngine;
    use crate::error::PluginError;
    use crate::extensions::HttpExtension;
    use crate::extensions::MetaExtension;
    use crate::extensions::security::{
        ClientExtension, SecurityExtension, SubjectExtension, WorkloadIdentity,
    };
    use crate::factory::{PluginFactory, PluginInstance};
    use crate::hooks::metadata::BUILTIN_HOOK_METADATA;
    use crate::hooks::payload::PluginPayload;
    use crate::hooks::trait_def::{HookTypeDef as _, PluginResult};
    use crate::http_hook::{HOOK_HTTP_RESPONSE, HttpHook, HttpPayload};
    use crate::identity::HOOK_IDENTITY_RESOLVE;
    use crate::plugin::{Plugin, PluginConfig};
    use crate::registry::AnyHookHandler;
    use crate::revocation::{HOOK_REVOCATION_CHECK, RevocationHook};
    use crate::trace_capture::capturing;

    const KIND: &str = "test/checker";

    /// A checker plugin declaration with the behavior `config` describes.
    fn checker(name: &str, config: &str) -> String {
        format!(
            "plugins:\n  - name: {name}\n    kind: {KIND}\n    hooks: [revocation.check]\n    \
             config: {config}\n"
        )
    }

    /// An initialized engine for `yaml`, and a count of checker invocations.
    async fn engine(yaml: &str) -> (PolicyEngine, Arc<AtomicUsize>) {
        let calls = Arc::new(AtomicUsize::new(0));
        let engine = PolicyEngine::default();
        engine.register_factory(KIND, Box::new(CheckerFactory(Arc::clone(&calls))));
        let document = merge_plugin_lists(yaml);
        engine
            .load_config(crate::config::parse_config(&document).expect("the fixture parses"))
            .expect("the fixture loads");
        engine.initialize().await.expect("initialize");
        (engine, calls)
    }

    /// Fold repeated `plugins:` headers from concatenated [`checker`] fixtures
    /// into one list.
    fn merge_plugin_lists(yaml: &str) -> String {
        let mut seen = false;
        yaml.split_inclusive('\n')
            .filter(|line| {
                if *line == "plugins:\n" {
                    let first = !seen;
                    seen = true;
                    first
                } else {
                    true
                }
            })
            .collect()
    }

    /// Run one check point, the one a response gets, for `extensions`.
    async fn check(engine: &PolicyEngine, extensions: Extensions) -> Option<PluginViolation> {
        dispatch(engine, HOOK_CMF_TOOL_POST_INVOKE, extensions)
            .await
            .violation
    }

    /// Dispatch `hook` for a request on `tool:t` carrying a subject and a
    /// client.
    async fn invoke(engine: &PolicyEngine, hook: &str) -> PipelineResult {
        dispatch(engine, hook, both_slots()).await
    }

    /// Dispatch `hook` with `extensions`, as a host would. No plugin reads the
    /// payload, so any will do.
    async fn dispatch(engine: &PolicyEngine, hook: &str, extensions: Extensions) -> PipelineResult {
        let payload = RevocationCheck::new(CheckPoint::AfterAuthentication, []);
        engine
            .invoke_by_name(hook, Box::new(payload), extensions, None)
            .await
            .0
    }

    /// A request on `tool:t` carrying a subject and a client.
    fn both_slots() -> Extensions {
        Extensions {
            security: Some(Arc::new(SecurityExtension {
                client: Some(ClientExtension::default()),
                subject: Some(SubjectExtension::default()),
                ..SecurityExtension::default()
            })),
            ..Extensions::default().with_meta()
        }
    }

    /// An HTTP response carrying a subject and a client but no request path.
    fn response_without_path() -> Extensions {
        Extensions {
            http: Some(Arc::new(HttpExtension::default())),
            meta: Some(Arc::new(MetaExtension {
                entity_type: Some(ENTITY_HTTP.to_owned()),
                entity_name: Some(ENTITY_NAME_GLOBAL.to_owned()),
                ..Default::default()
            })),
            ..both_slots()
        }
    }

    trait WithMeta {
        fn with_meta(self) -> Self;
    }

    impl WithMeta for Extensions {
        fn with_meta(self) -> Self {
            Self {
                meta: Some(Arc::new(MetaExtension {
                    entity_type: Some("tool".to_owned()),
                    entity_name: Some("t".to_owned()),
                    ..Default::default()
                })),
                ..self
            }
        }
    }

    struct Checker {
        calls: Arc<AtomicUsize>,
        cfg: PluginConfig,
    }

    impl Checker {
        fn setting(&self, key: &str) -> Option<&serde_json::Value> {
            self.cfg.config.as_ref().and_then(|config| config.get(key))
        }
    }

    #[async_trait]
    impl Plugin for Checker {
        fn config(&self) -> &PluginConfig {
            &self.cfg
        }
    }

    struct CheckerHandler(Arc<Checker>);

    #[async_trait]
    impl AnyHookHandler for CheckerHandler {
        async fn invoke(
            &self,
            payload: &dyn PluginPayload,
            _extensions: &Extensions,
            ctx: &mut PluginContext,
        ) -> Result<Box<dyn std::any::Any + Send + Sync>, Box<PluginError>> {
            let checker = &self.0;
            let call = checker.calls.fetch_add(1, Ordering::AcqRel) + 1;
            if checker.setting("tally") == Some(&serde_json::Value::Bool(true)) {
                let seen = ctx
                    .local_state
                    .get("tally")
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or_default();
                ctx.local_state.insert("tally".into(), (seen + 1).into());
            }
            let revoked_by_now = checker
                .setting("revoke_from_call")
                .and_then(serde_json::Value::as_u64)
                .is_some_and(|from| call as u64 >= from);
            if revoked_by_now {
                return Ok(crate::executor::erase_result(
                    PluginResult::<RevocationCheck>::deny(PluginViolation::new(
                        REVOKED_CODE,
                        "revoked",
                    )),
                ));
            }
            if checker.setting("hang").is_some() {
                std::future::pending::<()>().await;
            }
            assert!(checker.setting("panic").is_none(), "asked to panic");
            if checker.setting("asks_nothing").is_some() {
                return Ok(crate::executor::erase_result(PluginResult::modify_payload(
                    RevocationCheck::new(CheckPoint::BeforeRelease, []),
                )));
            }
            if checker.setting("fail") == Some(&serde_json::Value::Bool(true)) {
                return Err(Box::new(PluginError::Config {
                    message: "introspection endpoint https://kc.internal unreachable".to_owned(),
                }));
            }
            if let Some(code) = checker.setting("deny").and_then(serde_json::Value::as_str) {
                return Ok(crate::executor::erase_result(
                    PluginResult::<RevocationCheck>::deny(PluginViolation::new(code, "revoked")),
                ));
            }
            let mut answer = payload
                .as_any()
                .downcast_ref::<RevocationCheck>()
                .expect("the revocation hook carries a RevocationCheck")
                .clone();
            for slot in checker
                .setting("vouch")
                .and_then(serde_json::Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(serde_json::Value::as_str)
            {
                answer = answer.vouch(match slot {
                    "subject" => IdentitySlot::Subject,
                    "client" => IdentitySlot::Client,
                    _ => IdentitySlot::CallerWorkload,
                });
            }
            Ok(crate::executor::erase_result(PluginResult::modify_payload(
                answer,
            )))
        }

        fn hook_type_name(&self) -> &'static str {
            RevocationHook::NAME
        }
    }

    struct CheckerFactory(Arc<AtomicUsize>);

    impl PluginFactory for CheckerFactory {
        fn create(&self, config: &PluginConfig) -> Result<PluginInstance, Box<PluginError>> {
            let checker = Arc::new(Checker {
                calls: Arc::clone(&self.0),
                cfg: config.clone(),
            });
            let plugin: Arc<dyn Plugin> = checker.clone();
            Ok(PluginInstance {
                plugin,
                handlers: vec![(HOOK_REVOCATION_CHECK, Arc::new(CheckerHandler(checker)))],
            })
        }
    }

    /// A request handler that allows, after calling `run`.
    struct Policy {
        config: PluginConfig,
        run: Box<dyn Fn() + Send + Sync>,
    }

    #[async_trait]
    impl Plugin for Policy {
        fn config(&self) -> &PluginConfig {
            &self.config
        }
    }

    #[async_trait]
    impl AnyHookHandler for Policy {
        async fn invoke(
            &self,
            _payload: &dyn PluginPayload,
            _extensions: &Extensions,
            _ctx: &mut PluginContext,
        ) -> Result<Box<dyn std::any::Any + Send + Sync>, Box<PluginError>> {
            (self.run)();
            Ok(crate::executor::erase_result(
                PluginResult::<HttpPayload>::allow(),
            ))
        }

        fn hook_type_name(&self) -> &'static str {
            HOOK_CMF_TOOL_PRE_INVOKE
        }
    }

    /// A response handler that sets the `x-route-select` request header to
    /// `value`, or removes it when `value` is `None`.
    struct SetSelectorHeader {
        config: PluginConfig,
        value: Option<&'static str>,
    }

    impl SetSelectorHeader {
        fn annotate(
            engine: &PolicyEngine,
            entity_type: &str,
            name: &str,
            value: Option<&'static str>,
        ) {
            let config = PluginConfig {
                name: "set-selector".to_owned(),
                kind: "test/set-selector".to_owned(),
                hooks: vec![HOOK_HTTP_RESPONSE.to_owned()],
                capabilities: ["write_headers".to_owned()].into(),
                ..Default::default()
            };
            engine.annotate_route(
                entity_type,
                name,
                None,
                HOOK_HTTP_RESPONSE,
                Arc::new(Self {
                    config: config.clone(),
                    value,
                }),
                config,
            );
        }
    }

    #[async_trait]
    impl Plugin for SetSelectorHeader {
        fn config(&self) -> &PluginConfig {
            &self.config
        }
    }

    #[async_trait]
    impl AnyHookHandler for SetSelectorHeader {
        async fn invoke(
            &self,
            _payload: &dyn PluginPayload,
            extensions: &crate::hooks::payload::Extensions,
            _ctx: &mut PluginContext,
        ) -> Result<Box<dyn std::any::Any + Send + Sync>, Box<PluginError>> {
            let mut updated = extensions.cow_copy();
            let token = updated
                .http_write_token
                .as_ref()
                .expect("write_headers grants a write token");
            let http = updated
                .http
                .as_mut()
                .expect("write_headers grants the HTTP slot");
            let headers = &mut http.write(token).request_headers;
            let previous = match self.value {
                Some(value) => headers.insert("x-route-select".to_owned(), value.to_owned()),
                None => headers.remove("x-route-select"),
            };
            assert_eq!(
                previous.is_some(),
                self.value.is_none(),
                "the handler sees the request headers it changes"
            );
            Ok(crate::executor::erase_result(
                PluginResult::<HttpPayload>::modify_extensions(updated),
            ))
        }

        fn hook_type_name(&self) -> &'static str {
            HttpHook::NAME
        }
    }
}
