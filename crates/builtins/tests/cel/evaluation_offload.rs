// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

// A CEL evaluation must not occupy the async worker that awaits it. Each case
// runs a real `CelResolver` whose custom function blocks, or panics, inside
// `Program::execute`. Offloading needs the `tokio` feature; without it, or
// when the caller drives the call, the evaluation runs on the calling thread.

use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use praxis_policy_apl_core::attributes::AttributeBag;
use praxis_policy_apl_core::evaluator::Decision;
use praxis_policy_apl_core::step::{PdpCall, PdpDialect, PdpError, PdpResolver as _};
use praxis_policy_apl_runtime::{CachedPdpResolver, DecisionCacheConfig};
use praxis_policy_builtins::pdps::cel::{CelResolver, OnError};

// -----------------------------------------------------------------------------
// Constants
// -----------------------------------------------------------------------------

const PANIC_MARKER: &str = "PANIC-MARKER-7f3a";

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[test]
fn a_caller_driven_cel_evaluation_runs_on_the_calling_thread() {
    let evaluated_on = Arc::new(Mutex::new(None));
    let resolver = CelResolver::new()
        .with_functions({
            let evaluated_on = Arc::clone(&evaluated_on);
            move |ctx| {
                let evaluated_on = Arc::clone(&evaluated_on);
                ctx.add_function("where_am_i", move || -> bool {
                    *evaluated_on.lock().expect("thread record") =
                        Some(std::thread::current().id());
                    true
                })
            }
        })
        .expect("where_am_i is not a stdlib name");

    let decision = praxis_policy_orchestration::block_on(
        resolver.evaluate(&cel_call("where_am_i()"), &AttributeBag::new()),
    )
    .expect("evaluation");

    assert_eq!(decision.decision, Decision::Allow, "{decision:?}");
    assert_eq!(
        *evaluated_on.lock().expect("thread record"),
        Some(std::thread::current().id()),
        "with no runtime to hand it to, the evaluation runs inline"
    );
}

#[tokio::test]
async fn panicking_cel_function_fails_closed_even_when_on_error_allows() {
    let calls = Arc::new(AtomicUsize::new(0));
    let resolver = CelResolver::new()
        .with_on_error(OnError::Allow)
        .with_functions({
            let calls = Arc::clone(&calls);
            move |ctx| {
                let calls = Arc::clone(&calls);
                ctx.add_function("explode", move || -> bool {
                    calls.fetch_add(1, Ordering::SeqCst);
                    panic!("{PANIC_MARKER}")
                })
            }
        })
        .expect("explode is not a stdlib name");
    let cached = CachedPdpResolver::wrap(
        Arc::new(resolver),
        DecisionCacheConfig::new(Duration::from_secs(60), NonZeroUsize::MIN).expect("positive ttl"),
        Weak::new(),
    );
    let bag = AttributeBag::new();

    for attempt in 1..=2 {
        let error = cached
            .evaluate(&cel_call("explode()"), &bag)
            .await
            .expect_err("a panicking evaluation must not produce a decision");

        assert!(matches!(error, PdpError::Dispatch(_)), "{error:?}");
        assert!(
            !format!("{error:?} {error}").contains(PANIC_MARKER),
            "the panic message must not reach the caller: {error:?}"
        );
        assert_eq!(
            calls.load(Ordering::SeqCst),
            attempt,
            "the failure must be re-evaluated, not served from the decision cache"
        );
    }
    let recovered = cached
        .evaluate(&cel_call("true"), &bag)
        .await
        .expect("the resolver stays usable after a panic");
    assert_eq!(recovered.decision, Decision::Allow, "{recovered:?}");
}

// -----------------------------------------------------------------------------
// Test Utilities
// -----------------------------------------------------------------------------

fn cel_call(expr: &str) -> PdpCall {
    let mut args = serde_yaml::Mapping::new();
    args.insert("expr".into(), expr.into());
    PdpCall {
        dialect: PdpDialect::Cel,
        args: serde_yaml::Value::Mapping(args),
    }
}

// -----------------------------------------------------------------------------
// Offloaded to the blocking pool
// -----------------------------------------------------------------------------

/// Cases that need a Tokio runtime to hand the evaluation to.
#[cfg(feature = "tokio")]
mod offloaded {
    use std::sync::Condvar;
    use std::sync::atomic::AtomicBool;

    use praxis_policy_apl_runtime::{AplOptions, register_apl};
    use praxis_policy_core::cmf::CmfHook;
    use praxis_policy_core::decision::PluginAction;
    use praxis_policy_core::engine::PolicyEngine;
    use praxis_policy_core::hooks::payload::Extensions;
    use tokio::sync::Notify;

    use super::super::visitor_cel_config::{meta_for_tool, payload};
    use super::*;

    /// Real-time bound on a gated function. A blocked runtime cannot fire its own
    /// timers, so this is what ends a regressed run.
    const FAILSAFE: Duration = Duration::from_secs(10);

    const ROUTE_HANDLER: &str = "apl::tool::check_access::pre";

    const TIMEOUT_YAML: &str = r#"
    engine_settings:
      dispatch: policy
      plugin_timeout: 1
    routes:
      - tool: check_access
        authorization:
          pre_invocation:
            - cel:
                expr: "slow()"
    "#;

    #[tokio::test(flavor = "current_thread")]
    async fn slow_cel_evaluation_allows_other_tasks_to_progress() {
        let (resolver, gate) = gated_resolver();
        let _release = ReleaseOnDrop(Arc::clone(&gate));
        let observer = tokio::spawn({
            let gate = Arc::clone(&gate);
            async move {
                gate.entered.notified().await;
                let running = gate.is_running();
                gate.release();
                running
            }
        });
        let evaluation = tokio::spawn(async move {
            resolver
                .evaluate(&cel_call("slow()"), &AttributeBag::new())
                .await
        });

        let observed_running = observer.await.expect("observer task");
        let decision = evaluation
            .await
            .expect("evaluation task")
            .expect("evaluation");

        assert!(
            observed_running,
            "another task must run while slow() is still executing"
        );
        assert!(
            !gate.expired(),
            "slow() must be released by the observer, not by the failsafe"
        );
        assert_eq!(decision.decision, Decision::Allow, "{decision:?}");
    }

    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn slow_cel_evaluation_is_reported_as_a_handler_timeout() {
        let (resolver, gate) = gated_resolver();
        let _release = ReleaseOnDrop(Arc::clone(&gate));
        let engine = Arc::new(PolicyEngine::default());
        let mut options = AplOptions::in_process();
        options.pdps = vec![Arc::new(resolver)];
        register_apl(&engine, options);
        engine
            .load_config_yaml(TIMEOUT_YAML)
            .expect("configuration loads");
        engine.initialize().await.expect("engine initializes");
        let invocation = tokio::spawn({
            let engine = Arc::clone(&engine);
            let extensions = Extensions {
                meta: Some(Arc::new(meta_for_tool("check_access"))),
                ..Default::default()
            };
            async move {
                engine
                    .invoke_named::<CmfHook>("cmf.tool_pre_invoke", payload(), extensions, None)
                    .await
                    .0
            }
        });

        gate.entered.notified().await;
        tokio::time::advance(Duration::from_millis(999)).await;
        tokio::task::yield_now().await;
        assert!(
            !invocation.is_finished(),
            "the executor must wait for the handler until its deadline"
        );
        tokio::time::advance(Duration::from_millis(1)).await;
        let result = invocation.await.expect("invocation task");
        assert!(
            gate.is_running(),
            "the executor must return while slow() is still executing"
        );
        gate.release();
        gate.exited.notified().await;

        assert!(
            !gate.expired(),
            "slow() must be released by the test, not by the failsafe"
        );
        assert!(
            !result.continue_processing,
            "a timed-out route handler must deny"
        );
        let violation = result.violation.as_ref().expect("timeout violation");
        assert_eq!(violation.code, "plugin_timeout", "{violation:?}");
        assert_eq!(
            violation.plugin_name.as_deref(),
            Some(ROUTE_HANDLER),
            "{violation:?}"
        );
        let actions: Vec<_> = result
            .decision_log
            .steps()
            .iter()
            .filter(|step| step.plugin_name == ROUTE_HANDLER)
            .map(|step| &step.action)
            .collect();
        assert_eq!(
            actions,
            [&PluginAction::Error("timed out".to_owned())],
            "the late CEL result must not replace the recorded timeout"
        );
    }

    /// Holds the CEL function `slow()` inside `Program::execute` until released.
    #[derive(Default)]
    struct Gate {
        entered: Notify,
        exited: Notify,
        expired: AtomicBool,
        open: Mutex<bool>,
        opened: Condvar,
        running: AtomicBool,
    }

    impl Gate {
        fn hold(&self) -> bool {
            self.running.store(true, Ordering::SeqCst);
            self.entered.notify_one();
            let open = self.open.lock().expect("gate lock");
            let (_open, wait) = self
                .opened
                .wait_timeout_while(open, FAILSAFE, |open| !*open)
                .expect("gate lock");
            self.expired.fetch_or(wait.timed_out(), Ordering::SeqCst);
            self.running.store(false, Ordering::SeqCst);
            self.exited.notify_one();
            true
        }

        fn expired(&self) -> bool {
            self.expired.load(Ordering::SeqCst)
        }

        fn is_running(&self) -> bool {
            self.running.load(Ordering::SeqCst)
        }

        fn release(&self) {
            *self.open.lock().expect("gate lock") = true;
            self.opened.notify_all();
        }
    }

    /// Releases the gate when a test ends early, so the runtime can shut down.
    struct ReleaseOnDrop(Arc<Gate>);

    impl Drop for ReleaseOnDrop {
        fn drop(&mut self) {
            self.0.release();
        }
    }

    fn gated_resolver() -> (CelResolver, Arc<Gate>) {
        let gate = Arc::new(Gate::default());
        let resolver = CelResolver::new()
            .with_functions({
                let gate = Arc::clone(&gate);
                move |ctx| {
                    let gate = Arc::clone(&gate);
                    ctx.add_function("slow", move || gate.hold())
                }
            })
            .expect("slow is not a stdlib name");
        (resolver, gate)
    }
}
