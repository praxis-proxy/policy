// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! A synchronous host: ordinary `#[test]`s drive the public blocking
//! lifecycle with no async runtime in the build.

#[cfg(test)]
#[allow(clippy::expect_used, clippy::panic, reason = "tests")]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex, mpsc};
    use std::time::Duration;

    use async_trait::async_trait;
    use policy::praxis_policy_apl_core::{
        AttributeBag, Decision, PdpCall, PdpDecision, PdpDialect, PdpError, PdpResolver,
    };
    use policy::praxis_policy_core::cmf::Message;
    use policy::praxis_policy_core::cmf::enums::Role;
    use policy::praxis_policy_core::extensions::MetaExtension;
    use policy::prelude::{
        CmfHook, Extensions, HookHandler, MessagePayload, Plugin, PluginConfig, PluginContext,
        PluginError, PluginFactory, PluginInstance, PluginMode, PluginResult, PluginViolation,
        TypedHandlerAdapter,
    };
    use policy::{AplOptions, DispatchCache, MemorySessionStore, PolicyEngine, register_apl};

    const POLICY: &str = r#"
engine_settings:
  dispatch: policy
plugins:
  - name: counter
    kind: counter
    hooks: [cmf.tool_pre_invoke]
routes:
  - tool: allowed
    authorization:
      pre_invocation:
        - cel:
            expr: "allow"
        - "run(counter)"
  - tool: denied
    authorization:
      pre_invocation:
        - cel:
            expr: "deny"
        - "run(counter)"
"#;

    /// A `parallel:` block with `short_circuit_on_deny: false`, which governs
    /// concurrent plugins only: a `parallel:` block still stops at a deny.
    const PARALLEL: &str = r#"
engine_settings:
  dispatch: policy
  short_circuit_on_deny: false
plugins:
  - name: denier
    kind: denier
    hooks: [cmf.tool_pre_invoke]
    mode: concurrent
  - name: counter
    kind: counter
    hooks: [cmf.tool_pre_invoke]
    mode: concurrent
routes:
  - tool: parallel
    authorization:
      pre_invocation:
        - parallel:
            - "run(denier)"
            - "run(counter)"
"#;

    const FIRE_AND_FORGET_RELOAD: &str = r#"
engine_settings:
  dispatch: policy
plugins:
  - name: late
    kind: counter
    hooks: [cmf.tool_pre_invoke]
    mode: fire_and_forget
routes:
  - tool: late
    authorization:
      pre_invocation:
        - "run(late)"
"#;

    // -------------------------------------------------------------------------
    // Tests
    // -------------------------------------------------------------------------

    #[test]
    fn an_allowed_route_runs_its_pdp_and_its_plugin() {
        let host = Host::start(POLICY);

        let result = host.call("allowed");

        assert!(
            result.continue_processing,
            "the PDP allows and the plugin allows: {:?}",
            result.violation
        );
        assert_eq!(host.pdp.calls(), 1, "the PDP step must run once");
        assert_eq!(host.plugin_calls(), 1, "the plugin step must run once");
        host.engine
            .shutdown_blocking()
            .expect("a sync host has no async work to drain");
    }

    #[test]
    fn a_denied_route_short_circuits_before_its_plugin() {
        let host = Host::start(POLICY);

        let result = host.call("denied");

        assert!(result.is_denied(), "the PDP denies the route");
        assert_eq!(host.pdp.calls(), 1, "the PDP step must run once");
        assert_eq!(
            host.plugin_calls(),
            0,
            "a deny stops the route before the plugin"
        );
        host.engine
            .shutdown_blocking()
            .expect("a sync host has no async work to drain");
    }

    #[test]
    fn a_parallel_block_reports_its_first_deny_and_starts_no_later_branch() {
        let host = Host::start(PARALLEL);

        let result = host.call("parallel");

        let violation = result.violation.as_ref().expect("the block denies");
        assert_eq!(
            violation.reason, DENIER_REASON,
            "the first branch's deny is the one reported: {violation:?}"
        );
        assert_eq!(
            host.plugin_calls(),
            0,
            "no branch after the deny starts on the calling thread"
        );
        host.engine
            .shutdown_blocking()
            .expect("a sync host has no async work to drain");
    }

    #[test]
    fn a_fire_and_forget_plugin_is_refused_at_initialize() {
        let engine = Arc::new(PolicyEngine::default());
        engine.register_factory("counter", Box::new(CounterFactory::default()));
        engine
            .load_config_yaml(
                "engine_settings:\n  dispatch: hooks\nplugins:\n  - name: counter\n    \
                 kind: counter\n    hooks: [cmf.tool_pre_invoke]\n    mode: fire_and_forget\n",
            )
            .expect("the config parses");

        let err = engine
            .initialize_blocking()
            .expect_err("a sync host cannot run fire-and-forget work");

        assert!(
            err.to_string().contains("counter") && err.to_string().contains("audit"),
            "the error names the plugin and the sync alternative: {err}"
        );
    }

    #[test]
    fn a_reload_cannot_add_fire_and_forget_work_and_keeps_the_previous_policy() {
        let host = Host::start(POLICY);
        let err = host
            .engine
            .load_config_yaml(FIRE_AND_FORGET_RELOAD)
            .expect_err("an initialized sync engine cannot take fire-and-forget work");

        assert!(
            err.to_string().contains("fire_and_forget"),
            "refused for the mode, not another reason: {err}"
        );
        assert!(
            host.call("allowed").continue_processing,
            "the previous policy still evaluates"
        );
        assert_eq!(
            host.plugin_calls(),
            1,
            "the previous plugin still runs inline"
        );
    }

    #[test]
    fn a_registration_cannot_add_fire_and_forget_work_and_keeps_the_previous_policy() {
        let host = Host::start(POLICY);
        let (plugin, config) = late_fire_and_forget();

        let err = host
            .engine
            .register_handler::<CmfHook, Counter>(plugin, config)
            .expect_err("an initialized sync engine cannot take fire-and-forget work");

        assert!(
            err.to_string().contains("fire_and_forget"),
            "refused for the mode, not another reason: {err}"
        );
        assert!(
            host.call("allowed").continue_processing,
            "the previous policy still evaluates"
        );
        assert_eq!(
            host.plugin_calls(),
            1,
            "the previous plugin still runs inline"
        );
    }

    #[test]
    fn a_restarted_sync_engine_runs_its_policy_and_still_refuses_fire_and_forget_work() {
        let host = Host::start(POLICY);
        let first = host.call("allowed");
        host.engine
            .shutdown_blocking()
            .expect("a sync host has no async work to drain");
        host.engine
            .initialize_blocking()
            .expect("the same engine initializes again");

        let second = host.call("allowed");
        let (plugin, config) = late_fire_and_forget();
        let late = host
            .engine
            .register_handler::<CmfHook, Counter>(plugin, config)
            .map_err(|e| e.to_string());

        assert!(
            first.continue_processing && second.continue_processing,
            "the policy runs before and after the restart"
        );
        assert_eq!(
            host.plugin_calls(),
            2,
            "the plugin runs once in each lifecycle"
        );
        assert!(
            late.as_ref().is_err_and(|e| e.contains("fire_and_forget")),
            "the restarted sync engine still refuses fire-and-forget work: {late:?}"
        );
    }

    #[test]
    fn a_reload_overlapping_a_sync_initialize_cannot_publish_fire_and_forget_work() {
        let host = Host::loaded(POLICY);
        let (pause, held) = pause();
        host.engine.register_factory(
            "paused",
            Box::new(PausedFactory {
                inner: CounterFactory::default(),
                pause,
            }),
        );
        let reload = FIRE_AND_FORGET_RELOAD.replace("kind: counter", "kind: paused");
        let engine = Arc::clone(&host.engine);
        let (reload_tx, reload_rx) = mpsc::channel();
        std::thread::spawn(move || {
            let outcome = engine.load_config_yaml(&reload).map_err(|e| e.to_string());
            let _ = reload_tx.send(outcome);
        });

        held.wait_until_arrived();
        host.engine
            .initialize_blocking()
            .expect("initialize accepts the registry it sees");
        held.release();
        let reload = reload_rx
            .recv_timeout(WATCHDOG)
            .expect("the reload returns");

        assert!(
            reload
                .as_ref()
                .is_err_and(|e| e.contains("fire_and_forget")),
            "a reload that started before initialize cannot publish after it: {reload:?}"
        );
        assert!(
            host.engine.get_plugin("late").is_none(),
            "nothing from the refused reload is registered"
        );
        assert!(
            host.call("allowed").continue_processing,
            "the previous policy still evaluates"
        );
        assert_eq!(
            host.plugin_calls(),
            1,
            "the previous plugin still runs inline"
        );
    }

    #[test]
    fn a_registration_overlapping_a_sync_initialize_cannot_publish_fire_and_forget_work() {
        let host = Host::loaded(POLICY);
        let (pause, held) = pause();
        let config = PluginConfig {
            name: "init-pause".to_owned(),
            kind: "init-pause".to_owned(),
            hooks: vec!["cmf.tool_pre_invoke".to_owned()],
            ..Default::default()
        };
        let paused = Arc::new(InitPause {
            cfg: config.clone(),
            pause,
        });
        host.engine
            .register_handler::<CmfHook, InitPause>(paused, config)
            .expect("registered before initialize");
        let engine = Arc::clone(&host.engine);
        let (init_tx, init_rx) = mpsc::channel();
        std::thread::spawn(move || {
            let outcome = engine.initialize_blocking().map_err(|e| e.to_string());
            let _ = init_tx.send(outcome);
        });

        held.wait_until_arrived();
        let (plugin, config) = late_fire_and_forget();
        let late = host
            .engine
            .register_handler::<CmfHook, Counter>(plugin, config)
            .map_err(|e| e.to_string());
        held.release();
        let initialized = init_rx.recv_timeout(WATCHDOG).expect("initialize returns");

        assert_eq!(initialized, Ok(()), "initialize completes");
        assert!(
            late.as_ref().is_err_and(|e| e.contains("fire_and_forget")),
            "a registration during initialize cannot publish fire-and-forget work: {late:?}"
        );
        assert!(
            host.engine.get_plugin("late").is_none(),
            "nothing from the refused registration is registered"
        );
        assert!(
            host.call("allowed").continue_processing,
            "the previous policy still evaluates"
        );
        assert_eq!(
            host.plugin_calls(),
            1,
            "the previous plugin still runs inline"
        );
    }

    // -------------------------------------------------------------------------
    // Test Utilities
    // -------------------------------------------------------------------------

    /// How long either side of a [`Pause`] waits before the test fails rather
    /// than hangs.
    const WATCHDOG: Duration = Duration::from_secs(10);

    /// A late `fire_and_forget` plugin and its config, for the update tests.
    fn late_fire_and_forget() -> (Arc<Counter>, PluginConfig) {
        let config = PluginConfig {
            name: "late".to_owned(),
            kind: "counter".to_owned(),
            hooks: vec!["cmf.tool_pre_invoke".to_owned()],
            mode: PluginMode::FireAndForget,
            ..Default::default()
        };
        let plugin = Arc::new(Counter {
            calls: Arc::new(AtomicUsize::new(0)),
            cfg: config.clone(),
        });
        (plugin, config)
    }

    /// Hold one thread at a known point while the test drives another.
    fn pause() -> (Pause, Held) {
        let (arrived_tx, arrived_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let pause = Pause {
            arrived: Mutex::new(arrived_tx),
            release: Mutex::new(release_rx),
        };
        let held = Held {
            arrived: arrived_rx,
            release: release_tx,
        };
        (pause, held)
    }

    /// The paused side: announces it has arrived, then waits to be released.
    struct Pause {
        arrived: Mutex<mpsc::Sender<()>>,
        release: Mutex<mpsc::Receiver<()>>,
    }

    impl Pause {
        fn hold(&self) {
            let _ = self.arrived.lock().expect("unpoisoned").send(());
            self.release
                .lock()
                .expect("unpoisoned")
                .recv_timeout(WATCHDOG)
                .expect("the test releases the pause");
        }
    }

    /// The test's side of a [`Pause`].
    struct Held {
        arrived: mpsc::Receiver<()>,
        release: mpsc::Sender<()>,
    }

    impl Held {
        fn release(&self) {
            let _ = self.release.send(());
        }

        fn wait_until_arrived(&self) {
            self.arrived
                .recv_timeout(WATCHDOG)
                .expect("the paused thread arrives");
        }
    }

    /// Creates counters, pausing inside `create` each time.
    struct PausedFactory {
        inner: CounterFactory,
        pause: Pause,
    }

    impl PluginFactory for PausedFactory {
        fn create(&self, config: &PluginConfig) -> Result<PluginInstance, Box<PluginError>> {
            self.pause.hold();
            self.inner.create(config)
        }
    }

    /// A plugin that pauses inside its own initialization.
    struct InitPause {
        cfg: PluginConfig,
        pause: Pause,
    }

    #[async_trait]
    impl Plugin for InitPause {
        fn config(&self) -> &PluginConfig {
            &self.cfg
        }

        async fn initialize(&self) -> Result<(), Box<PluginError>> {
            self.pause.hold();
            Ok(())
        }
    }

    impl HookHandler<CmfHook> for InitPause {
        async fn handle(
            &self,
            _payload: &MessagePayload,
            _extensions: &Extensions,
            _ctx: &mut PluginContext,
        ) -> PluginResult<MessagePayload> {
            PluginResult::allow()
        }
    }

    struct Host {
        engine: Arc<PolicyEngine>,
        pdp: Arc<ExprPdp>,
        plugin_calls: Arc<AtomicUsize>,
    }

    impl Host {
        fn loaded(yaml: &str) -> Self {
            let pdp = Arc::new(ExprPdp::default());
            let factory = CounterFactory::default();
            let plugin_calls = Arc::clone(&factory.calls);
            let engine = Arc::new(PolicyEngine::default());
            engine.register_factory("counter", Box::new(factory));
            engine.register_factory("denier", Box::new(DenierFactory));
            register_apl(
                &engine,
                AplOptions {
                    dispatch_cache: Arc::new(DispatchCache::new()),
                    session_store: Arc::new(MemorySessionStore::new()),
                    pdps: vec![pdp.clone()],
                    pdp_factories: Vec::new(),
                    session_store_factories: Vec::new(),
                    base_capabilities: None,
                },
            );
            engine.load_config_yaml(yaml).expect("the policy loads");
            Self {
                engine,
                pdp,
                plugin_calls,
            }
        }

        fn start(yaml: &str) -> Self {
            let host = Self::loaded(yaml);
            host.engine
                .initialize_blocking()
                .expect("the engine initializes");
            host
        }

        fn call(&self, tool: &str) -> policy::praxis_policy_core::executor::PipelineResult {
            let meta = MetaExtension {
                entity_type: Some("tool".to_owned()),
                entity_name: Some(tool.to_owned()),
                ..Default::default()
            };
            let extensions = Extensions {
                meta: Some(Arc::new(meta)),
                ..Default::default()
            };
            let payload = MessagePayload {
                message: Message::text(Role::User, "hello"),
            };
            self.engine.invoke_named_blocking::<CmfHook>(
                "cmf.tool_pre_invoke",
                payload,
                extensions,
                None,
            )
        }

        fn plugin_calls(&self) -> usize {
            self.plugin_calls.load(Ordering::SeqCst)
        }
    }

    #[derive(Default)]
    struct ExprPdp {
        calls: AtomicUsize,
    }

    impl ExprPdp {
        fn calls(&self) -> usize {
            self.calls.load(Ordering::SeqCst)
        }
    }

    #[async_trait]
    impl PdpResolver for ExprPdp {
        fn dialect(&self) -> PdpDialect {
            PdpDialect::Cel
        }

        async fn evaluate(
            &self,
            call: &PdpCall,
            _bag: &AttributeBag,
        ) -> Result<PdpDecision, PdpError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let decision = if format!("{:?}", call.args).contains("deny") {
                Decision::Deny {
                    reason: Some("the expression denies".to_owned()),
                    rule_source: "sync-consumer".to_owned(),
                }
            } else {
                Decision::Allow
            };
            Ok(PdpDecision {
                cacheable: false,
                decision,
                diagnostics: Vec::new(),
            })
        }
    }

    struct Counter {
        calls: Arc<AtomicUsize>,
        cfg: PluginConfig,
    }

    impl Plugin for Counter {
        fn config(&self) -> &PluginConfig {
            &self.cfg
        }
    }

    impl HookHandler<CmfHook> for Counter {
        async fn handle(
            &self,
            _payload: &MessagePayload,
            _extensions: &Extensions,
            _ctx: &mut PluginContext,
        ) -> PluginResult<MessagePayload> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            PluginResult::allow()
        }
    }

    const DENIER_REASON: &str = "the first branch denies";

    /// Denies every call.
    struct Denier {
        cfg: PluginConfig,
    }

    impl Plugin for Denier {
        fn config(&self) -> &PluginConfig {
            &self.cfg
        }
    }

    impl HookHandler<CmfHook> for Denier {
        async fn handle(
            &self,
            _payload: &MessagePayload,
            _extensions: &Extensions,
            _ctx: &mut PluginContext,
        ) -> PluginResult<MessagePayload> {
            PluginResult::deny(PluginViolation::new("parallel_deny", DENIER_REASON))
        }
    }

    struct DenierFactory;

    impl PluginFactory for DenierFactory {
        fn create(&self, config: &PluginConfig) -> Result<PluginInstance, Box<PluginError>> {
            let plugin = Arc::new(Denier {
                cfg: config.clone(),
            });
            Ok(PluginInstance {
                plugin: plugin.clone(),
                handlers: vec![(
                    "cmf.tool_pre_invoke",
                    Arc::new(TypedHandlerAdapter::<CmfHook, _>::new(plugin)),
                )],
            })
        }
    }

    #[derive(Default)]
    struct CounterFactory {
        calls: Arc<AtomicUsize>,
    }

    impl PluginFactory for CounterFactory {
        fn create(&self, config: &PluginConfig) -> Result<PluginInstance, Box<PluginError>> {
            let plugin = Arc::new(Counter {
                calls: Arc::clone(&self.calls),
                cfg: config.clone(),
            });
            Ok(PluginInstance {
                plugin: plugin.clone(),
                handlers: vec![(
                    "cmf.tool_pre_invoke",
                    Arc::new(TypedHandlerAdapter::<CmfHook, _>::new(plugin)),
                )],
            })
        }
    }
}
