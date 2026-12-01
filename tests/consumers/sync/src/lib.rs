// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! A synchronous host: ordinary `#[test]`s drive the public blocking
//! lifecycle with no async runtime in the build.

#[cfg(test)]
#[allow(clippy::expect_used, clippy::panic, reason = "tests")]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use async_trait::async_trait;
    use policy::praxis_policy_apl_core::{
        AttributeBag, Decision, PdpCall, PdpDecision, PdpDialect, PdpError, PdpResolver,
    };
    use policy::praxis_policy_core::cmf::Message;
    use policy::praxis_policy_core::cmf::enums::Role;
    use policy::praxis_policy_core::extensions::MetaExtension;
    use policy::prelude::{
        CmfHook, Extensions, HookHandler, MessagePayload, Plugin, PluginConfig, PluginContext,
        PluginError, PluginFactory, PluginInstance, PluginMode, PluginResult, TypedHandlerAdapter,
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

    // -------------------------------------------------------------------------
    // Test Utilities
    // -------------------------------------------------------------------------

    struct Host {
        engine: Arc<PolicyEngine>,
        pdp: Arc<ExprPdp>,
        plugin_calls: Arc<AtomicUsize>,
    }

    impl Host {
        fn start(yaml: &str) -> Self {
            let pdp = Arc::new(ExprPdp::default());
            let factory = CounterFactory::default();
            let plugin_calls = Arc::clone(&factory.calls);
            let engine = Arc::new(PolicyEngine::default());
            engine.register_factory("counter", Box::new(factory));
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
            engine
                .initialize_blocking()
                .expect("the engine initializes");
            Self {
                engine,
                pdp,
                plugin_calls,
            }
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
