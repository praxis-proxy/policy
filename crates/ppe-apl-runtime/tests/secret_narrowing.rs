// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

#![allow(
    missing_docs,
    clippy::expect_used,
    clippy::unwrap_used,
    reason = "test and example code"
)]

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use async_trait::async_trait;

use praxis_policy_apl_runtime::{AplOptions, register_apl};
use praxis_policy_core::cmf::enums::Role;
use praxis_policy_core::cmf::{CmfHook, Message, MessagePayload};
use praxis_policy_core::context::PluginContext;
use praxis_policy_core::delegation::{DelegationPayload, HOOK_TOKEN_DELEGATE, TokenDelegateHook};
use praxis_policy_core::elicitation::{ElicitationHook, ElicitationPayload, HOOK_ELICIT};
use praxis_policy_core::engine::PolicyEngine;
use praxis_policy_core::error::PluginError;
use praxis_policy_core::executor::PipelineResult;
use praxis_policy_core::extensions::MetaExtension;
use praxis_policy_core::factory::{PluginFactory, PluginInstance};
use praxis_policy_core::hooks::adapter::TypedHandlerAdapter;
use praxis_policy_core::hooks::payload::Extensions;
use praxis_policy_core::hooks::trait_def::{HookHandler, PluginResult};
use praxis_policy_core::host::InitExtensions;
use praxis_policy_core::identity::{
    HOOK_IDENTITY_RESOLVE, IdentityHook, IdentityPayload, TokenSource,
};
use praxis_policy_core::plugin::{Plugin, PluginConfig};
use praxis_policy_core::ratelimit_hook::HOOK_RATELIMIT_POST_IDENTITY;
use praxis_policy_core::registry::AnyHookHandler;
use praxis_policy_core::secrets::{SecretProviderRegistry, SecretRef};

// -----------------------------------------------------------------------------
// Constants
// -----------------------------------------------------------------------------

const TOOL_HOOK: &str = "cmf.tool_pre_invoke";

const RUN: &str = "run(probe)";

const STEPS: [(&str, &str); 3] = [
    (TOOL_HOOK, RUN),
    (HOOK_TOKEN_DELEGATE, "delegate(probe, target: api)"),
    (
        HOOK_ELICIT,
        r#"require_approval(probe, from: "alice@example.com")"#,
    ),
];

static NEXT_DIR: AtomicUsize = AtomicUsize::new(0);

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[tokio::test]
async fn a_dropped_grant_leaves_every_step_kind_without_the_secret() {
    for (hook, step) in STEPS {
        let fixture = Fixture::new();
        let engine = fixture
            .engine(hook, "{}", "[read_headers]", step)
            .await
            .expect("loads");

        call(&engine).await;
        assert_eq!(
            fixture.served(),
            [false],
            "{step} must run an instance without the dropped secret"
        );
    }
}

#[tokio::test]
async fn a_kept_grant_still_reaches_every_step_kind() {
    for (hook, step) in STEPS {
        let fixture = Fixture::new();
        let engine = fixture
            .engine(hook, "{}", "[read_secret:key]", step)
            .await
            .expect("loads");

        call(&engine).await;
        assert_eq!(fixture.served(), [true], "{step} keeps the granted secret");
    }
}

#[tokio::test]
async fn a_route_dropping_a_required_secret_denies() {
    let fixture = Fixture::new();
    let engine = fixture
        .engine(TOOL_HOOK, "{required: true}", "[read_headers]", RUN)
        .await
        .expect("the base instance initializes");

    let result = call(&engine).await;
    assert!(
        !result.continue_processing,
        "a plugin that could not initialize must not be skipped"
    );
    assert_eq!(
        result.violation.expect("a denial carries a violation").code,
        "plugin:probe"
    );
    assert!(fixture.served().is_empty(), "no instance served");
}

#[tokio::test]
async fn an_approver_that_cannot_start_for_a_route_denies() {
    let fixture = Fixture::new();
    let engine = fixture
        .engine(
            HOOK_ELICIT,
            "{required: true}",
            "[read_headers]",
            r#"require_approval(probe, from: "alice@example.com", on_error: continue)"#,
        )
        .await
        .expect("the base instance initializes");

    for _ in 0..2 {
        let result = call(&engine).await;
        assert!(
            !result.continue_processing,
            "a call must not go on without its approval"
        );
        assert_eq!(
            result.violation.expect("a denial carries a violation").code,
            "elicitation.invalid"
        );
    }
    assert!(fixture.served().is_empty(), "no instance served");
}

#[tokio::test]
async fn dropping_a_grant_outside_the_dispatch_plan_is_refused_at_load() {
    for hook in [HOOK_IDENTITY_RESOLVE, HOOK_RATELIMIT_POST_IDENTITY] {
        let fixture = Fixture::new();
        let error = fixture
            .engine(hook, "{}", "[read_headers]", "allow")
            .await
            .err()
            .expect("the drop cannot apply");
        assert!(
            error.contains("read_secret:key") && error.contains(hook),
            "the error names the grant and the hook: {error}"
        );

        Fixture::new()
            .engine(hook, "{}", "[read_headers, read_secret:key]", "allow")
            .await
            .expect("an override that keeps the grant loads");
    }
}

#[tokio::test]
async fn shutdown_reaches_route_instances_and_a_restart_rebuilds_them() {
    let fixture = Fixture::new();
    let engine = fixture
        .engine(TOOL_HOOK, "{}", "[read_headers]", RUN)
        .await
        .expect("loads");
    call(&engine).await;

    engine.shutdown().await;
    assert_eq!(
        fixture.shutdowns(),
        [true, false],
        "the base instance and the route's own are both shut down"
    );

    engine.initialize().await.expect("initializes again");
    call(&engine).await;
    engine.shutdown().await;
    assert_eq!(
        fixture.shutdowns(),
        [true, false, true, false],
        "a restarted engine serves a rebuilt route instance"
    );
    assert_eq!(
        fixture.route_instances(),
        2,
        "the instance shut down first must not serve again"
    );
}

#[tokio::test]
async fn building_one_route_leaves_another_routes_instance_running() {
    let fixture = Fixture::new();
    let engine = fixture
        .engine(TOOL_HOOK, "{}", "[read_headers]", RUN)
        .await
        .expect("loads");
    call_tool(&engine, "lookup").await;
    call_tool(&engine, "search").await;
    assert_eq!(fixture.route_instances(), 2, "each route has its own");

    for _ in 0..100 {
        tokio::task::yield_now().await;
    }
    assert!(
        fixture.shutdowns().is_empty(),
        "an instance a route still uses must keep running"
    );
}

#[tokio::test]
async fn a_replaced_route_instance_is_shut_down() {
    let fixture = Fixture::new();
    let engine = fixture
        .engine(TOOL_HOOK, "{}", "[read_headers]", RUN)
        .await
        .expect("loads");
    call(&engine).await;

    let other = Fixture::new();
    let cfg = PluginConfig {
        name: "other".to_owned(),
        hooks: vec![TOOL_HOOK.to_owned()],
        ..PluginConfig::default()
    };
    engine
        .register_handler_for_names::<CmfHook, _>(
            Arc::new(Probe {
                cfg: cfg.clone(),
                log: Arc::clone(&other.log),
                secret: OnceLock::new(),
            }),
            cfg,
            &[TOOL_HOOK],
        )
        .expect("registering a plugin invalidates cached routes");
    call(&engine).await;
    assert_eq!(fixture.route_instances(), 2, "the route was rebuilt");

    for _ in 0..100 {
        if !fixture.shutdowns().is_empty() {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert_eq!(
        fixture.shutdowns(),
        [false],
        "only the replaced instance is shut down, while the engine keeps serving"
    );

    engine.shutdown().await;
    assert_eq!(
        fixture.shutdowns(),
        [false, true, false],
        "each remaining instance is shut down once"
    );
}

#[tokio::test]
async fn shutdown_reaches_an_identity_instance_built_for_a_route() {
    let fixture = Fixture::new();
    let engine = fixture
        .engine(HOOK_IDENTITY_RESOLVE, "{}", "[read_secret:key]", "allow")
        .await
        .expect("loads");
    let (result, _background) = engine
        .invoke_named::<IdentityHook>(
            HOOK_IDENTITY_RESOLVE,
            IdentityPayload::new("token", TokenSource::Bearer),
            extensions("lookup"),
            None,
        )
        .await;
    assert!(result.continue_processing, "{:?}", result.violation);

    engine.shutdown().await;
    assert_eq!(
        fixture.shutdowns().len(),
        2,
        "the base instance and the route's own are both shut down"
    );
}

// -----------------------------------------------------------------------------
// Test Utilities
// -----------------------------------------------------------------------------

#[derive(Default)]
struct Log {
    initialized_without_secret: usize,
    served: Vec<bool>,
    shutdowns: Vec<bool>,
}

struct Fixture {
    dir: std::path::PathBuf,
    log: Arc<Mutex<Log>>,
}

impl Fixture {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!(
            "ppe-secret-narrowing-{}-{}",
            std::process::id(),
            NEXT_DIR.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).expect("temp dir");
        std::fs::write(dir.join("key"), "hunter2\n").expect("write the secret");
        Self {
            dir,
            log: Arc::default(),
        }
    }

    /// An initialized engine whose `probe` entry grants `key` and whose one
    /// route overrides its capabilities.
    async fn engine(
        &self,
        hook: &str,
        config: &str,
        route_capabilities: &str,
        step: &str,
    ) -> Result<Arc<PolicyEngine>, String> {
        let base = self.dir.display();
        let authentication = if hook == HOOK_IDENTITY_RESOLVE {
            "    authentication: [{ name: probe, config: { tag: route } }]\n"
        } else {
            ""
        };
        let rate_limits = if hook == HOOK_RATELIMIT_POST_IDENTITY {
            "    rate_limits: [probe]\n"
        } else {
            ""
        };
        let policy = format!(
            "
engine_settings:
  dispatch: policy
secrets:
  providers:
    local: {{ kind: file, base_dir: {base} }}
  values:
    key: {{ provider: local, ref: key }}
plugins:
  - name: probe
    kind: test/probe
    hooks: [{hook}]
    capabilities: [read_secret:key]
    config: {config}
routes:
  - tool: [lookup, search]
{authentication}{rate_limits}    plugins:
      probe:
        capabilities: {route_capabilities}
    authorization:
      pre_invocation:
        - '{step}'
"
        );
        let engine = Arc::new(PolicyEngine::default());
        assert!(
            engine.set_secret_providers(SecretProviderRegistry::with_builtin_backends()),
            "no providers are installed yet"
        );
        engine.register_factory("test/probe", Box::new(ProbeFactory(Arc::clone(&self.log))));
        register_apl(&engine, AplOptions::in_process());
        engine
            .load_config_yaml(&policy)
            .map_err(|error| error.to_string())?;
        engine
            .initialize()
            .await
            .map_err(|error| error.to_string())?;
        Ok(engine)
    }

    fn served(&self) -> Vec<bool> {
        self.log.lock().unwrap().served.clone()
    }

    fn shutdowns(&self) -> Vec<bool> {
        self.log.lock().unwrap().shutdowns.clone()
    }

    fn route_instances(&self) -> usize {
        self.log.lock().unwrap().initialized_without_secret
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Records, per call, whether the instance serving it holds the secret.
struct Probe {
    cfg: PluginConfig,
    log: Arc<Mutex<Log>>,
    secret: OnceLock<SecretRef>,
}

impl Probe {
    fn serve(&self) {
        let held = self.secret.get().is_some();
        self.log.lock().unwrap().served.push(held);
    }
}

#[async_trait]
impl Plugin for Probe {
    fn config(&self) -> &PluginConfig {
        &self.cfg
    }

    async fn initialize_with(&self, ext: &InitExtensions) -> Result<(), Box<PluginError>> {
        let required = self
            .cfg
            .config
            .as_ref()
            .is_some_and(|config| config.get("required").is_some());
        match ext.resolve_secret("key") {
            Ok(secret) => {
                self.secret.get_or_init(|| secret);
                Ok(())
            },
            Err(error) if required => Err(PluginError::Config {
                message: error.to_string(),
            }
            .boxed()),
            Err(_) => {
                self.log.lock().unwrap().initialized_without_secret += 1;
                Ok(())
            },
        }
    }

    async fn shutdown(&self) -> Result<(), Box<PluginError>> {
        let held = self.secret.get().is_some();
        self.log.lock().unwrap().shutdowns.push(held);
        Ok(())
    }
}

impl HookHandler<CmfHook> for Probe {
    async fn handle(
        &self,
        _payload: &MessagePayload,
        _extensions: &Extensions,
        _context: &mut PluginContext,
    ) -> PluginResult<MessagePayload> {
        self.serve();
        PluginResult::allow()
    }
}

impl HookHandler<TokenDelegateHook> for Probe {
    async fn handle(
        &self,
        _payload: &DelegationPayload,
        _extensions: &Extensions,
        _context: &mut PluginContext,
    ) -> PluginResult<DelegationPayload> {
        self.serve();
        PluginResult::allow()
    }
}

impl HookHandler<ElicitationHook> for Probe {
    async fn handle(
        &self,
        _payload: &ElicitationPayload,
        _extensions: &Extensions,
        _context: &mut PluginContext,
    ) -> PluginResult<ElicitationPayload> {
        self.serve();
        PluginResult::allow()
    }
}

impl HookHandler<IdentityHook> for Probe {
    async fn handle(
        &self,
        _payload: &IdentityPayload,
        _extensions: &Extensions,
        _context: &mut PluginContext,
    ) -> PluginResult<IdentityPayload> {
        self.serve();
        PluginResult::allow()
    }
}

struct ProbeFactory(Arc<Mutex<Log>>);

impl PluginFactory for ProbeFactory {
    fn create(&self, config: &PluginConfig) -> Result<PluginInstance, Box<PluginError>> {
        let plugin = Arc::new(Probe {
            cfg: config.clone(),
            log: Arc::clone(&self.0),
            secret: OnceLock::new(),
        });
        let handlers: Vec<(&'static str, Arc<dyn AnyHookHandler>)> = vec![
            (
                TOOL_HOOK,
                Arc::new(TypedHandlerAdapter::<CmfHook, _>::new(Arc::clone(&plugin))),
            ),
            (
                HOOK_TOKEN_DELEGATE,
                Arc::new(TypedHandlerAdapter::<TokenDelegateHook, _>::new(
                    Arc::clone(&plugin),
                )),
            ),
            (
                HOOK_IDENTITY_RESOLVE,
                Arc::new(TypedHandlerAdapter::<IdentityHook, _>::new(Arc::clone(
                    &plugin,
                ))),
            ),
            (
                HOOK_ELICIT,
                Arc::new(TypedHandlerAdapter::<ElicitationHook, _>::new(Arc::clone(
                    &plugin,
                ))),
            ),
        ];
        Ok(PluginInstance { plugin, handlers })
    }
}

async fn call(engine: &Arc<PolicyEngine>) -> PipelineResult {
    call_tool(engine, "lookup").await
}

async fn call_tool(engine: &Arc<PolicyEngine>, tool: &str) -> PipelineResult {
    let payload = MessagePayload {
        message: Message::text(Role::User, "hello"),
    };
    let (result, _background) = engine
        .invoke_named::<CmfHook>(TOOL_HOOK, payload, extensions(tool), None)
        .await;
    result
}

fn extensions(tool: &str) -> Extensions {
    Extensions {
        meta: Some(Arc::new(MetaExtension {
            entity_type: Some("tool".to_owned()),
            entity_name: Some(tool.to_owned()),
            ..MetaExtension::default()
        })),
        ..Extensions::default()
    }
}
