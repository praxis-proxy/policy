// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

// The snapshot a `load_config_yaml` call is still building.
//
// Visitors receive the engine itself, and may read the new configuration
// through it or install route handlers on it. Those calls have to act on the
// configuration being loaded, while every request keeps the one in force. The
// walk is synchronous, so its thread tells the two apart: calls made on that
// thread act on the staged snapshot, and no other thread can see it.

use std::cell::RefCell;
use std::rc::Rc;
use std::sync::Arc;

use crate::engine::{PolicyEngine, RuntimeSnapshot};

// -----------------------------------------------------------------------------
// Constants
// -----------------------------------------------------------------------------

/// The generation of a snapshot no request can reach yet. No published snapshot
/// has it, so the route cache keeps nothing that was resolved during the walk.
pub(crate) const UNPUBLISHED_GENERATION: u64 = u64::MAX;

thread_local! {
    // A stack, because a visitor may load a configuration on another engine.
    static STAGED: RefCell<Vec<(Arc<PolicyEngine>, StagedRuntime)>> =
        const { RefCell::new(Vec::new()) };
}

// -----------------------------------------------------------------------------
// Staged Runtime
// -----------------------------------------------------------------------------

/// The snapshot this thread is building for one engine.
#[derive(Clone)]
pub(crate) struct StagedRuntime(Rc<RefCell<Arc<RuntimeSnapshot>>>);

impl StagedRuntime {
    /// The snapshot `engine` is being given by a load on this thread, if any.
    pub(crate) fn of(engine: &PolicyEngine) -> Option<Self> {
        // An engine used while the thread shuts down finds the stack gone, and
        // such a thread is not loading a configuration.
        STAGED
            .try_with(|staged| {
                staged
                    .borrow()
                    .iter()
                    .rev()
                    .find(|(loading, _)| std::ptr::eq(Arc::as_ptr(loading), engine))
                    .map(|(_, runtime)| runtime.clone())
            })
            .ok()
            .flatten()
    }

    /// The snapshot as the walk has left it so far.
    pub(crate) fn load(&self) -> Arc<RuntimeSnapshot> {
        Arc::clone(&self.0.borrow())
    }

    /// Replace the snapshot the rest of the walk sees.
    pub(crate) fn store(&self, snapshot: RuntimeSnapshot) {
        let replaced = self.0.replace(Arc::new(snapshot));
        // Dropping it can run a plugin's own `Drop`, which may call the engine,
        // so the cell must no longer be borrowed.
        drop(replaced);
    }
}

/// Unstages the snapshot when the walk ends, also when a visitor panics.
struct Unstage;

impl Drop for Unstage {
    fn drop(&mut self) {
        let ended = STAGED.with_borrow_mut(Vec::pop);
        // Outside the borrow, for the reason `StagedRuntime::store` gives.
        drop(ended);
    }
}

/// Run `walk` with `snapshot` staged on `engine`, and return what it left.
///
/// Until this returns, calls this thread makes on `engine` read and change the
/// staged snapshot instead of the one in force.
pub(crate) fn with_staged<E>(
    engine: &Arc<PolicyEngine>,
    snapshot: RuntimeSnapshot,
    walk: impl FnOnce() -> Result<(), E>,
) -> Result<Arc<RuntimeSnapshot>, E> {
    let runtime = StagedRuntime(Rc::new(RefCell::new(Arc::new(snapshot))));
    STAGED.with_borrow_mut(|staged| staged.push((Arc::clone(engine), runtime.clone())));
    let unstage = Unstage;

    walk()?;

    drop(unstage);
    Ok(runtime.load())
}

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[cfg(test)]
#[allow(
    clippy::expect_used,
    clippy::panic,
    clippy::unwrap_used,
    reason = "tests"
)]
mod tests {
    use std::sync::Mutex;

    use super::*;
    use crate::cmf::{CmfHook, MessagePayload};
    use crate::config::DispatchMode;
    use crate::context::PluginContext;
    use crate::error::PluginError;
    use crate::hooks::payload::Extensions;
    use crate::hooks::trait_def::{HookHandler, PluginResult};
    use crate::plugin::{Plugin, PluginConfig};
    use crate::visitor::{ConfigVisitor, VisitorError};

    const HOOKS: &str = "engine_settings:\n  dispatch: hooks\n";
    const POLICY: &str = "engine_settings:\n  dispatch: policy\nroutes:\n  - tool: pay\n";

    #[test]
    fn a_plugin_removed_during_a_load_leaves_earlier_loads_once_it_is_published() {
        let engine = loaded(HOOKS);
        register(&engine, "base");
        let earlier = engine.loaded_plugins();
        let has_base = move || earlier.current().registry().get("base").is_some();
        let during = Arc::new(Mutex::new(None));
        let seen = Arc::clone(&during);
        let check = has_base.clone();
        engine.register_visitor(visitor(move |engine| {
            engine.unregister("base");
            *seen.lock().unwrap() = Some(check());
            Ok(())
        }));

        engine.load_config_yaml(HOOKS).expect("it loads");

        assert_eq!(
            *during.lock().unwrap(),
            Some(true),
            "a load that is not published yet changes nothing for running requests"
        );
        assert!(!has_base());
    }

    #[test]
    fn only_the_loading_thread_sees_a_config_before_its_walk_ends() {
        let engine = loaded(HOOKS);
        let seen = Arc::new(Mutex::new(None));
        let result = Arc::clone(&seen);
        engine.register_visitor(visitor(move |engine| {
            let elsewhere = on_another_thread(engine, |engine| engine.dispatch_mode());
            *result.lock().unwrap() = Some((engine.dispatch_mode(), elsewhere));
            Ok(())
        }));

        engine
            .load_config_yaml(POLICY)
            .expect("the visitor accepts it");

        assert_eq!(
            *seen.lock().unwrap(),
            Some((DispatchMode::Policy, DispatchMode::Hooks)),
            "the visitor reads its own load, and every other thread the running config"
        );
        assert_eq!(
            engine.dispatch_mode(),
            DispatchMode::Policy,
            "the load takes effect when the walk ends"
        );
    }

    #[test]
    fn a_walk_that_fails_leaves_the_engine_as_it_was() {
        let engine = loaded(HOOKS);
        let generation = engine.config_generation();
        engine.register_visitor(visitor(|engine| {
            register(engine, "from-the-walk");
            engine.refuse_entity_catchall("tool", "cmf.tool_pre_invoke", true);
            Err("no".into())
        }));

        let error = engine
            .load_config_yaml(POLICY)
            .expect_err("the visitor refuses it")
            .to_string();

        assert!(error.contains("visit_complete"), "{error}");
        assert_eq!(engine.dispatch_mode(), DispatchMode::Hooks);
        assert_eq!(engine.config_generation(), generation);
        assert_eq!(engine.plugin_count(), 0);
        assert!(!engine.has_hooks_for("cmf.tool_pre_invoke"));
    }

    #[test]
    fn a_walk_that_panics_leaves_the_engine_usable() {
        let engine = Arc::new(PolicyEngine::default());
        engine.register_visitor(visitor(|_| panic!("simulated")));

        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            engine.load_config_yaml(POLICY)
        }))
        .expect_err("the panic reaches the caller");

        assert!(
            StagedRuntime::of(&engine).is_none(),
            "nothing stays staged on this thread"
        );
        register(&engine, "after");
        assert_eq!(
            on_another_thread(&engine, |engine| engine.plugin_count()),
            1,
            "a later change reaches every thread"
        );
    }

    #[test]
    fn a_load_is_one_generation_whatever_its_walk_installs() {
        let engine = loaded(HOOKS);
        let generation = engine.config_generation();
        engine.register_visitor(visitor(|engine| {
            register(engine, "one");
            register(engine, "two");
            Ok(())
        }));

        engine
            .load_config_yaml(POLICY)
            .expect("the visitor accepts it");

        assert_eq!(engine.plugin_count(), 2);
        assert_eq!(engine.config_generation(), generation + 1);
    }

    #[test]
    fn a_change_from_another_thread_fails_the_load_and_is_kept() {
        let engine = loaded(HOOKS);
        engine.register_visitor(visitor(|engine| {
            on_another_thread(engine, |engine| register(engine, "meanwhile"));
            Ok(())
        }));

        let error = engine
            .load_config_yaml(POLICY)
            .expect_err("publishing would drop the other thread's plugin");

        assert!(matches!(*error, PluginError::Conflict { .. }), "{error}");
        assert_eq!(engine.plugin_names(), ["meanwhile"]);
        assert_eq!(engine.dispatch_mode(), DispatchMode::Hooks);
    }

    #[test]
    fn unregistering_a_plugin_that_is_not_there_does_not_fail_the_load() {
        let engine = loaded(HOOKS);
        engine.register_visitor(visitor(|engine| {
            on_another_thread(engine, |engine| {
                assert!(engine.unregister("absent").is_none());
            });
            Ok(())
        }));

        engine
            .load_config_yaml(POLICY)
            .expect("nothing changed during the walk");
    }

    #[test]
    fn an_engine_initialized_during_the_walk_fails_the_load() {
        let engine = Arc::new(PolicyEngine::default());
        engine.register_visitor(visitor(|engine| {
            on_another_thread(engine, |engine| block_on(engine.initialize())).map_err(Into::into)
        }));

        let error = engine
            .load_config_yaml(POLICY)
            .expect_err("the snapshot was built for an engine not yet initialized");

        assert!(matches!(*error, PluginError::Conflict { .. }), "{error}");
        assert!(engine.is_initialized());
    }

    #[test]
    fn a_visitor_cannot_initialize_or_reload_secrets_on_its_own_load() {
        let engine = Arc::new(PolicyEngine::default());
        let refusals = Arc::new(Mutex::new(Vec::new()));
        let recorded = Arc::clone(&refusals);
        engine.register_visitor(visitor(move |engine| {
            let secrets = crate::secrets::SecretsConfig::default();
            recorded.lock().unwrap().extend([
                block_on(engine.initialize()),
                block_on(engine.reload_secrets(secrets)),
            ]);
            Ok(())
        }));

        engine
            .load_config_yaml(POLICY)
            .expect("the visitor accepts it");

        let refusals = refusals.lock().unwrap();
        assert_eq!(refusals.len(), 2);
        for refusal in refusals.iter() {
            assert!(
                matches!(refusal, Err(error) if error.to_string().contains("config visitor")),
                "{refusal:?}"
            );
        }
        assert!(!engine.is_initialized());
    }

    #[test]
    fn a_visitor_can_load_another_engine() {
        let inner = loaded(HOOKS);
        inner.register_visitor(visitor(|engine| {
            register(engine, "inner");
            Ok(())
        }));
        let outer = Arc::new(PolicyEngine::default());
        let other = Arc::clone(&inner);
        outer.register_visitor(visitor(move |engine| {
            other.load_config_yaml(POLICY)?;
            register(engine, "outer");
            Ok(())
        }));

        outer
            .load_config_yaml(POLICY)
            .expect("both visitors accept it");

        assert_eq!(inner.plugin_names(), ["inner"]);
        assert_eq!(outer.plugin_names(), ["outer"]);
    }

    // -------------------------------------------------------------------------
    // Test Utilities
    // -------------------------------------------------------------------------

    /// A visitor that runs `complete` as its `visit_complete`.
    struct OnComplete<F>(F);

    impl<F> ConfigVisitor for OnComplete<F>
    where
        F: Fn(&Arc<PolicyEngine>) -> Result<(), VisitorError> + Send + Sync,
    {
        fn name(&self) -> &str {
            "on-complete"
        }

        fn visit_complete(&self, engine: &Arc<PolicyEngine>) -> Result<(), VisitorError> {
            (self.0)(engine)
        }
    }

    struct Named(PluginConfig);

    impl Plugin for Named {
        fn config(&self) -> &PluginConfig {
            &self.0
        }
    }

    impl HookHandler<CmfHook> for Named {
        async fn handle(
            &self,
            _payload: &MessagePayload,
            _extensions: &Extensions,
            _ctx: &mut PluginContext,
        ) -> PluginResult<MessagePayload> {
            PluginResult::allow()
        }
    }

    fn visitor<F>(complete: F) -> Arc<dyn ConfigVisitor>
    where
        F: Fn(&Arc<PolicyEngine>) -> Result<(), VisitorError> + Send + Sync + 'static,
    {
        Arc::new(OnComplete(complete))
    }

    fn loaded(yaml: &str) -> Arc<PolicyEngine> {
        let engine = Arc::new(PolicyEngine::default());
        engine.load_config_yaml(yaml).expect("the fixture loads");
        engine
    }

    fn register(engine: &PolicyEngine, name: &str) {
        let config = PluginConfig {
            name: name.to_owned(),
            ..Default::default()
        };
        engine
            .register_handler_for_names::<CmfHook, _>(
                Arc::new(Named(config.clone())),
                config,
                &["cmf.tool_pre_invoke"],
            )
            .expect("the name is free");
    }

    fn on_another_thread<T: Send>(
        engine: &Arc<PolicyEngine>,
        call: impl FnOnce(&Arc<PolicyEngine>) -> T + Send,
    ) -> T {
        std::thread::scope(|scope| scope.spawn(|| call(engine)).join().expect("no panic"))
    }

    fn block_on(
        call: impl Future<Output = Result<(), Box<PluginError>>>,
    ) -> Result<(), Box<PluginError>> {
        tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("a runtime builds")
            .block_on(call)
    }
}
