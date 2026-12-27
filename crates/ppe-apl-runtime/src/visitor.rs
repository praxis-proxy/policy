// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

// `AplConfigVisitor` — the praxis-policy-core `ConfigVisitor` implementation that
// stacks the unified-config hierarchy (global → defaults → tag bundles
// → routes) into a single `CompiledRoute` per route and installs an
// [`AplRouteHandler`] for each phase via `PolicyEngine::annotate_route`.
//
// # Hierarchy stacking
//
// Each `visit_*` call carries a single block of raw YAML. The visitor
// collects the policy terms written on it (if any), compiles them to a
// `CompiledRoute`, and stashes it in interior state:
//
//   visit_global       → state.global_layer
//   visit_default      → state.default_layers[entity_type]
//   visit_policy_bundle → state.tag_layers[tag]
//   visit_route        → build effective route by layering and annotate.
//
// At `visit_route` we layer least-to-most-specific:
//
//   effective = global
//   effective.apply_layer(default_layer_for(entity_type))
//   for name in route_bundle_names(route) { effective.apply_layer(tag_layer(name)) }
//   effective.apply_layer(route_policy_block)
//
// then construct one `AplRouteHandler` per phase (Pre, Post) and call
// `annotate_route` for each `(entity_type, entity_name, scope, hook)`.
//
// The `(entity_type, entity_name)` pairs come from
// `praxis_policy_core::config::route_entity_identity`, the one place a
// route maps to the names it is known by, so the key annotated here is
// the key a request resolves to. The bundle names come from
// `route_bundle_names` for the same reason: it is the one place a route maps to
// the bundles it joins, so the policy chain and the authentication chain cannot
// disagree about the membership or the order it stacks in.
//
// # A policy body replaces the route's plugin chain
//
// An annotated route dispatches its compiled body instead of the plugin
// lineup praxis-policy-core would have resolved, so the `all` group, the
// entity-type defaults, tag bundles, and the route's own `plugins:` list only
// run for those requests when a policy step names them. That has always held
// for entity routes, and an `http:` route carrying a body is the same
// substitution. `visit_route` names each `http:` route whose own `plugins:`
// list that silences, so a specific configuration reports it rather than
// leaving an operator to find this paragraph.
//
// # Hook names per entity type
//
// Each entity type binds to its own hook pair:
//
//   * `tool:`     → `cmf.tool_pre_invoke`     / `cmf.tool_post_invoke`
//   * `llm:`      → `cmf.llm_input`           / `cmf.llm_output`
//   * `prompt:`   → `cmf.prompt_pre_invoke`   / `cmf.prompt_post_invoke`
//   * `resource:` → `cmf.resource_pre_fetch`  / `cmf.resource_post_fetch`
//   * `http:`     → `http.request`            / `http.response`
//
// The global HTTP catch-all installs under the same pair, under the
// reserved global name rather than a route's own. An `http:` route
// resolves only under `engine_settings.dispatch: policy`, which is
// the default; the global catch-all installs either way.
//
// The mapping lives in [`hook_pair_for_entity`]. Hosts fire
// `mgr.invoke_named::<CmfHook>("cmf.llm_input", ...)` for LLM
// invocations; the visitor's annotation on `cmf.llm_input` for the
// matching route's entity_name is what AplRouteHandler intercepts.
//
// `HOOK_PRE` / `HOOK_POST` are exposed as legacy aliases for the
// tool-family pair, for callers that wired against the v0 constants.
// The per-entity dispatch is the load-bearing path now.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, RwLock, Weak};

use praxis_policy_core::assertions::{
    AssertionsConfig, AuthoredSource, Direction, HeaderEntry, SourcePath,
};
use praxis_policy_core::cmf::constants::{
    ENTITY_HTTP, ENTITY_LLM, ENTITY_NAME_GLOBAL, ENTITY_PROMPT, ENTITY_RESOURCE, ENTITY_TOOL,
    HOOK_CMF_LLM_INPUT, HOOK_CMF_LLM_OUTPUT, HOOK_CMF_PROMPT_POST_INVOKE,
    HOOK_CMF_PROMPT_PRE_INVOKE, HOOK_CMF_RESOURCE_POST_FETCH, HOOK_CMF_RESOURCE_PRE_FETCH,
    HOOK_CMF_TOOL_POST_INVOKE, HOOK_CMF_TOOL_PRE_INVOKE,
};
use praxis_policy_core::config::{
    PluginRouteRef, RouteEntry, route_bundle_names, route_entity_identity,
};
use praxis_policy_core::credential_plan::HOOK_CREDENTIAL_BIND;
use praxis_policy_core::engine::{PolicyEngine, VIOLATION_ENTITY_POLICY_UNAVAILABLE};
use praxis_policy_core::host::SECRET_CAPABILITY_PREFIX;
use praxis_policy_core::http_hook::{HOOK_HTTP_REQUEST, HOOK_HTTP_RESPONSE};
use praxis_policy_core::identity::HOOK_IDENTITY_RESOLVE;
use praxis_policy_core::plugin::{PluginConfig, PluginMode};
use praxis_policy_core::ratelimit_hook::RATELIMIT_HOOK_METADATA;
use praxis_policy_core::revocation::HOOK_REVOCATION_CHECK;
use praxis_policy_core::visitor::{ConfigVisitor, VisitorError};

use praxis_policy_apl_core::attribute_source::{AttributeSource as _, AttributeTree};
use praxis_policy_apl_core::parser::compile_policy_block_value;
use praxis_policy_apl_core::plugin_decl::{EffectivePlugin, PluginDeclaration, PluginRegistry};
use praxis_policy_apl_core::rules::{CompiledRoute, DenyResponse, Effect};
use praxis_policy_apl_core::step::PdpResolver;

use crate::dispatch_plan::{DispatchCache, walk_effects};
use crate::envelope_checks::{
    reject_field_stages_without_fields, reject_unknown_field_paths,
    reject_writes_to_read_only_fields,
};
use crate::message_projection::Projection;
use crate::pdp_factory::PdpFactory;
use crate::pdp_router::PdpRouter;
use crate::route_handler::{AplRouteHandler, HookFamily, Phase};
use crate::session_store::{MemorySessionStoreFactory, SessionStore, SessionStoreFactory};

/// Legacy alias for the tool-family pre hook. Kept exported for
/// callers that wired against the v0 visitor constants — the
/// per-entity-type dispatch via `hook_pair_for_entity` is the
/// load-bearing path now.
pub const HOOK_PRE: &str = HOOK_CMF_TOOL_PRE_INVOKE;
/// Legacy alias for the tool-family post hook. See `HOOK_PRE`.
pub const HOOK_POST: &str = HOOK_CMF_TOOL_POST_INVOKE;

/// Resolve the (pre, post) hook pair for an `entity_type`. Drives
/// per-entity `annotate_route` calls so an `llm:` route annotates on
/// `cmf.llm_input` / `cmf.llm_output` rather than the tool-family
/// hooks. Returns `None` for unknown entity types — the visitor logs
/// + skips those routes.
///
/// Every install site reads this and passes `Phase::Pre` for the first
/// element and `Phase::Post` for the second, so the phase a hook is
/// installed under is decided in one place. A test asserts the pairs
/// agree with what `praxis-policy-core`'s metadata table records.
pub fn hook_pair_for_entity(entity_type: &str) -> Option<(&'static str, &'static str)> {
    match entity_type {
        ENTITY_TOOL => Some((HOOK_CMF_TOOL_PRE_INVOKE, HOOK_CMF_TOOL_POST_INVOKE)),
        ENTITY_LLM => Some((HOOK_CMF_LLM_INPUT, HOOK_CMF_LLM_OUTPUT)),
        ENTITY_PROMPT => Some((HOOK_CMF_PROMPT_PRE_INVOKE, HOOK_CMF_PROMPT_POST_INVOKE)),
        ENTITY_RESOURCE => Some((HOOK_CMF_RESOURCE_PRE_FETCH, HOOK_CMF_RESOURCE_POST_FETCH)),
        ENTITY_HTTP => Some((HOOK_HTTP_REQUEST, HOOK_HTTP_RESPONSE)),
        _ => None,
    }
}

/// Interior state accumulated as the engine walks the visitor.
/// `plugin_registry` is populated by `visit_plugins` (called once per
/// load); the layer fields are populated as the visitor walks
/// `global` / `defaults` / `policies` / `routes`.
///
/// Whatever a document configures belongs here and not on the visitor, which
/// outlives the load: `visit_plugins` starts each load on a fresh state.
#[derive(Default)]
struct VisitorState {
    plugin_registry: PluginRegistry,
    /// The store `global.session_store` selects. `None` leaves the host's.
    session_store: Option<Arc<dyn SessionStore>>,
    /// Static `data.*` tree of this load: the one the host injected or, without
    /// one, what `global.attribute_files` lists.
    attribute_tree: Arc<AttributeTree>,
    global_layer: Option<CompiledRoute>,
    default_layers: HashMap<String, CompiledRoute>,
    tag_layers: HashMap<String, CompiledRoute>,
    global_assertions: Option<AssertionsConfig>,
    default_assertions: HashMap<String, AssertionsConfig>,
    tag_assertions: HashMap<String, AssertionsConfig>,
    /// Each declared plugin's name against the hooks its own `hooks:` names.
    /// Filled by `visit_plugins`, which runs before any section is walked.
    declared_plugin_hooks: HashMap<String, Vec<String>>,
    /// Each plugin a policy reaches, against the hooks it is reached under.
    /// Filled as routes are walked, where the entity family fixes the hook pair,
    /// and read by `visit_complete` for the narrowing report only.
    reached_plugin_hooks: HashMap<String, HashSet<String>>,
    /// Every plugin any policy names, whatever the scope. Reachability reads
    /// this rather than `reached_plugin_hooks`, because a `global:`,
    /// `global.defaults:`, or bundle layer reaches its plugins even in a config
    /// with no `routes:` for it to stack onto, and no hook is known there.
    reached_plugin_names: HashSet<String>,
}

/// APL implementation of [`praxis_policy_core::visitor::ConfigVisitor`]. Construct
/// once per host with the shared infrastructure (dispatch cache, session
/// store, engine handle) and register with `PolicyEngine::register_visitor`
/// before calling `load_config_yaml`.
///
/// The engine builds the decision points: each load turns `global.pdp[]` into
/// a [`PdpRouter`] beside the host's own resolvers and commits it with the
/// routes. The visitor's route handlers take that router from the engine, and
/// `register_pdp` and `register_pdp_factory` forward to the engine.
pub struct AplConfigVisitor {
    state: RwLock<VisitorState>,
    dispatch_cache: Arc<DispatchCache>,
    /// The host's session store, used by every load whose document has no
    /// `global.session_store` block.
    session_store: Arc<dyn SessionStore>,
    /// The `data.*` tree the host injected with [`Self::set_attribute_tree`],
    /// empty when it injected none. Each load starts from it.
    injected_attribute_tree: RwLock<Arc<AttributeTree>>,
    engine: Weak<PolicyEngine>,
    /// Baseline capabilities granted to every synthetic `AplRouteHandler`
    /// the visitor installs. Unioned with the per-route plugin
    /// capability set so APL predicates that touch extensions
    /// (`require(authenticated)` needs `read_subject`, etc.) work even
    /// when no plugins are referenced. Hosts that want strict gating
    /// can set this to an empty set.
    base_capabilities: std::collections::HashSet<String>,
    /// Factories the visitor consults for a `global.session_store`
    /// block. Keyed by the factory's `kind()`. Holds the built-in
    /// `memory` factory by default; with no block, the
    /// constructor-supplied store (typically `MemorySessionStore`) stays
    /// active.
    session_store_factories: HashMap<String, Arc<dyn SessionStoreFactory>>,
}

impl AplConfigVisitor {
    /// A visitor with the given options and no compiled routes yet.
    pub fn new(
        dispatch_cache: Arc<DispatchCache>,
        session_store: Arc<dyn SessionStore>,
        engine: Weak<PolicyEngine>,
    ) -> Self {
        let mut visitor = Self {
            state: RwLock::new(VisitorState::default()),
            dispatch_cache,
            session_store,
            injected_attribute_tree: RwLock::new(Arc::new(AttributeTree::empty())),
            engine,
            base_capabilities: default_base_capabilities(),
            session_store_factories: HashMap::new(),
        };
        visitor.register_session_store_factory(Arc::new(MemorySessionStoreFactory::default()));
        visitor
    }

    /// Register a code-supplied PDP resolver on the engine. The first
    /// registration per dialect wins. A later `global.pdp` entry for that
    /// dialect is not installed, and a config reload does not replace this
    /// resolver. See [`PolicyEngine::register_pdp_resolver`].
    pub fn register_pdp(&self, resolver: Arc<dyn PdpResolver>) {
        if let Some(engine) = self.engine.upgrade() {
            engine.register_pdp_resolver(resolver);
        }
    }

    /// The decision points of the engine's loaded config.
    fn pdp_router(&self) -> Arc<PdpRouter> {
        self.engine
            .upgrade()
            .map_or_else(|| Arc::new(PdpRouter::new()), |engine| engine.pdp_router())
    }

    /// Install the static `data.*` attribute tree. Call after
    /// `register_apl` and **before** `load_config_yaml` (handlers capture
    /// the tree during the config walk). Load it from any
    /// [`praxis_policy_apl_core::AttributeSource`] — e.g.
    /// `FileAttributeSource::new(paths).load()?` — or hand-build one.
    /// Replacing a previously-set tree is allowed (last set wins), and every
    /// later load uses it.
    pub fn set_attribute_tree(&self, tree: AttributeTree) {
        let mut slot = self
            .injected_attribute_tree
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *slot = Arc::new(tree);
    }

    /// Register a PDP factory by its `kind()` on the engine, which builds
    /// `global.pdp[]` entries through it. See
    /// [`PolicyEngine::register_pdp_factory`].
    pub fn register_pdp_factory(&mut self, factory: Arc<dyn PdpFactory>) {
        if let Some(engine) = self.engine.upgrade() {
            engine.register_pdp_factory(factory);
        }
    }

    /// Register a `SessionStoreFactory` by its `kind()`. Called during
    /// `register_apl` setup; the visitor uses these to swap in the
    /// config-selected session store when it sees a
    /// `global.session_store` block.
    pub fn register_session_store_factory(&mut self, factory: Arc<dyn SessionStoreFactory>) {
        self.session_store_factories
            .insert(factory.kind().to_owned(), factory);
    }

    /// Parse the optional `global.session_store` block and select its store
    /// for this load. Looks up the factory by `kind` and builds the store.
    /// Runs during `visit_global` — before `visit_route` clones the store into
    /// each handler — so the selected store is the one handlers capture.
    fn build_session_store_from_config(
        &self,
        block: &serde_yaml::Value,
    ) -> Result<(), VisitorError> {
        let map = block.as_mapping().ok_or_else(|| {
            "global.session_store must be a mapping with a `kind:` field".to_owned()
        })?;
        let kind = map
            .get(serde_yaml::Value::String("kind".to_owned()))
            .and_then(|v| v.as_str())
            .ok_or_else(|| "global.session_store missing required `kind:` field".to_owned())?;
        let factory = self.session_store_factories.get(kind).ok_or_else(|| {
            format!(
                "global.session_store declared kind='{kind}' but no factory is registered for that \
                 kind — host must call register_session_store_factory(...) before load_config_yaml"
            )
        })?;
        let store = factory
            .build(block)
            .map_err(|e| format!("global.session_store (kind='{kind}') failed to build: {e}"))?;
        self.state
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .session_store = Some(store);
        Ok(())
    }

    /// Load the static `data.*` tree from a `global.attribute_files`
    /// list for this load. Paths resolve relative to the process CWD
    /// (the config is loaded from a string, so there is no config-file
    /// directory to anchor to). Fail-fast: a missing file or a same-leaf
    /// merge conflict aborts config load.
    ///
    /// Precedence: a tree injected via
    /// [`AplConfigVisitor::set_attribute_tree`] before the config walk
    /// wins — declarative `attribute_files` is skipped when that tree is
    /// non-empty (injected > `attribute_files` > none).
    fn build_attribute_tree_from_config(
        &self,
        entries: &serde_yaml::Sequence,
    ) -> Result<(), VisitorError> {
        {
            let state = self
                .state
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if !state.attribute_tree.is_empty() {
                tracing::info!(
                    "global.attribute_files present but an attribute tree was already \
                     injected via set_attribute_tree — keeping the injected tree \
                     (injected > attribute_files)"
                );
                return Ok(());
            }
        }

        let mut paths = Vec::with_capacity(entries.len());
        for (i, entry) in entries.iter().enumerate() {
            let s = entry
                .as_str()
                .ok_or_else(|| format!("global.attribute_files[{i}] must be a string path"))?;
            paths.push(std::path::PathBuf::from(s));
        }
        if paths.is_empty() {
            return Ok(());
        }

        let tree = crate::attribute_source::FileAttributeSource::new(paths)
            .load()
            .map_err(|e| format!("global.attribute_files failed to load: {e}"))?;
        self.state
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .attribute_tree = Arc::new(tree);
        Ok(())
    }

    /// Replace the baseline capability set granted to every installed
    /// `AplRouteHandler`. Default covers read-only attributes APL
    /// predicates commonly touch (subject, role, labels, delegation,
    /// agent). Tighten this when the deployment's policy plugins
    /// don't need broad reads — every cap removed is one fewer
    /// extension slot a buggy predicate can leak through.
    pub fn with_base_capabilities(mut self, caps: std::collections::HashSet<String>) -> Self {
        self.base_capabilities = caps;
        self
    }

    /// Snapshot the request-time dispatch state — plugin registry, PDP
    /// router, active session store, and `data.*` tree — each `Arc`-wrapped
    /// for a handler to capture. Reads the visitor's state once through a single
    /// poison-recovery path shared by both handler-install sites
    /// (`visit_global`'s entity-less HTTP handler and `visit_route`'s
    /// per-entity handlers) so the policy can't diverge between them. The
    /// router is the engine's, from the load being walked.
    fn snapshot_dispatch_state(
        &self,
    ) -> (
        Arc<PluginRegistry>,
        Arc<dyn PdpResolver>,
        Arc<dyn SessionStore>,
        Arc<AttributeTree>,
    ) {
        let pdp_router_arc: Arc<dyn PdpResolver> = self.pdp_router();
        let state = self
            .state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let session_store = state.session_store.as_ref().unwrap_or(&self.session_store);
        (
            Arc::new(state.plugin_registry.clone()),
            pdp_router_arc,
            Arc::clone(session_store),
            Arc::clone(&state.attribute_tree),
        )
    }

    /// Run each PDP step's load-time check against the registered resolvers,
    /// and check each decision point `when:` condition.
    ///
    /// Covers steps nested in `when`, `sequential`, `parallel`, and reaction
    /// lists. The error names the scope, phase, and dialect, never argument
    /// values. Unlike a PDP step, a condition with no resolver to evaluate it
    /// is refused, since it would deny every request that reaches it.
    fn validate_pdp_steps(
        &self,
        scope: &str,
        compiled: &CompiledRoute,
    ) -> Result<(), VisitorError> {
        let router = self.pdp_router();
        for (phase, effects) in [
            ("pre_invocation", &compiled.pre_invocation),
            ("post_invocation", &compiled.post_invocation),
        ] {
            let mut failure: Option<String> = None;
            walk_effects(effects, &mut |effect| {
                if failure.is_some() {
                    return;
                }
                match effect {
                    Effect::Pdp { call, .. } => {
                        if let Err(msg) = router.validate_call(call) {
                            failure = Some(format!(
                                "{scope}: {phase}: invalid {:?} step: {msg}",
                                call.dialect
                            ));
                        }
                    },
                    Effect::WhenPdp { call, .. } => {
                        if let Err(msg) = router.condition_variables(call) {
                            failure = Some(format!(
                                "{scope}: {phase}: invalid `when: {{ {} }}` condition: {msg}",
                                call.dialect.key()
                            ));
                        }
                    },
                    _ => {},
                }
            });
            if let Some(msg) = failure {
                return Err(msg.into());
            }
        }
        Ok(())
    }

    /// Validate the effective route against the structured values it carries.
    fn validate_pdp_input(
        &self,
        scope: &str,
        compiled: &CompiledRoute,
        input: praxis_policy_apl_core::step::StructuredInputAvailability,
    ) -> Result<(), VisitorError> {
        let router = self.pdp_router();
        for (phase, effects) in [
            ("pre_invocation", &compiled.pre_invocation),
            ("post_invocation", &compiled.post_invocation),
        ] {
            let mut failure = None;
            walk_effects(effects, &mut |effect| {
                if failure.is_none()
                    && let Effect::Pdp { call, .. } = effect
                    && let Err(msg) = router.validate_call_with_input(call, input)
                {
                    failure = Some(format!(
                        "{scope}: {phase}: invalid {:?} step: {msg}",
                        call.dialect
                    ));
                }
            });
            if let Some(msg) = failure {
                return Err(msg.into());
            }
        }
        Ok(())
    }
}

/// The plugin names an `authentication:` block on a section lists.
///
/// praxis-policy-core parses this block for its own resolution and hands the
/// visitor only raw YAML for `global:` and `groups.<tag>:`, so reading the
/// reference set means re-reading the key. The two accepted shapes are a list
/// of entries and an object carrying `steps:`. Each entry is read by the parser
/// praxis-policy-core uses, so a resolver inside a `when:`/`do:` step or a
/// group branch counts as reached even if its branch never runs.
///
/// A shape this does not recognize yields nothing. That is safe in the
/// direction that matters: praxis-policy-core has already rejected a malformed
/// block by the time a visitor runs, so an unreadable one here is a shape that
/// parsed, and the worst case is naming a plugin as unreached that something
/// does reach. The tests below pin both shapes for that reason.
fn authentication_step_names(yaml: &serde_yaml::Value) -> Vec<String> {
    step_list_items(yaml, "authentication")
        .iter()
        .filter_map(|item| {
            praxis_policy_apl_core::parse_authentication_entry(item, "authentication step").ok()
        })
        .flat_map(|entry| {
            entry
                .resolver_steps()
                .map(|step| step.name.clone())
                .collect::<Vec<_>>()
        })
        .collect()
}

/// The plugin names a `rate_limits:` block on a section lists. The block has
/// the `authentication:` shape, so it is read the same way.
fn rate_limit_step_names(yaml: &serde_yaml::Value) -> Vec<String> {
    step_list_names(yaml, "rate_limits")
}

/// The plugin names a `revocation:` block on a section lists, read the way
/// `authentication:` is.
fn revocation_step_names(yaml: &serde_yaml::Value) -> Vec<String> {
    step_list_names(yaml, "revocation")
}

/// The plugin names a `credential_bind:` block on a section lists, read the way
/// `authentication:` is.
fn credential_bind_step_names(yaml: &serde_yaml::Value) -> Vec<String> {
    step_list_names(yaml, "credential_bind")
}

/// The raw steps of a step-list block under `key`, in either shape.
fn step_list_items<'y>(yaml: &'y serde_yaml::Value, key: &str) -> &'y [serde_yaml::Value] {
    let Some(block) = yaml.get(key) else {
        return &[];
    };
    match block {
        serde_yaml::Value::Sequence(items) => items,
        serde_yaml::Value::Mapping(_) => match block.get("steps") {
            Some(serde_yaml::Value::Sequence(items)) => items,
            _ => &[],
        },
        _ => &[],
    }
}

/// The plugin names a step-list block under `key` lists.
fn step_list_names(yaml: &serde_yaml::Value, key: &str) -> Vec<String> {
    step_list_items(yaml, key)
        .iter()
        .filter_map(|step| match step {
            serde_yaml::Value::String(name) => Some(name.clone()),
            serde_yaml::Value::Mapping(_) => step
                .get("name")
                .and_then(serde_yaml::Value::as_str)
                .map(ToOwned::to_owned),
            _ => None,
        })
        .collect()
}

/// Whether `hook` is one of the rate-limit hooks.
fn is_rate_limit_hook(hook: &str) -> bool {
    RATELIMIT_HOOK_METADATA
        .iter()
        .any(|(name, _)| *name == hook)
}

/// Whether `hook` is the revocation hook.
fn is_revocation_hook(hook: &str) -> bool {
    hook == HOOK_REVOCATION_CHECK
}

/// Whether `hook` is the credential-bind hook.
fn is_credential_bind_hook(hook: &str) -> bool {
    hook == HOOK_CREDENTIAL_BIND
}

/// The step-list blocks whose plugins run at hooks no policy step installs
/// under: the block's key, how an error names its hooks, and which hooks it
/// owns.
const STEP_LIST_HOOK_FAMILIES: [(&str, &str, fn(&str) -> bool); 3] = [
    ("rate_limits", "rate-limit", is_rate_limit_hook),
    ("revocation", "revocation", is_revocation_hook),
    (
        "credential_bind",
        "credential-bind",
        is_credential_bind_hook,
    ),
];

/// Read-only baseline for APL predicates: enough to make
/// `authenticated`, `role.*`, `perm.*`, `subject.*`, `claim.*`,
/// `subject.teams`, `client.*`, `caller_workload.*`, `this_workload.*`,
/// `security.labels`, `delegated`, `delegation.*`, and `agent.*` evaluate
/// correctly. A condition cannot tell an attribute it may not read from one the
/// request lacks, so a deny rule on a withheld attribute would never fire.
///
/// Excludes all *write* capabilities — those are granted on demand by
/// the per-route plugin union when a plugin declares `append_labels` /
/// `append_delegation` / `write_headers`.
///
/// `read_subject` alone unlocks only `subject.id` / `subject.type`;
/// roles, permissions, teams, and claims are each gated by their own
/// capability (`read_roles` / `read_permissions` / `read_teams` /
/// `read_claims`). PDP-driven policies routinely read principal.roles /
/// principal.claims, so the baseline grants all four — tightening
/// further would surprise APL authors whose `cedar:` policies suddenly
/// see empty role sets in deployments with no plugin-declared caps.
/// Hosts that want strict subject access override this via
/// `AplOptions.base_capabilities`.
fn default_base_capabilities() -> std::collections::HashSet<String> {
    [
        "read_subject",
        "read_roles",
        "read_permissions",
        "read_teams",
        "read_claims",
        "read_client",
        "read_workload",
        "read_labels",
        "read_delegation",
        "read_agent",
    ]
    .iter()
    .map(std::string::ToString::to_string)
    .collect()
}

impl AplConfigVisitor {
    /// Tally the plugins a compiled route reaches, against the hook each half
    /// installs under.
    ///
    /// Called with the fully stacked route, so a plugin a `global:`,
    /// `global.defaults:`, or bundle layer names is counted for every route
    /// that layer reached. That is the whole point: a step under
    /// `global.authorization:` reaches a plugin exactly by stacking onto the
    /// routes below it.
    fn record_reached_plugins(&self, route: &CompiledRoute, hook_pre: &str, hook_post: &str) {
        let (pre, post) = crate::dispatch_plan::collect_plugin_names_by_half(route);
        // Delegation and elicitation use family-specific hooks, recorded below.
        let family_fixed = crate::dispatch_plan::collect_family_fixed_plugin_hooks(route);
        let mut state = self
            .state
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let family_fixed_names: std::collections::HashSet<&str> =
            family_fixed.iter().map(|(name, _)| name.as_str()).collect();
        for (names, hook) in [(pre, hook_pre), (post, hook_post)] {
            for name in names {
                state.reached_plugin_names.insert(name.clone());
                if family_fixed_names.contains(name.as_str()) {
                    continue;
                }
                state
                    .reached_plugin_hooks
                    .entry(name)
                    .or_default()
                    .insert(hook.to_owned());
            }
        }
        for (name, hook) in family_fixed {
            state.reached_plugin_names.insert(name.clone());
            state
                .reached_plugin_hooks
                .entry(name)
                .or_default()
                .insert(hook.to_owned());
        }
    }

    /// Tally the plugins a layer's steps name, without a hook.
    ///
    /// One caller: `visit_global`. Its layer is the exception, because it is the
    /// one scope that installs a handler of its own, the entity-less HTTP
    /// catch-all, and so governs every request that resolves no route. A config
    /// with no `routes:` at all still reaches those plugins, which is why this
    /// cannot wait for a route.
    ///
    /// `global.defaults.<entity>:` and a bundle install nothing of their own:
    /// they stack onto routes, and an entity default also onto its entity's
    /// catch-all, and `visit_route` records what each reaches, layers included.
    /// They used to record here too, which made an orphan group report its
    /// plugins as reachable when no dispatch path existed. The hook pair is
    /// unknown here either way, since it is fixed by the entity family.
    ///
    /// The reference set is [`crate::dispatch_plan::collect_plugin_names_by_half`]'s,
    /// merged: a layer has no hook to split the halves by, but it has to name
    /// the same plugins a route's tally would. The union collector beside it
    /// omits delegation and elicitation, which is right for a dispatch plan
    /// (those resolve under their own hook families and live in their own maps)
    /// and wrong here, where a `delegate(...)` in a `global:` block with no
    /// route under it was reported as reaching nothing and failed the load.
    fn record_reached_layer_names(&self, route: &CompiledRoute) {
        let (pre, post) = crate::dispatch_plan::collect_plugin_names_by_half(route);
        let names: Vec<String> = pre.into_iter().chain(post).collect();
        let family_fixed = crate::dispatch_plan::collect_family_fixed_plugin_hooks(route);
        if names.is_empty() && family_fixed.is_empty() {
            return;
        }
        let mut state = self
            .state
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.reached_plugin_names.extend(names);
        for (name, hook) in family_fixed {
            state.reached_plugin_names.insert(name.clone());
            state
                .reached_plugin_hooks
                .entry(name)
                .or_default()
                .insert(hook.to_owned());
        }
    }

    /// Tally the plugins an `authentication:` block names. Those reach the
    /// identity hook, which no policy step installs under.
    fn record_authentication_names(&self, names: &[String]) {
        if names.is_empty() {
            return;
        }
        let mut state = self
            .state
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for name in names {
            state.reached_plugin_names.insert(name.clone());
            state
                .reached_plugin_hooks
                .entry(name.clone())
                .or_default()
                .insert(HOOK_IDENTITY_RESOLVE.to_owned());
        }
    }

    /// Tally the plugins one [`STEP_LIST_HOOK_FAMILIES`] block names, under
    /// the hooks of that block's family each declares. Those hooks are reached
    /// from the block, and no policy step installs under them.
    fn record_step_list_names(&self, names: &[String], owns_hook: fn(&str) -> bool) {
        if names.is_empty() {
            return;
        }
        let mut state = self
            .state
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for name in names {
            state.reached_plugin_names.insert(name.clone());
            let stages: Vec<String> = state
                .declared_plugin_hooks
                .get(name)
                .into_iter()
                .flatten()
                .filter(|hook| owns_hook(hook))
                .cloned()
                .collect();
            state
                .reached_plugin_hooks
                .entry(name.clone())
                .or_default()
                .extend(stages);
        }
    }

    /// Refuse a `run(name)` step naming a plugin whose only hooks belong to one
    /// of [`STEP_LIST_HOOK_FAMILIES`]. A policy step cannot dispatch one: the
    /// plugin runs from that family's block or not at all.
    fn reject_step_list_only_runs(
        &self,
        source: &str,
        layer: &CompiledRoute,
    ) -> Result<(), VisitorError> {
        let state = self
            .state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for name in crate::dispatch_plan::collect_plugin_names(layer) {
            let Some(hooks) = state.declared_plugin_hooks.get(&name) else {
                continue;
            };
            if hooks.is_empty() {
                continue;
            }
            for (key, family, owns_hook) in STEP_LIST_HOOK_FAMILIES {
                if hooks.iter().all(|hook| owns_hook(hook)) {
                    return Err(format!(
                        "{source}: a policy step names plugin '{name}', which declares only \
                         {family} hooks, so no policy step can run it. List it under `{key}:` \
                         instead"
                    )
                    .into());
                }
            }
        }
        Ok(())
    }

    /// Tally a section's structural lists: `authentication:`, `rate_limits:`,
    /// `revocation:` and `credential_bind:`.
    fn record_structural_names(&self, yaml: &serde_yaml::Value) {
        self.record_authentication_names(&authentication_step_names(yaml));
        self.record_step_list_names(&rate_limit_step_names(yaml), is_rate_limit_hook);
        self.record_step_list_names(&revocation_step_names(yaml), is_revocation_hook);
        self.record_step_list_names(&credential_bind_step_names(yaml), is_credential_bind_hook);
    }

    /// In policy dispatch, reject unreachable plugins and warn about unused hooks.
    /// Enabled audit sinks need no policy step but remain subject to hook warnings.
    fn report_unreachable_plugins(&self, mgr: &Arc<PolicyEngine>) -> Result<(), VisitorError> {
        if !mgr.dispatch_mode().is_policy() {
            return Ok(());
        }
        let state = self
            .state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        for (name, reached) in &state.reached_plugin_hooks {
            if !reached.contains(praxis_policy_core::metadata::HOOK_METADATA_FETCH) {
                continue;
            }
            let Some(declared) = state.declared_plugin_hooks.get(name) else {
                return Err(format!(
                    "metadata source `{name}` is unreachable: no plugin with that name is declared"
                )
                .into());
            };
            if !declared
                .iter()
                .any(|hook| hook == praxis_policy_core::metadata::HOOK_METADATA_FETCH)
            {
                return Err(format!(
                    "metadata source `{name}` is incompatible with `fetch(...)`: it must declare the `metadata.fetch` hook"
                )
                .into());
            }
        }

        let mut unreached: Vec<&str> = state
            .declared_plugin_hooks
            .iter()
            .filter(|(name, _)| !state.reached_plugin_names.contains(*name))
            .filter(|(name, _)| !mgr.attaches_as_audit_sink(name))
            .map(|(name, _)| name.as_str())
            .collect();
        if !unreached.is_empty() {
            unreached.sort_unstable();
            return Err(format!(
                "`engine_settings.dispatch: policy` reaches a plugin only from a step that names \
                 it, and no step names `{}`, so it can never run. Add a `run(name)` step under an \
                 `authorization:` block, name it in an `authentication:` or `rate_limits:` \
                 list, or drop the declaration",
                unreached.join("`, `")
            )
            .into());
        }

        let none = HashSet::new();
        for (name, declared) in &state.declared_plugin_hooks {
            let reached = match state.reached_plugin_hooks.get(name) {
                Some(reached) => reached,
                // `global:` records names without hooks, so coverage is unknown.
                None if state.reached_plugin_names.contains(name) => continue,
                None => &none,
            };
            let uncovered: Vec<&str> = declared
                .iter()
                .filter(|hook| !reached.contains(*hook))
                .map(String::as_str)
                .collect();
            if !uncovered.is_empty() {
                tracing::warn!(
                    alarm = "plugin_narrowed_by_policy",
                    plugin = %name,
                    uncovered = ?uncovered,
                    "this plugin declares hooks no policy step reaches it under, so it no longer \
                     runs there. Under `dispatch: hooks` it would fire at every hook it declares. \
                     Add a step on the uncovered hooks if the coverage was meant to be wider, or \
                     narrow the plugin's own `hooks:` to match what the policy asks for",
                );
            }
        }
        Ok(())
    }
}

impl ConfigVisitor for AplConfigVisitor {
    fn name(&self) -> &str {
        "apl"
    }

    fn validate_before_load(&self, yaml: &serde_yaml::Value) -> Result<(), VisitorError> {
        let Some(global) = yaml.get("global") else {
            return Ok(());
        };
        let global_assertions = assertions_block(global)?;
        let global_compiled = if let Some(apl_block) = apl_subblock(global) {
            let policy_only = strip_wiring_keys(&apl_block);
            compile_policy_block_value("global", &policy_only)
                .map_err(|error| -> VisitorError { Box::new(error) })?
        } else {
            CompiledRoute::new("global")
        };

        if let Some(assertions) = global_assertions.as_ref() {
            validate_assertion_fetch_reachability(
                "global catch-all",
                &[assertions],
                &global_compiled,
            )?;
        }

        for (entity, default_assertions) in default_assertion_layers(global)? {
            let assertions = global_assertions
                .iter()
                .chain(std::iter::once(&default_assertions))
                .collect::<Vec<_>>();
            validate_assertion_fetch_reachability(
                &format!("global.defaults.{entity} catch-all"),
                &assertions,
                &global_compiled,
            )?;
        }
        Ok(())
    }

    fn visit_plugins(
        &self,
        _mgr: &Arc<PolicyEngine>,
        plugins: &[PluginConfig],
    ) -> Result<(), VisitorError> {
        // Translate praxis-policy-core's typed PluginConfig into praxis-policy-apl-core's
        // PluginDeclaration. Field-for-field except `capabilities` is a
        // `HashSet` on the engine side and a `Vec` on the APL side, and
        // `config` is wrapped in `serde_yaml::Value::Mapping` to match
        // praxis-policy-apl-core's opaque shape. praxis-policy-core has already validated
        // uniqueness by this point so we don't re-check.
        let mut state = self
            .state
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // `visit_plugins` runs once per load before any section, so it is the
        // only place that can drop what the previous document set.
        *state = VisitorState {
            attribute_tree: self
                .injected_attribute_tree
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone(),
            ..VisitorState::default()
        };
        for cfg in plugins {
            state
                .declared_plugin_hooks
                .insert(cfg.name.clone(), cfg.hooks.clone());
            let decl = PluginDeclaration {
                name: cfg.name.clone(),
                kind: cfg.kind.clone(),
                hooks: cfg.hooks.clone(),
                capabilities: cfg.capabilities.iter().cloned().collect(),
                config: plugin_config_to_yaml(cfg.config.as_ref()),
                on_error: Some(on_error_to_string(&cfg.on_error)),
                extra: HashMap::new(),
            };
            state.plugin_registry.insert(cfg.name.clone(), decl);
        }
        Ok(())
    }

    fn visit_complete(&self, mgr: &Arc<PolicyEngine>) -> Result<(), VisitorError> {
        self.install_entity_catchalls(mgr);
        self.report_unreachable_plugins(mgr)
    }

    fn visit_global(
        &self,
        mgr: &Arc<PolicyEngine>,
        yaml: &serde_yaml::Value,
    ) -> Result<(), VisitorError> {
        self.record_structural_names(yaml);
        let global_assertions = assertions_block(yaml)?;
        self.state
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .global_assertions = global_assertions.clone();
        let Some(apl_block) = apl_subblock(yaml) else {
            // No policy term on the section — there is nothing to compile or
            // install. But a bare `global: { response: {...} }` (a denyWith
            // with no accompanying policy) would otherwise be dropped here
            // silently, before the `response_subblock` read below ever runs.
            // Warn so this fail-open-by-omission case gets the same signal as
            // the no-steps case handled further down, rather than vanishing
            // without a trace.
            if response_yaml_block(yaml).is_some_and(|v| !v.is_null()) {
                tracing::warn!(
                    "APL visitor: global.response is set but global declares no authorization \
                     block — the entity-less HTTP catch-all handler will not install, so this response can never fire",
                );
            }
            return Ok(());
        };

        // `global.pdp[]` is the engine's: it built this load's decision points
        // before committing the config, so route handlers take them from the
        // engine.

        // Process an optional `global.session_store` block: select the
        // store before `visit_route` clones it into handlers.
        if let Some(block) = apl_block.get("session_store") {
            self.build_session_store_from_config(block)?;
        }

        // Process an optional `global.attribute_files` list: load +
        // merge the static `data.*` tree before `visit_route` clones it
        // into handlers. A tree already injected via `set_attribute_tree`
        // takes precedence (injected > attribute_files > none).
        if let Some(files) = apl_block.get("attribute_files") {
            let entries = files
                .as_sequence()
                .ok_or_else(|| "global.attribute_files must be a list of file paths".to_owned())?;
            self.build_attribute_tree_from_config(entries)?;
        }

        // The wiring keys aren't APL terms; strip them before handing the
        // block to `compile_policy_block_value` so the compiler only sees
        // what it models.
        let policy_only = strip_wiring_keys(&apl_block);
        let mut compiled = compile_policy_block_value("global", &policy_only)
            .map_err(|e| -> VisitorError { Box::new(e) })?;
        self.validate_pdp_steps("global", &compiled)?;
        self.reject_step_list_only_runs("global", &compiled)?;
        // The global policy also runs as an entity-less HTTP catch-all.
        // Validate that path here; visit_route only covers named routes.
        self.validate_pdp_input(
            "global",
            &compiled,
            praxis_policy_apl_core::step::StructuredInputAvailability {
                llm_request: true,
                args: false,
            },
        )?;
        // A `response:` block at the global scope is the catch-all denyWith.
        compiled.response = response_subblock(yaml, "global");
        let plugin_registry = self
            .state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .plugin_registry
            .clone();
        let assertion_layers = global_assertions.iter().collect::<Vec<_>>();
        validate_metadata_fetch_sources(
            "global",
            &compiled,
            &assertion_layers,
            &plugin_registry,
            mgr,
        )?;
        // An unrouted request also carries its entity's default assertions,
        // so each default layer is checked against the global fetches too.
        for (entity, default_assertions) in default_assertion_layers(yaml)? {
            let layers = global_assertions
                .iter()
                .chain(std::iter::once(&default_assertions))
                .collect::<Vec<_>>();
            validate_metadata_fetch_sources(
                &format!("global.defaults.{entity} catch-all"),
                &compiled,
                &layers,
                &plugin_registry,
                mgr,
            )?;
        }
        validate_secret_narrowing("global", &compiled, &plugin_registry)?;
        validate_plugin_overrides("global", &compiled, mgr)?;
        validate_delegate_steps("global", &compiled)?;
        validate_elicitation_plugins("global", &compiled, mgr)?;
        // Generic HTTP requests run this block without passing through a route,
        // so the check on each route does not cover it.
        crate::parallel_safety::validate_parallel_plugin_modes(&compiled, mgr.as_ref())
            .map_err(|msg| format!("global: parallel-safety: {msg}"))?;
        // Install catch-all handlers so the global policy also evaluates for
        // generic (non-MCP/A2A) HTTP requests, which carry no entity.
        // Entity routes still stack `global` via apply_layer in visit_route;
        // this is the *entity-less* evaluation path. Each half installs only
        // when the policy declares steps for it: authorization is an
        // admission check with nothing to say on the way out, and response
        // filtering has nothing to say on the way in.
        //
        // The pair, and which half is Pre and which is Post, come from the
        // same mapping the entity routes below read, so the phase a hook
        // installs under is decided in one place. `None` is unreachable for
        // ENTITY_HTTP; skipping rather than crashing matches visit_routes.
        let installs_pre_handler = declares_pre_phase(&compiled);
        let installs_post_handler = declares_post_phase(&compiled);
        if !installs_pre_handler && !installs_post_handler && compiled.response.is_some() {
            tracing::warn!(
                "APL visitor: global.response is set but global declares no steps \
                 (`pre_invocation:` for the request half, `post_invocation:` for the response \
                 half), so no entity-less HTTP handler installs and this response can never fire",
            );
        }
        if (installs_pre_handler || installs_post_handler)
            && let Some((hook_request, hook_response)) = hook_pair_for_entity(ENTITY_HTTP)
        {
            let (plugin_registry, pdp_router_arc, session_store, attribute_tree) =
                self.snapshot_dispatch_state();
            // The handler runs `global` at the HTTP hooks, so the narrowing
            // report must count them; the entity catch-alls record CMF hooks
            // only, which would otherwise read as narrowed `http.*` coverage.
            self.record_reached_plugins(&compiled, hook_request, hook_response);
            let route_arc = Arc::new(compiled.clone());
            // `read_headers` and `read_query` are granted to every synthetic policy
            // handler in `install_handler`, so the baseline is passed as-is here.
            if installs_pre_handler {
                install_handler(
                    mgr,
                    ENTITY_HTTP,
                    ENTITY_NAME_GLOBAL,
                    None,
                    hook_request,
                    Phase::Pre,
                    InstallSlot::Route,
                    Arc::clone(&route_arc),
                    &plugin_registry,
                    &self.dispatch_cache,
                    &session_store,
                    &self.engine,
                    Some(Arc::clone(&pdp_router_arc)),
                    &self.base_capabilities,
                    Arc::clone(&attribute_tree),
                );
            }
            if installs_post_handler {
                install_handler(
                    mgr,
                    ENTITY_HTTP,
                    ENTITY_NAME_GLOBAL,
                    None,
                    hook_response,
                    Phase::Post,
                    InstallSlot::Route,
                    route_arc,
                    &plugin_registry,
                    &self.dispatch_cache,
                    &session_store,
                    &self.engine,
                    Some(pdp_router_arc),
                    &self.base_capabilities,
                    attribute_tree,
                );
            }
        }

        self.record_reached_layer_names(&compiled);
        self.state
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .global_layer = Some(compiled);
        Ok(())
    }

    fn visit_default(
        &self,
        _mgr: &Arc<PolicyEngine>,
        entity_type: &str,
        yaml: &serde_yaml::Value,
    ) -> Result<(), VisitorError> {
        let source = format!("global.defaults.{entity_type}");
        // Before the early return, the way a bundle and a route both do: an
        // entity default's `authentication:` list reaches its plugins whether
        // or not the block carries a policy body.
        self.record_structural_names(yaml);
        if let Some(assertions) = assertions_block(yaml)? {
            self.state
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .default_assertions
                .insert(entity_type.to_owned(), assertions);
        }
        warn_if_response_at_unsupported_scope(yaml, &source);
        let Some(apl_block) = apl_subblock(yaml) else {
            return Ok(());
        };
        let compiled = compile_policy_block_value(&source, &apl_block)
            .map_err(|e| -> VisitorError { Box::new(e) })?;
        self.validate_pdp_steps(&source, &compiled)?;
        self.reject_step_list_only_runs(&source, &compiled)?;
        // A default layer reaches only its own entity type, so a field stage
        // declared here for `http` is as unreadable as one on the route.
        reject_field_stages_without_fields(entity_type, &source, &compiled)?;
        reject_unknown_field_paths(entity_type, &source, &compiled)?;
        reject_writes_to_read_only_fields(entity_type, &source, &compiled)?;
        // No reachability tally here. This installs no handler of its own: it
        // stacks onto routes and onto its entity's catch-all, and `visit_route`
        // records what each reaches, under the hook pair of its entity.
        self.state
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .default_layers
            .insert(entity_type.to_owned(), compiled);
        Ok(())
    }

    fn visit_policy_bundle(
        &self,
        _mgr: &Arc<PolicyEngine>,
        tag: &str,
        yaml: &serde_yaml::Value,
    ) -> Result<(), VisitorError> {
        let source = format!("groups.{tag}");
        self.record_structural_names(yaml);
        if let Some(assertions) = assertions_block(yaml)? {
            self.state
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .tag_assertions
                .insert(tag.to_owned(), assertions);
        }
        warn_if_response_at_unsupported_scope(yaml, &source);
        let Some(apl_block) = apl_subblock(yaml) else {
            return Ok(());
        };
        let compiled = compile_policy_block_value(&source, &apl_block)
            .map_err(|e| -> VisitorError { Box::new(e) })?;
        self.validate_pdp_steps(&source, &compiled)?;
        self.reject_step_list_only_runs(&source, &compiled)?;
        // No reachability tally here, for the reason in `visit_default`. A group
        // installs no handler and matches no request on its own: a route has to
        // carry its name. Recording at compile time meant an orphan group nothing
        // joins reported its plugins as reachable, which is the fail-open the
        // per-plugin check exists to close.
        self.state
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .tag_layers
            .insert(tag.to_owned(), compiled);
        Ok(())
    }

    fn visit_route(
        &self,
        mgr: &Arc<PolicyEngine>,
        yaml: &serde_yaml::Value,
        parsed: &RouteEntry,
    ) -> Result<(), VisitorError> {
        self.visit_route_in(mgr, yaml, parsed, InstallSlot::Route)
    }
}

impl AplConfigVisitor {
    /// Install what a named entity no route matches runs: `global` plus its
    /// `global.defaults.<entity>`, stacked the way a `<entity>: "*"` route
    /// would stack them. A route, an explicit `*` included, still wins.
    ///
    /// An entity type these layers cannot apply to is reported, and a call of
    /// that type is refused, rather than failing the load: a deployment that
    /// never sends that type still loads. Any route of that type would fail
    /// the load, so only a type with no routes gets here.
    fn install_entity_catchalls(&self, mgr: &Arc<PolicyEngine>) {
        for entity_type in [ENTITY_TOOL, ENTITY_PROMPT, ENTITY_RESOURCE, ENTITY_LLM] {
            let (has_global, entity_default) = {
                let state = self
                    .state
                    .read()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                (
                    state.global_layer.is_some(),
                    state.default_layers.contains_key(entity_type),
                )
            };
            if !has_global && !entity_default {
                continue;
            }
            let slot = InstallSlot::CatchAll { entity_default };
            let mut selector = serde_yaml::Mapping::new();
            selector.insert(entity_type.into(), ENTITY_NAME_GLOBAL.into());
            let yaml = serde_yaml::Value::Mapping(selector);
            let installed = serde_yaml::from_value::<RouteEntry>(yaml.clone())
                .map_err(|error| -> VisitorError { Box::new(error) })
                .and_then(|parsed| self.visit_route_in(mgr, &yaml, &parsed, slot));
            if let Err(error) = installed {
                tracing::warn!(
                    alarm = "entity_catchall_refused",
                    entity_type,
                    %error,
                    "`global` and `global.defaults.{entity_type}` cannot apply to a \
                     {entity_type} no route names, so such a call is denied with \
                     `{VIOLATION_ENTITY_POLICY_UNAVAILABLE}`. Fix the layer, or route every \
                     {entity_type} the host can send",
                );
                for hook in hook_pair_for_entity(entity_type)
                    .into_iter()
                    .flat_map(<[_; 2]>::from)
                {
                    mgr.refuse_entity_catchall(entity_type, hook, entity_default);
                }
            }
        }
    }

    /// The body of `visit_route`, which also installs each entity catch-all.
    fn visit_route_in(
        &self,
        mgr: &Arc<PolicyEngine>,
        yaml: &serde_yaml::Value,
        parsed: &RouteEntry,
        slot: InstallSlot,
    ) -> Result<(), VisitorError> {
        // Before any early return: an `authentication:` list reaches its
        // plugins whether or not the route carries a policy body, so a route
        // that contributes no APL block still contributes references. Read off
        // the typed route here, which praxis-policy-core has already resolved
        // to both shapes.
        if let Some(identity) = parsed.authentication.as_ref() {
            let names: Vec<String> = identity.resolver_steps().map(|s| s.name.clone()).collect();
            self.record_authentication_names(&names);
        }
        if let Some(rate_limits) = parsed.rate_limits.as_ref() {
            let names: Vec<String> = rate_limits.steps.iter().map(|s| s.name.clone()).collect();
            self.record_step_list_names(&names, is_rate_limit_hook);
        }
        if let Some(revocation) = parsed.revocation.as_ref() {
            let names: Vec<String> = revocation.steps.iter().map(|s| s.name.clone()).collect();
            self.record_step_list_names(&names, is_revocation_hook);
        }
        if let Some(credential_bind) = parsed.credential_bind.as_ref() {
            let names: Vec<String> = credential_bind
                .steps
                .iter()
                .map(|s| s.name.clone())
                .collect();
            self.record_step_list_names(&names, is_credential_bind_hook);
        }

        // Extract the route's APL block (if any) and the entity identity
        // we need for annotate_route. A route without an APL block AND
        // without inherited layers contributes nothing — skip.
        let route_apl = apl_subblock(yaml);
        let Some((entity_type, entity_names)) = route_entity_identity(parsed) else {
            tracing::warn!(
                "APL visitor: route declares no tool/resource/prompt/llm/http selector, skipping",
            );
            return Ok(());
        };
        let scope = parsed.meta.as_ref().and_then(|m| m.scope.clone());
        // Both membership spellings, in the order their layers stack. This read
        // `parsed.meta.tags` alone, so a route joining a bundle through `groups:`
        // inherited the bundle's `authentication:` (which praxis-policy-core
        // resolves through the same ordered stream) and none of its
        // `authorization:`. With the activation lists gone that was a fail-open
        // rather than a metadata asymmetry: no layer contributed anything, so the
        // route installed no handler and was governed by nothing.
        let bundles: Vec<String> = route_bundle_names(parsed);

        // Snapshot the dispatch state once outside the per-entity loop.
        // `visit_plugins` populated the registry before any `visit_route`
        // call; the router, session store and `data.*` tree were finalized in
        // `visit_global`. Routes share them all, so cloning each into an `Arc`
        // once and handing clones to each handler is cheaper than re-reading
        // the RwLocks per entity. Cloning `PdpRouter` is refcount bumps on
        // each inner resolver — cheap.
        let (plugin_registry, pdp_router_arc, session_store, attribute_tree) =
            self.snapshot_dispatch_state();

        // Route-level denial response (transpiled `denyWith`) — parsed once;
        // its input (`yaml`) is loop-invariant across the entity names this
        // route matches, so hoisting avoids re-deserializing (and
        // re-warning) once per entity. `response` is scope-local: an entity
        // route carries only its own block, never an inherited `global` one.
        let route_response = response_subblock(yaml, &format!("routes.{entity_type}"));

        for (idx, entity_name) in entity_names.iter().enumerate() {
            // Names the route in logs and errors, so it tells a scoped route
            // from an unscoped one for the same entity.
            let route_key = match (&scope, slot) {
                // Apart from an explicit `<entity>: "*"` route's key.
                (_, InstallSlot::CatchAll { .. }) => format!("{entity_type} catch-all"),
                (Some(s), InstallSlot::Route) => format!("{entity_type}:{entity_name}@{s}"),
                (None, InstallSlot::Route) => format!("{entity_type}:{entity_name}"),
            };
            let state = self
                .state
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);

            // Stack least-to-most-specific. Each apply_layer call appends
            // pre/post-invocation steps and merges args/result/plugin_overrides
            // by field; the resulting CompiledRoute represents the route's
            // effective policy in evaluation order.
            let mut effective = CompiledRoute::new(&route_key);
            if let Some(layer) = state.global_layer.clone() {
                let source = format!("global (inherited by route '{route_key}')");
                reject_unknown_field_paths(entity_type, &source, &layer)?;
                reject_writes_to_read_only_fields(entity_type, &source, &layer)?;
                effective.apply_layer(layer);
            }
            if let Some(layer) = state.default_layers.get(entity_type).cloned() {
                effective.apply_layer(layer);
            }
            for bundle in &bundles {
                if let Some(layer) = state.tag_layers.get(bundle).cloned() {
                    // A group is compiled before any route joins it, and its
                    // field paths are valid or not only against the joining
                    // route's envelope (`ssn` fits a tool, not a resource),
                    // so the envelope checks run here, once per join.
                    let scope = format!("group '{bundle}' (joined by route '{route_key}')");
                    reject_unknown_field_paths(entity_type, &scope, &layer)?;
                    reject_writes_to_read_only_fields(entity_type, &scope, &layer)?;
                    effective.apply_layer(layer);
                }
            }
            let mut assertion_layers: Vec<AssertionsConfig> = Vec::new();
            if let Some(assertions) = state.global_assertions.clone() {
                assertion_layers.push(assertions);
            }
            if let Some(assertions) = state.default_assertions.get(entity_type).cloned() {
                assertion_layers.push(assertions);
            }
            for bundle in &bundles {
                if let Some(assertions) = state.tag_assertions.get(bundle).cloned() {
                    assertion_layers.push(assertions);
                }
            }
            drop(state);

            if let Some(block) = &route_apl {
                let source = format!("routes.{route_key}");
                let route_layer = compile_policy_block_value(&source, block)
                    .map_err(|e| -> VisitorError { Box::new(e) })?;
                self.validate_pdp_steps(&source, &route_layer)?;
                self.reject_step_list_only_runs(&source, &route_layer)?;
                let scope = format!("route '{route_key}'");
                reject_field_stages_without_fields(entity_type, &scope, &route_layer)?;
                reject_unknown_field_paths(entity_type, &scope, &route_layer)?;
                reject_writes_to_read_only_fields(entity_type, &scope, &route_layer)?;
                effective.apply_layer(route_layer);
            }

            // Route-level denial response (transpiled `denyWith`), parsed
            // above the loop. Route scope is most-specific and inheritance
            // was removed, so this is the only source of `response` for an
            // entity route — a malformed or absent block leaves it `None`
            // (host default denial), never a leaked `global` response.
            effective.response = route_response.clone();

            self.validate_pdp_input(
                &format!("routes.{route_key}"),
                &effective,
                praxis_policy_apl_core::step::StructuredInputAvailability {
                    // The host can attach a request document to any route;
                    // the handler forwards it whenever this phase has a PDP.
                    llm_request: true,
                    args: entity_type == ENTITY_TOOL,
                },
            )?;

            if let Some(assertions) = parsed.assertions.clone() {
                assertion_layers.push(assertions);
            }
            let assertion_layer_refs: Vec<&AssertionsConfig> = assertion_layers.iter().collect();
            validate_assertion_fetch_reachability(&route_key, &assertion_layer_refs, &effective)?;
            let unreachable = credentials_outside_allow(&assertion_layer_refs, &effective);
            if !unreachable.is_empty() {
                tracing::warn!(
                    alarm = "restrict_credentials_outside_allow",
                    route = %route_key,
                    names = ?unreachable,
                    "this route's `restrict.allow_credentials` names credentials no \
                     `credential.allow` on the route lists, so they can never be selected, and a \
                     provider that needs a credential refuses a request narrowed to them with \
                     `credential.reference_not_allowed`. Check the names for a typo",
                );
            }

            // Load-time lint, once per route: flag any APL `plugins:`
            // override declared for a plugin that no policy / delegate step
            // references. Checked on the fully-stacked `effective` route so
            // an override consumed by an inherited (global / default / tag)
            // policy is not falsely flagged. The overrides and referenced
            // names are entity-independent, so the first entity is
            // representative — guarding on `idx == 0` keeps it to one pass.
            if idx == 0 {
                warn_unreferenced_plugin_overrides(&effective);
                validate_secret_narrowing(&route_key, &effective, plugin_registry.as_ref())?;
                validate_plugin_overrides(&route_key, &effective, mgr)?;
                validate_delegate_steps(&route_key, &effective)?;
                validate_elicitation_plugins(&route_key, &effective, mgr)?;
            }

            // No layers contributed anything? Don't install a handler — the
            // route falls back to praxis-policy-core's plugin-chain execution.
            if effective.declared_phases().is_empty() {
                continue;
            }

            // Load-time soundness check: a route that delegates the
            // caller's own credential but resolves no identity for it.
            // Per entity name rather than once per route, because
            // identity resolution is keyed on the same
            // (type, name, scope) triple the annotation is. Run here,
            // during the config walk, rather than in
            // `RouteDispatchPlan::build`, which a route reaches only on
            // its first request — the route nobody has called yet is
            // precisely the one this is for. On this thread the engine shows
            // the config being loaded, so the identity lookup reads that one.
            crate::dispatch_plan::warn_if_delegating_without_identity(
                &effective,
                entity_type,
                entity_name,
                scope.as_deref(),
                mgr.as_ref(),
            );

            // A handler is about to install, so the substitution is certain
            // from here. Reported once per route: the body and the `plugins:`
            // list are the same for every name the selector contributes.
            if idx == 0 {
                let displaced = displaced_plugin_chain(entity_type, parsed);
                if !displaced.is_empty() {
                    tracing::warn!(
                        route = %route_key,
                        plugins = %displaced.join(", "),
                        "APL visitor: this `http:` route's policy body dispatches in place of its \
                         plugin chain, so the plugins it lists run only where a policy step names \
                         them",
                    );
                }
            }

            // Plugin-mode validation for `parallel:` blocks.
            // `praxis-policy-apl-core::Effect::validate_parallel_purity` already rejected
            // FieldOp / Delegate at parse time; this pass checks that every
            // `run(X)` inside a `parallel:` must reference a plugin whose
            // mode admits concurrent execution (Audit / Concurrent /
            // FireAndForget). Sequential / Transform plugins would silently
            // lose their mutations inside cloned branches. This is about
            // scheduling correctness only.
            //
            // Modes are looked up through the praxis-policy-core PolicyEngine,
            // which holds the authoritative registration state, via the
            // `PluginModeLookup` trait it implements. That trait and the check
            // called below both live in the sibling parallel-safety module.
            //
            // Module paths are spelled in prose here on purpose: clippy reads a
            // comment containing that module's name followed by a colon as a
            // memory-safety justification and rejects it on safe code.
            if let Err(msg) =
                crate::parallel_safety::validate_parallel_plugin_modes(&effective, mgr.as_ref())
            {
                let err_msg = format!("route '{route_key}': parallel-safety: {msg}");
                return Err(err_msg.into());
            }

            // Repeat elicitation validation after stacking to catch duplicates
            // introduced across global, group, and route layers.
            for (phase, effects) in [
                ("pre_invocation", &effective.pre_invocation),
                ("post_invocation", &effective.post_invocation),
            ] {
                let elicits: usize = effects
                    .iter()
                    .map(praxis_policy_apl_core::rules::Effect::count_elicits)
                    .sum();
                if elicits > 1 {
                    let err_msg = format!(
                        "route '{route_key}': {phase} reaches {elicits} elicitation steps; at \
                         most one elicitation per phase is supported (they would share one retry \
                         id and resolve against each other)"
                    );
                    return Err(err_msg.into());
                }
            }

            if let Some(duplicate) = effective.duplicate_fetch_name() {
                return Err(format!(
                    "route '{route_key}': metadata source `{duplicate}` is fetched more than once"
                )
                .into());
            }
            validate_metadata_fetch_sources(
                &route_key,
                &effective,
                &assertion_layer_refs,
                plugin_registry.as_ref(),
                mgr,
            )?;
            // Each half installs only when the effective route declares steps
            // for it, the way the global catch-all already decides.
            let installs_pre = declares_pre_phase(&effective);
            let installs_post = declares_post_phase(&effective);

            let route_arc = Arc::new(effective);

            // Resolve the entity-specific hook pair. `route_entity_identity`
            // only names entity types this maps, but hook_pair_for_entity
            // returning None would just skip the annotation rather than crash,
            // as defense in depth.
            let (hook_pre, hook_post) = if let Some(pair) = hook_pair_for_entity(entity_type) {
                pair
            } else {
                tracing::warn!(
                    entity_type,
                    entity_name,
                    "APL visitor: no hook pair for entity_type — skipping route",
                );
                continue;
            };

            // Tally what this route reaches, for the load-time report in
            // `visit_complete`. Once per route rather than per entity name:
            // the steps and the hook pair are the same for every name a route
            // contributes, so the first is representative.
            if idx == 0 {
                self.record_reached_plugins(&route_arc, hook_pre, hook_post);
            }

            // Install the halves the route declares. Each handler instance is
            // bound to ONE phase so the executor can pick the right entry-point
            // off the (entity_type, entity_name, scope, hook_name) key. The two
            // predicates cover all four phases between them, so a route that
            // reached here declares at least one and installs at least one
            // handler.
            if installs_pre {
                install_handler(
                    mgr,
                    entity_type,
                    entity_name,
                    scope.clone(),
                    hook_pre,
                    Phase::Pre,
                    slot,
                    Arc::clone(&route_arc),
                    &plugin_registry,
                    &self.dispatch_cache,
                    &session_store,
                    &self.engine,
                    Some(Arc::clone(&pdp_router_arc)),
                    &self.base_capabilities,
                    Arc::clone(&attribute_tree),
                );
            }
            if installs_post {
                install_handler(
                    mgr,
                    entity_type,
                    entity_name,
                    scope.clone(),
                    hook_post,
                    Phase::Post,
                    slot,
                    route_arc,
                    &plugin_registry,
                    &self.dispatch_cache,
                    &session_store,
                    &self.engine,
                    Some(Arc::clone(&pdp_router_arc)),
                    &self.base_capabilities,
                    Arc::clone(&attribute_tree),
                );
            }
        }

        Ok(())
    }
}

/// Refuse an exact metadata assertion when its source cannot run before render.
fn validate_assertion_fetch_reachability(
    route_key: &str,
    layers: &[&AssertionsConfig],
    effective: &CompiledRoute,
) -> Result<(), VisitorError> {
    let fetched_names = effective.fetch_names();
    let fetched: HashSet<&str> = fetched_names.iter().map(String::as_str).collect();
    for direction in [Direction::Request, Direction::Response] {
        for header in effective_assertion_headers(layers, direction) {
            let paths: Vec<&str> = match &header.source {
                AuthoredSource::From(path) => vec![path],
                AuthoredSource::Members(members) => members.values().map(String::as_str).collect(),
            };
            for path in paths {
                let instance = match SourcePath::parse(path) {
                    Ok(SourcePath::Metadata(metadata)) => metadata.instance().to_owned(),
                    Ok(_) => continue,
                    Err(error) => {
                        return Err(format!(
                            "route '{route_key}': assertion source `{path}` passed core validation but APL could not parse it: {error}"
                        )
                        .into());
                    },
                };
                if !fetched.contains(instance.as_str()) {
                    return Err(format!(
                        "route '{route_key}': {} header `{}` reads `{path}`, but `fetch({instance})` is not reachable in authorization.pre_invocation before assertion rendering",
                        direction.label(),
                        header.name
                    )
                    .into());
                }
            }
        }
    }
    Ok(())
}

/// The literal `restrict.allow_credentials` names that no layer's
/// `credential.allow` lists.
///
/// The route's allowed set is a subset of the union read here, so a name
/// reported is never selectable. A name in the union may still fall outside
/// the narrowed set; the request is then refused at runtime, not warned about.
fn credentials_outside_allow(
    layers: &[&AssertionsConfig],
    effective: &CompiledRoute,
) -> Vec<String> {
    let literals = effective.literal_credential_names();
    if literals.is_empty() {
        return Vec::new();
    }
    let allowed: HashSet<&str> = layers
        .iter()
        .filter_map(|assertions| Direction::Request.block_of(assertions))
        .filter_map(|block| block.credential.as_ref()?.allow.as_ref())
        .flatten()
        .map(String::as_str)
        .collect();
    literals
        .into_iter()
        .filter(|name| !allowed.contains(name.as_str()))
        .collect()
}

/// Resolve the header layering needed for fetch reachability validation.
fn effective_assertion_headers(
    layers: &[&AssertionsConfig],
    direction: Direction,
) -> Vec<HeaderEntry> {
    let mut headers: Vec<HeaderEntry> = Vec::new();
    for assertions in layers {
        let Some(block) = direction.block_of(assertions) else {
            continue;
        };
        if block.replace_inherited {
            headers.clear();
        }
        for entry in &block.headers {
            if let Some(existing) = headers
                .iter_mut()
                .find(|existing| existing.name.eq_ignore_ascii_case(&entry.name))
            {
                *existing = entry.clone();
            } else {
                headers.push(entry.clone());
            }
        }
    }
    headers
}

/// The `assertions` block of each `global.defaults.<entity>` that has one.
fn default_assertion_layers(
    global: &serde_yaml::Value,
) -> Result<Vec<(String, AssertionsConfig)>, VisitorError> {
    let Some(defaults) = global
        .get("defaults")
        .and_then(serde_yaml::Value::as_mapping)
    else {
        return Ok(Vec::new());
    };
    let mut layers = Vec::new();
    for (entity, section) in defaults {
        if let (Some(entity), Some(assertions)) = (entity.as_str(), assertions_block(section)?) {
            layers.push((entity.to_owned(), assertions));
        }
    }
    Ok(layers)
}

/// Read the assertions block already validated by the core config loader.
fn assertions_block(yaml: &serde_yaml::Value) -> Result<Option<AssertionsConfig>, VisitorError> {
    let Some(value) = yaml.get("assertions").filter(|value| !value.is_null()) else {
        return Ok(None);
    };
    serde_yaml::from_value(value.clone())
        .map(Some)
        .map_err(|error| {
            format!("assertions block passed core validation but could not be read by APL: {error}")
                .into()
        })
}

/// Where [`install_handler`] puts a handler.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum InstallSlot {
    /// A route annotation, keyed by the route's own name and scope.
    Route,
    /// The catch-all for a named entity no route matches. `entity_default`
    /// says it stacks `global.defaults.<entity>`.
    CatchAll { entity_default: bool },
}

#[allow(clippy::too_many_arguments)]
/// Install one synthetic APL handler with the route's effective capabilities.
fn install_handler(
    mgr: &Arc<PolicyEngine>,
    entity_type: &str,
    entity_name: &str,
    scope: Option<String>,
    hook_name: &str,
    phase: Phase,
    slot: InstallSlot,
    route: Arc<CompiledRoute>,
    plugin_registry: &Arc<PluginRegistry>,
    dispatch_cache: &Arc<DispatchCache>,
    session_store: &Arc<dyn SessionStore>,
    engine: &Weak<PolicyEngine>,
    pdp: Option<Arc<dyn PdpResolver>>,
    base_capabilities: &std::collections::HashSet<String>,
    attribute_tree: Arc<AttributeTree>,
) {
    // The family decides which payload the handler accepts, and it is read off
    // the same entity type that chose the hook name, so the two cannot
    // disagree. An entity type with no family has no hook pair either, so the
    // install sites never reach this; skipping and logging matches what they
    // already do when `hook_pair_for_entity` returns `None`.
    let Some(family) = HookFamily::for_entity(entity_type) else {
        tracing::warn!(
            entity_type,
            entity_name,
            hook_name,
            "APL visitor: no hook family for entity_type — skipping handler install",
        );
        return;
    };

    // Capability gating at the synthetic-handler boundary. praxis-policy-core's
    // executor calls `filter_extensions(&ext, &caps)` before every
    // handler invoke — including this one. If the synthetic handler
    // has fewer capabilities than its downstream plugins need, the
    // executor strips extensions on the way in (so APL predicates and
    // downstream plugins see empty views) and rejects mutations on the
    // way out (label / delegation appends fail monotonicity checks).
    //
    // The host baseline supplies attributes that policy predicates need even
    // when the route references no plugins.
    let mut capabilities = base_capabilities.clone();
    capabilities.extend(crate::dispatch_plan::route_capability_union(
        &route,
        plugin_registry,
        phase == Phase::Pre,
    ));
    // Every synthetic policy handler (the entity-less HTTP catch-all, per-entity
    // routes, and defaults) is granted `read_headers` and `read_query` so `http.*` request
    // attributes are available to policy evaluation wherever the host attaches
    // an `HttpExtension`. This lets an entity-route rule combine `http.*` with
    // entity/`args.*` predicates in one evaluation. It is a no-op for hosts that
    // never populate the HTTP extension (nothing to read).
    capabilities.insert("read_headers".to_owned());
    capabilities.insert(praxis_policy_apl_cmf::constants::CAP_READ_QUERY.to_owned());
    // The handler reads the raw body for structured PDP input and the
    // normalized parts for gated `llm.input.*` bag keys. This grant is
    // intrinsic rather than left to the replaceable baseline.
    capabilities.insert(praxis_policy_apl_cmf::constants::CAP_READ_LLM_REQUEST.to_owned());
    // A metadata dependency in one half must not grant access to the other.
    if crate::dispatch_plan::route_uses_metadata(&route, phase == Phase::Pre, pdp.as_deref()) {
        capabilities.insert(praxis_policy_apl_cmf::constants::CAP_READ_METADATA.to_owned());
    }
    // Only the pre-invocation handler for a route that fetches may publish the
    // framework-stamped record returned by that operation.
    if phase == Phase::Pre && !crate::dispatch_plan::collect_fetch_plugin_names(&route).is_empty() {
        capabilities
            .insert(praxis_policy_core::extensions::CAP_FRAMEWORK_PUBLISH_METADATA.to_owned());
    }
    // The APL engine emits the backend candidate constraint (the `restrict`
    // effect's output) into `Extensions.candidate_constraint`. That slot is
    // write-gated in the executor, so the synthetic handler holds the write
    // capability intrinsically — emitting its own routing output, the same
    // way it emits taints. No other plugin can overwrite or drop it without
    // this capability. See `praxis_policy_core::extensions::CAP_WRITE_CANDIDATE_CONSTRAINT`.
    capabilities.insert(praxis_policy_core::extensions::CAP_WRITE_CANDIDATE_CONSTRAINT.to_owned());
    // The handler resolves the request's session in both phases and
    // publishes it for audit as `security.session`.
    capabilities.insert(praxis_policy_core::extensions::CAP_FRAMEWORK_PUBLISH_SESSION.to_owned());
    if phase == Phase::Pre {
        capabilities
            .insert(praxis_policy_core::extensions::CAP_FRAMEWORK_NARROW_CREDENTIALS.to_owned());
    }
    // Only a half with `delegate(...)` steps may carry the tokens they mint
    // out to the host; the executor rejects any other added token.
    if crate::dispatch_plan::half_has_delegate_step(&route, phase == Phase::Pre) {
        capabilities.insert(
            praxis_policy_core::extensions::CAP_FRAMEWORK_WRITE_DELEGATED_TOKENS.to_owned(),
        );
    }

    // Routes that may read different identity fields must still agree on the
    // session key, or one misses the labels another saved. The handler hides
    // these fields again once it has the key.
    let policy_view = capabilities.clone();
    capabilities.extend(["read_agent", "read_subject", "read_workload"].map(str::to_owned));

    let plugin_config = PluginConfig {
        name: format!(
            "apl::{}::{}::{}",
            entity_type,
            entity_name,
            if phase == Phase::Pre { "pre" } else { "post" }
        ),
        kind: "builtin".to_owned(),
        // The annotated handler covers exactly one hook name.
        hooks: vec![hook_name.to_owned()],
        capabilities,
        ..Default::default()
    };
    let effects = match phase {
        Phase::Pre => &route.pre_invocation,
        Phase::Post => &route.post_invocation,
    };
    let mut has_pdp = false;
    walk_effects(effects, &mut |effect| {
        has_pdp |= matches!(effect, Effect::Pdp { .. } | Effect::WhenPdp { .. });
    });

    let mut handler = AplRouteHandler::new(
        plugin_config.clone(),
        route,
        phase,
        family,
        Arc::clone(plugin_registry),
        Arc::clone(dispatch_cache),
        Arc::clone(session_store),
        engine.clone(),
    )
    .with_plugins(mgr.loaded_plugins())
    .with_policy_view(policy_view)
    .with_attribute_tree(attribute_tree)
    .with_projection(Projection::for_entity(entity_type))
    .with_structured_args(entity_type == ENTITY_TOOL)
    .with_structured_input(has_pdp);
    if let Some(pdp) = pdp {
        handler = handler.with_pdp(pdp);
    }
    let replaced = match slot {
        InstallSlot::Route => mgr.annotate_route(
            entity_type.to_owned(),
            entity_name.to_owned(),
            scope.clone(),
            hook_name.to_owned(),
            Arc::new(handler),
            plugin_config,
        ),
        InstallSlot::CatchAll { entity_default } => mgr.annotate_entity_catchall(
            entity_type.to_owned(),
            hook_name.to_owned(),
            Arc::new(handler),
            plugin_config,
            entity_default,
        ),
    };
    if replaced {
        // A handler already stood at these coordinates and has just been
        // dropped. Nothing in the table records where it came from, so saying
        // so is the only way an operator learns one policy body silently lost
        // to another.
        tracing::warn!(
            entity_type,
            entity_name,
            scope = scope.as_deref(),
            hook_name,
            "APL visitor: replaced an existing policy handler at these route \
             coordinates; only the later one evaluates",
        );
    }
}

/// The `plugins:` an `http:` route lists that its compiled policy body stands
/// in for. Empty for every other selector and for a route listing none, so a
/// configuration declaring no `http:` route gains no diagnostic.
///
/// Called where a handler is about to install, which is what makes the
/// substitution certain rather than possible.
fn displaced_plugin_chain<'a>(entity_type: &str, route: &'a RouteEntry) -> Vec<&'a str> {
    if entity_type != ENTITY_HTTP {
        return Vec::new();
    }
    route.plugins.iter().map(PluginRouteRef::name).collect()
}

/// Load-time lint: warn when an APL `plugins:` override is declared for a
/// plugin that no `run(...)` / `run(...)` policy step (or `delegate(...)`
/// step) in the effective route references. The `plugins:` map only
/// *configures* a plugin — policy steps do the *activating* — so an
/// unreferenced override has no effect and is almost always a typo or a
/// leftover. Inspects the fully-stacked route, so an override consumed by an
/// inherited (global / default / tag) policy is not falsely flagged. Called
/// once per route from `visit_route` at config-load time, never per request.
fn warn_unreferenced_plugin_overrides(route: &CompiledRoute) {
    if route.plugin_overrides.is_empty() {
        return;
    }
    let mut referenced: std::collections::HashSet<String> =
        crate::dispatch_plan::collect_plugin_names(route)
            .into_iter()
            .collect();
    referenced.extend(crate::dispatch_plan::collect_delegate_plugin_names(route));
    referenced.extend(crate::dispatch_plan::collect_elicit_plugin_names(route));
    referenced.extend(crate::dispatch_plan::collect_fetch_plugin_names(route));
    for name in route.plugin_overrides.keys() {
        if !referenced.contains(name) {
            tracing::warn!(
                plugin = %name,
                route = %route.route_key,
                "APL `plugins:` override declared for a plugin no policy step references \
                 — the override has no effect (the `plugins:` map configures; policy steps activate)",
            );
        }
    }
}

/// Refuse a `delegate(...)` step whose keys or values would fail on every
/// request, so a misspelled key fails the load instead of being dropped.
fn validate_delegate_steps(location: &str, route: &CompiledRoute) -> Result<(), VisitorError> {
    let mut first_error = None;
    let mut visit = |effect: &Effect| {
        if let Effect::Delegate(step) = effect
            && first_error.is_none()
            && let Err(e) = crate::delegation_invoker::validate_delegate_step(step)
        {
            first_error = Some(format!("{location}: {}: {e}", step.source));
        }
    };
    walk_effects(&route.pre_invocation, &mut visit);
    walk_effects(&route.post_invocation, &mut visit);
    first_error.map_or(Ok(()), |e| Err(e.into()))
}

/// Refuse an override that drops a secret grant where the drop cannot apply.
///
/// Identity and rate-limit plugins run outside the route's dispatch plan, as
/// the instance that already holds the secret. Elsewhere the drop applies, but
/// a plugin that needs the secret fails only once the route is first called,
/// so it is reported here.
fn validate_secret_narrowing(
    location: &str,
    route: &CompiledRoute,
    registry: &PluginRegistry,
) -> Result<(), VisitorError> {
    for (name, plugin_override) in &route.plugin_overrides {
        let (Some(capabilities), Some(declared)) =
            (&plugin_override.capabilities, registry.get(name))
        else {
            continue;
        };
        for grant in declared
            .capabilities
            .iter()
            .filter(|grant| grant.starts_with(SECRET_CAPABILITY_PREFIX))
            .filter(|grant| !capabilities.contains(grant))
        {
            if let Some(hook) = declared
                .hooks
                .iter()
                .find(|hook| hook.as_str() == HOOK_IDENTITY_RESOLVE || is_rate_limit_hook(hook))
            {
                return Err(format!(
                    "{location}: the `plugins:` override of `{name}` drops `{grant}`, but \
                     `{hook}` always runs the plugin's own entry, which holds that secret; list \
                     the grant in the override, or use a separate plugin entry without it"
                )
                .into());
            }
            tracing::warn!(
                plugin = %name,
                route = %location,
                capability = %grant,
                "override drops a secret grant; if the plugin requires that secret, its steps \
                 on this route will fail",
            );
        }
    }
    Ok(())
}

/// Refuse a route `plugins:` override that grants a framework-only capability,
/// whose `config` or `on_error` the plugin's factory would refuse, or with an
/// unknown `on_error`. An
/// `on_error`-only override runs the shared instance without a factory call,
/// so without this it could set a value the plugin's own entry may not.
fn validate_plugin_overrides(
    location: &str,
    route: &CompiledRoute,
    engine: &PolicyEngine,
) -> Result<(), VisitorError> {
    let mut names: Vec<&String> = route.plugin_overrides.keys().collect();
    names.sort_unstable();
    for name in names {
        let Some(plugin_override) = route.plugin_overrides.get(name) else {
            continue;
        };
        if let Some(cap) = plugin_override.capabilities.iter().flatten().find(|cap| {
            cap.starts_with(praxis_policy_core::extensions::FRAMEWORK_CAPABILITY_PREFIX)
        }) {
            return Err(format!(
                "{location}: the `plugins:` override of `{name}` grants `{cap}`; capabilities \
                 starting with `{}` are granted only by the framework",
                praxis_policy_core::extensions::FRAMEWORK_CAPABILITY_PREFIX
            )
            .into());
        }
        let on_error = match plugin_override.on_error.as_deref() {
            None => None,
            Some(value) => Some(crate::dispatch_plan::parse_on_error(value).ok_or_else(|| {
                format!(
                    "{location}: the `plugins:` override of `{name}` sets unknown `on_error: \
                     {value}`; use `fail`, `ignore` or `disable`"
                )
            })?),
        };
        engine
            .validate_route_override(name, plugin_override.config.as_ref(), on_error)
            .map_err(|e| format!("{location}: the `plugins:` override of `{name}`: {e}"))?;
    }
    Ok(())
}

/// Strip the engine wiring keys
/// ([`praxis_policy_core::config::global_wiring_keys`]) from a section's policy
/// block so the remainder can be handed to `compile_policy_block_value`, which
/// models PDP, session-store, and attribute-file declarations nowhere. Returns
/// a clone of the mapping with those keys removed; the original is left intact.
fn strip_wiring_keys(apl_block: &serde_yaml::Value) -> serde_yaml::Value {
    let Some(map) = apl_block.as_mapping() else {
        return apl_block.clone();
    };
    let mut cloned = map.clone();
    for key in praxis_policy_core::config::global_wiring_keys() {
        cloned.remove(serde_yaml::Value::String(key.name.to_owned()));
    }
    serde_yaml::Value::Mapping(cloned)
}

/// Bridge praxis-policy-core's JSON-based `Option<serde_json::Value>` config slot
/// into praxis-policy-apl-core's `Option<serde_yaml::Value>` shape. JSON is a strict
/// subset of YAML's value model so this is round-trip safe; failure
/// here would only happen if `serde_yaml::to_value` rejects a value
/// `serde_json::Value` already accepted (in practice: never).
fn plugin_config_to_yaml(cfg: Option<&serde_json::Value>) -> Option<serde_yaml::Value> {
    cfg.and_then(|val| serde_yaml::to_value(val).ok())
}

/// Map praxis-policy-core's `OnError` enum onto the string shape praxis-policy-apl-core's
/// `PluginDeclaration` carries (kept stringly-typed there because the
/// APL spec also allows custom orchestrator-defined error modes).
fn on_error_to_string(on_err: &praxis_policy_core::plugin::OnError) -> String {
    on_err.to_string()
}

/// Reject an elicitation plugin whose `mode` can drop its answer.
///
/// The plugin answers by changing the payload, or by denying when, say, the
/// approval state is lost. Only `sequential` keeps both. When either is dropped
/// while the approval is asked for, a step with `on_error: continue` lets the
/// request go on. A plugin that is turned off is never asked, so it still loads.
fn validate_elicitation_plugins(
    location: &str,
    route: &CompiledRoute,
    engine: &PolicyEngine,
) -> Result<(), VisitorError> {
    for name in crate::dispatch_plan::collect_elicit_plugin_names(route) {
        let Some(plugin) = engine.get_plugin(&name) else {
            continue;
        };
        let mode = plugin.mode();
        if !matches!(mode, PluginMode::Sequential | PluginMode::Disabled) {
            return Err(format!(
                "{location}: elicitation plugin `{name}` uses mode `{mode}`, which can drop \
                 its answer; use `sequential`"
            )
            .into());
        }
    }
    Ok(())
}

/// Reject fetch sources whose registration cannot safely publish a result.
fn validate_metadata_fetch_sources(
    location: &str,
    route: &CompiledRoute,
    assertions: &[&AssertionsConfig],
    registry: &PluginRegistry,
    engine: &PolicyEngine,
) -> Result<(), VisitorError> {
    let mut names = route.fetch_names();
    names.sort_unstable();
    names.dedup();

    for name in names {
        let Some(effective) = EffectivePlugin::resolve(&name, registry, &route.plugin_overrides)
        else {
            return Err(format!(
                "{location}: metadata source `{name}` is not declared in `plugins:`"
            )
            .into());
        };
        validate_metadata_projection_reads(location, route, assertions, &name, &effective)?;
        let on_error = effective.on_error.unwrap_or("fail");
        if !on_error.eq_ignore_ascii_case("fail") && !on_error.eq_ignore_ascii_case("ignore") {
            return Err(format!(
                "{location}: metadata source `{name}` uses unsupported on_error `{on_error}`; \
                 fetch sources support only `fail` or `ignore`"
            )
            .into());
        }

        let Some(plugin) = engine.get_plugin(&name) else {
            return Err(format!(
                "{location}: metadata source `{name}` was declared but no plugin instance was registered"
            )
            .into());
        };
        if !engine
            .find_plugin_entries(&name)
            .iter()
            .any(|(hook_name, _)| hook_name == praxis_policy_core::metadata::HOOK_METADATA_FETCH)
        {
            return Err(format!(
                "{location}: metadata source `{name}` has no registered handler for `metadata.fetch`; \
                 the plugin must declare that hook and install its typed handler"
            )
            .into());
        }
        let mode = plugin.mode();
        if mode != PluginMode::Sequential {
            return Err(format!(
                "{location}: metadata source `{name}` uses mode `{mode}`; fetch sources must use \
                 `sequential` so their AcquiredFacts result can be awaited and published"
            )
            .into());
        }
    }
    Ok(())
}

fn validate_metadata_projection_reads(
    location: &str,
    route: &CompiledRoute,
    assertions: &[&AssertionsConfig],
    name: &str,
    plugin: &EffectivePlugin<'_>,
) -> Result<(), VisitorError> {
    if plugin.kind != "metadata/http" {
        return Ok(());
    }
    let Some(projection) = plugin
        .config
        .and_then(|config| config.get("response"))
        .and_then(|response| response.get("projection"))
        .and_then(serde_yaml::Value::as_sequence)
    else {
        return Ok(());
    };
    let selected: Vec<&str> = projection
        .iter()
        .filter_map(serde_yaml::Value::as_str)
        .collect();
    if selected.is_empty() {
        return Ok(());
    }
    let prefix = format!("metadata.{name}.");
    let instance_prefix = prefix.trim_end_matches('.');
    let apl = crate::dispatch_plan::metadata_read_paths(route)
        .into_iter()
        .map(|reference| (reference, false));
    let mut asserted = Vec::new();
    for direction in [Direction::Request, Direction::Response] {
        for header in effective_assertion_headers(assertions, direction) {
            match &header.source {
                AuthoredSource::From(path) => asserted.push((path.clone(), true)),
                AuthoredSource::Members(members) => {
                    asserted.extend(members.values().map(|path| (path.clone(), true)));
                },
            }
        }
    }
    for (reference, literal) in apl.chain(asserted) {
        if reference == "metadata" || reference == instance_prefix {
            return Err(format!(
                "{location}: metadata source `{name}` is projected, but policy reads the whole metadata record"
            )
            .into());
        }
        let Some(path) = reference.strip_prefix(&prefix) else {
            continue;
        };
        // An assertion source path is split on `.` alone, so `[` is part of a
        // literal key there; in APL it opens a computed subscript.
        if path.starts_with('$') || path.is_empty() || (!literal && path.contains('[')) {
            continue;
        }
        let pointer = format!(
            "/{}",
            path.split('.')
                .map(|segment| segment.replace('~', "~0").replace('/', "~1"))
                .collect::<Vec<_>>()
                .join("/")
        );
        let covered = selected
            .iter()
            .any(|selected| pointer == *selected || pointer.starts_with(&format!("{selected}/")));
        if !covered {
            let hint = if path == "value" || path.starts_with("value.") {
                "; an array or scalar response is projected with pointers under `/value`"
            } else {
                ""
            };
            return Err(format!(
                "{location}: metadata source `{name}` projects no value for policy read `{reference}`{hint}"
            )
            .into());
        }
    }
    Ok(())
}

/// Assemble a section's APL block from the terms written directly on it.
///
/// One path: the recognized
/// [`praxis_policy_core::config::section_apl_block_keys`] present on the
/// container are copied into a synthetic block, plus `plugins` when (and only
/// when) it is a *mapping* — the apl-override shape. A structural `plugins:`
/// *list* (`RouteEntry` / `PolicyGroup`) is left untouched. Returns `None`
/// when the section carries no APL key at all — callers treat that as "no
/// contribution from this section" and move on.
fn apl_subblock(yaml: &serde_yaml::Value) -> Option<serde_yaml::Value> {
    // Copy only the unambiguous APL keys so structural keys
    // (tool / authentication / defaults / ...) are never misread.
    let mut block = serde_yaml::Mapping::new();
    for key in praxis_policy_core::config::section_apl_block_keys() {
        if let Some(value) = yaml.get(key.name) {
            block.insert(
                serde_yaml::Value::String(key.name.to_owned()),
                value.clone(),
            );
        }
    }
    // `plugins` only in its apl-override (map) shape; a list is the
    // structural plugin-ref form and belongs to the section's own parse.
    if let Some(value) = yaml.get("plugins")
        && value.is_mapping()
    {
        block.insert(
            serde_yaml::Value::String("plugins".to_owned()),
            value.clone(),
        );
    }

    if block.is_empty() {
        None
    } else {
        Some(serde_yaml::Value::Mapping(block))
    }
}

/// Whether a compiled layer declares Pre-phase steps, which is what decides
/// whether the Pre-phase handler installs. Read for the entity-less HTTP
/// catch-all and, in `visit_routes`, for every route's own effective layers,
/// so one rule decides both. Gate on both Pre-phase steps (`args` +
/// `pre_invocation`, via [`CompiledRoute::declared_phases`]), not
/// `pre_invocation` alone: a route whose
/// only Pre-phase declaration is an `args:` field pipeline must still get a
/// handler, or its request half silently bypasses the policy entirely
/// (fail-open by omission).
fn declares_pre_phase(compiled: &CompiledRoute) -> bool {
    let declared = compiled.declared_phases();
    declared.contains(praxis_policy_apl_core::rules::Phase::Args)
        || declared.contains(praxis_policy_apl_core::rules::Phase::PreInvocation)
}

/// Whether a compiled layer declares Post-phase steps. The mirror of
/// [`declares_pre_phase`] on the post side, gating on `result` +
/// `post_invocation`, so a layer that only authorizes gets no post handler and
/// a host that never fires the post hook sees no change either way.
fn declares_post_phase(compiled: &CompiledRoute) -> bool {
    let declared = compiled.declared_phases();
    declared.contains(praxis_policy_apl_core::rules::Phase::Result)
        || declared.contains(praxis_policy_apl_core::rules::Phase::PostInvocation)
}

/// A section's `response:` block, the transpiled `denyWith`. Not an APL term:
/// it never enters the constructive set [`apl_subblock`] copies, because the
/// policy compiler does not model it. It sits beside the policy terms on the
/// section, and one spelling is the only spelling.
fn response_yaml_block(yaml: &serde_yaml::Value) -> Option<&serde_yaml::Value> {
    yaml.get("response")
}

/// Warn when a `response:` block appears at a scope that never renders it.
/// A custom denial response is honored only at `global` (the entity-less
/// HTTP path) or on a route; at `default` / policy-bundle scope it is inert
/// — there is no propagation path to a handler. Mirrors the existing
/// global-only-key lint so a misplaced `response:` fails loud, not silent.
fn warn_if_response_at_unsupported_scope(yaml: &serde_yaml::Value, scope: &str) {
    if response_yaml_block(yaml).is_some_and(|v| !v.is_null()) {
        tracing::warn!(
            scope,
            "APL visitor: `response:` is honored only at `global` or route scope; ignoring here",
        );
    }
}

/// Extract a route-level `response:` block — the transpiled `denyWith`.
/// praxis-policy-core tolerates this out-of-band key on the route; here we
/// deserialize it into a [`DenyResponse`]. A malformed block is logged
/// and skipped (best-effort) rather than failing the whole config.
fn response_subblock(yaml: &serde_yaml::Value, route_key: &str) -> Option<DenyResponse> {
    let block = response_yaml_block(yaml)?;
    if block.is_null() {
        return None;
    }
    match serde_yaml::from_value::<DenyResponse>(block.clone()) {
        Ok(resp) => Some(resp),
        Err(e) => {
            tracing::warn!(route = route_key, error = %e, "APL visitor: ignoring malformed route `response:` block");
            None
        },
    }
}

#[cfg(test)]
#[allow(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::print_stderr,
    clippy::print_stdout,
    clippy::unwrap_used,
    reason = "tests"
)]
mod tests {
    use std::sync::Arc;

    use super::{
        AplConfigVisitor, ConfigVisitor as _, DispatchCache, ENTITY_HTTP, ENTITY_NAME_GLOBAL,
        ENTITY_TOOL, HOOK_CMF_TOOL_PRE_INVOKE, HOOK_HTTP_REQUEST, HOOK_HTTP_RESPONSE, PluginConfig,
        PluginRouteRef, PolicyEngine, RouteEntry, apl_subblock, declares_post_phase,
        declares_pre_phase, displaced_plugin_chain, response_subblock,
        validate_metadata_projection_reads,
    };
    use crate::pdp_factory::{PdpFactory, PdpHostServices};
    use crate::session_store::MemorySessionStore;
    use praxis_policy_apl_core::attributes::AttributeBag;
    use praxis_policy_apl_core::evaluator::Decision;
    use praxis_policy_apl_core::pipeline::{FieldRule, Pipeline, Stage, TypeCheck};
    use praxis_policy_apl_core::plugin_decl::{CapsView, EffectivePlugin};
    use praxis_policy_apl_core::rules::{CompiledRoute, Effect};
    use praxis_policy_apl_core::step::{PdpCall, PdpDecision, PdpDialect, PdpError, PdpResolver};
    use praxis_policy_core::assertions::AssertionsConfig;
    use praxis_policy_core::cmf::enums::Role;
    use praxis_policy_core::cmf::{CmfHook, Message, MessagePayload};
    use praxis_policy_core::config::{HttpSelector, Pattern, StringOrList};
    use praxis_policy_core::engine::VIOLATION_RESOURCE_DOT_SEGMENT;
    use praxis_policy_core::error::PluginViolation;
    use praxis_policy_core::extensions::{Extensions, HttpExtension, MetaExtension};
    use praxis_policy_core::factory::{PluginFactory, PluginInstance};
    use praxis_policy_core::hooks::adapter::TypedHandlerAdapter;
    use praxis_policy_core::hooks::trait_def::{HookHandler, PluginResult};
    use praxis_policy_core::http_hook::{HttpHook, HttpPayload};

    fn yaml(s: &str) -> serde_yaml::Value {
        serde_yaml::from_str(s).expect("valid yaml")
    }

    /// A resolver reached only through a condition or a group branch is still
    /// reached, so it is not reported as an unreached plugin.
    #[test]
    fn authentication_names_include_conditional_resolvers() {
        for block in [
            "authentication:\n  - a\n  - { when: \"http.method == 'GET'\", do: [b, run(c)] }\n  \
             - first_applicable: { steps: [ { when: \"http.method == 'POST'\", do: [d] }, \
             { name: e, config: {} } ] }\n",
            "authentication:\n  replace_inherited: true\n  steps:\n    - a\n    - { when: \
             \"http.method == 'GET'\", do: [b, run(c)] }\n    - first_applicable: { steps: [ { \
             when: \"http.method == 'POST'\", do: [d] }, { name: e, config: {} } ] }\n",
        ] {
            assert_eq!(
                super::authentication_step_names(&yaml(block)),
                ["a", "b", "c", "d", "e"],
                "{block}"
            );
        }
    }

    fn deny_effect() -> Effect {
        Effect::Deny {
            reason: None,
            code: None,
        }
    }

    fn field_rule(field: &str) -> FieldRule {
        FieldRule {
            field: field.to_owned(),
            pipeline: Pipeline {
                stages: vec![Stage::Type(TypeCheck::Str)],
            },
            source: "test".to_owned(),
        }
    }

    #[test]
    fn projected_metadata_is_checked_against_effective_assertion_sources() {
        let plugin_config = yaml("response:\n  projection: [/active]\n");
        let hooks = Vec::new();
        let capabilities = Vec::new();
        let plugin = EffectivePlugin {
            name: "account_status",
            kind: "metadata/http",
            hooks: &hooks,
            capabilities: CapsView::Global(&capabilities),
            config: Some(&plugin_config),
            on_error: None,
        };
        let route = CompiledRoute::new("tool:check_account");

        for source in [
            "from: metadata.account_status.plan",
            "members: {plan: metadata.account_status.plan}",
        ] {
            let assertions: AssertionsConfig = serde_yaml::from_str(&format!(
                "request:\n  headers:\n    - name: x-account-plan\n      {source}\n"
            ))
            .expect("valid assertion source");
            let error = validate_metadata_projection_reads(
                "tool:check_account",
                &route,
                &[&assertions],
                "account_status",
                &plugin,
            )
            .expect_err("assertion reads outside the response projection fail at load");
            assert!(
                error.to_string().contains("metadata.account_status.plan"),
                "{error}"
            );
        }
    }

    #[test]
    fn assertion_sources_are_literal_paths_for_projection_checks() {
        let check = |projection: &str, source: &str| {
            let plugin_config = yaml(&format!("response:\n  projection: {projection}\n"));
            let hooks = Vec::new();
            let capabilities = Vec::new();
            let plugin = EffectivePlugin {
                name: "account_status",
                kind: "metadata/http",
                hooks: &hooks,
                capabilities: CapsView::Global(&capabilities),
                config: Some(&plugin_config),
                on_error: None,
            };
            let assertions: AssertionsConfig = serde_yaml::from_str(&format!(
                "request:\n  headers:\n    - name: x-account-flag\n      from: {source}\n"
            ))
            .expect("valid assertion source");
            validate_metadata_projection_reads(
                "tool:check_account",
                &CompiledRoute::new("tool:check_account"),
                &[&assertions],
                "account_status",
                &plugin,
            )
        };

        check(
            "[\"/flags[metadata]\"]",
            "\"metadata.account_status.flags[metadata]\"",
        )
        .expect("a bracketed assertion key is a literal key the projection covers");
        let error = check("[/active]", "\"metadata.account_status.flags[x]\"")
            .expect_err("an uncovered bracketed assertion key fails at load");
        assert!(
            error
                .to_string()
                .contains("metadata.account_status.flags[x]"),
            "{error}"
        );
    }

    #[test]
    fn an_uncovered_value_read_points_at_value_pointers() {
        let plugin_config = yaml("response:\n  projection: [/1/name]\n");
        let hooks = Vec::new();
        let capabilities = Vec::new();
        let plugin = EffectivePlugin {
            name: "accounts",
            kind: "metadata/http",
            hooks: &hooks,
            capabilities: CapsView::Global(&capabilities),
            config: Some(&plugin_config),
            on_error: None,
        };
        let assertions: AssertionsConfig = serde_yaml::from_str(
            "request:\n  headers:\n    - name: x-name\n      from: metadata.accounts.value.1.name\n",
        )
        .expect("valid assertion source");
        let error = validate_metadata_projection_reads(
            "tool:list_accounts",
            &CompiledRoute::new("tool:list_accounts"),
            &[&assertions],
            "accounts",
            &plugin,
        )
        .expect_err("`/1/name` does not cover `value.1.name`");
        assert!(error.to_string().contains("under `/value`"), "{error}");
    }

    #[test]
    fn http_catchall_installs_for_args_only_global_block() {
        // Regression for the fail-open-by-omission gap: a `global:` block with
        // only `args:` (no steps) must still get the entity-less HTTP
        // catch-all installed. Before the fix this gated on
        // `!compiled.pre_invocation.is_empty()` alone, so an args-only admission
        // block silently disabled authorization for all entity-less HTTP
        // traffic.
        let mut route = CompiledRoute::new("global");
        route.args.push(field_rule("http.method"));
        assert!(
            declares_pre_phase(&route),
            "an args-only global block must still install the catch-all handler"
        );
    }

    #[test]
    fn http_catchall_installs_for_policy_only_global_block() {
        let mut route = CompiledRoute::new("global");
        route.pre_invocation.push(deny_effect());
        assert!(declares_pre_phase(&route));
    }

    #[test]
    fn http_catchall_does_not_install_for_empty_or_post_only_global_block() {
        let empty = CompiledRoute::new("global");
        assert!(
            !declares_pre_phase(&empty),
            "an empty global block has nothing to evaluate; installing would be a no-op handler"
        );

        let mut post_only = CompiledRoute::new("global");
        post_only.post_invocation.push(deny_effect());
        assert!(
            !declares_pre_phase(&post_only),
            "post_invocation never runs on the Pre-phase-only catch-all, so it must not gate installation"
        );
    }

    /// Every `Phase` must be claimed by exactly one install predicate, or a
    /// route declaring only that phase installs no handler and evaluates
    /// nothing. The match below is exhaustive, so a fifth variant fails to
    /// compile here instead of silently installing nothing.
    #[test]
    fn every_phase_is_claimed_by_exactly_one_install_predicate() {
        use praxis_policy_apl_core::rules::Phase;
        for phase in [
            Phase::Args,
            Phase::PreInvocation,
            Phase::Result,
            Phase::PostInvocation,
        ] {
            let mut route = CompiledRoute::new("r");
            let is_pre = match phase {
                Phase::Args => {
                    route.args.push(field_rule("a"));
                    true
                },
                Phase::PreInvocation => {
                    route.pre_invocation.push(deny_effect());
                    true
                },
                Phase::Result => {
                    route.result.push(field_rule("r"));
                    false
                },
                Phase::PostInvocation => {
                    route.post_invocation.push(deny_effect());
                    false
                },
            };
            assert_eq!(declares_pre_phase(&route), is_pre, "pre for {phase:?}");
            assert_eq!(declares_post_phase(&route), !is_pre, "post for {phase:?}");
        }
    }

    #[test]
    fn response_subblock_parses_denywith() {
        let v = yaml(
            "tool: \"*\"\nresponse:\n  status: 403\n  body: \"{\\\"error\\\":\\\"forbidden\\\"}\"\n  headers:\n    WWW-Authenticate: \"Bearer\"\n",
        );
        let resp = response_subblock(&v, "tool:*").expect("response present");
        assert_eq!(resp.status, Some(403));
        assert_eq!(resp.body.as_deref(), Some("{\"error\":\"forbidden\"}"));
        assert_eq!(
            resp.headers.get("WWW-Authenticate").map(String::as_str),
            Some("Bearer")
        );
    }

    #[test]
    fn response_subblock_absent_is_none() {
        let v = yaml("tool: \"*\"\npolicy:\n  - \"deny\"\n");
        assert!(response_subblock(&v, "tool:*").is_none());
    }

    /// One spelling, one precedence rule: `response:` is read from the section
    /// and nowhere else, so a nested one is an unknown key rather than a
    /// second-choice source.
    #[test]
    fn response_subblock_reads_the_section_and_nothing_nested() {
        let v = yaml(
            "tool: \"*\"\nauthorization:\n  pre_invocation:\n    - \"deny\"\nresponse:\n  status: 403\n",
        );
        let resp = response_subblock(&v, "tool:*").expect("response present");
        assert_eq!(resp.status, Some(403));
    }

    #[test]
    fn response_subblock_malformed_is_none_not_propagated() {
        // `status` must deserialize as a u16; a string value fails to parse.
        // A malformed block must be dropped (warn-only), never bubble up an
        // error that fails the whole config load.
        let v = yaml("tool: \"*\"\nresponse:\n  status: \"not-a-number\"\n");
        assert!(
            response_subblock(&v, "tool:*").is_none(),
            "malformed response: block must be ignored, not panic or propagate an error"
        );
    }

    /// The report an operator gets for the one case where something they wrote
    /// stops firing: an `http:` route whose policy body stands in for the
    /// `plugins:` it also lists.
    #[test]
    fn an_http_route_listing_plugins_names_them_as_displaced() {
        let route = RouteEntry {
            http: Some(HttpSelector::prefix("/v1/files")),
            plugins: vec![
                PluginRouteRef::Name("corp-jwt".to_owned()),
                PluginRouteRef::Name("audit".to_owned()),
            ],
            ..RouteEntry::default()
        };
        assert_eq!(
            displaced_plugin_chain(ENTITY_HTTP, &route),
            ["corp-jwt", "audit"],
            "the report names what stops firing, in the order it was written"
        );
    }

    /// Nothing an operator wrote is displaced, so there is nothing to say.
    #[test]
    fn an_http_route_listing_no_plugins_displaces_nothing() {
        let route = RouteEntry {
            http: Some(HttpSelector::exact("/healthz")),
            ..RouteEntry::default()
        };
        assert!(displaced_plugin_chain(ENTITY_HTTP, &route).is_empty());
    }

    /// The substitution is as old as entity routes, so reporting it for one
    /// would be new noise on a configuration nobody edited.
    #[test]
    fn an_entity_route_listing_plugins_is_not_reported() {
        let route = RouteEntry {
            tool: Some(StringOrList::Single(Pattern::new("get_compensation"))),
            plugins: vec![PluginRouteRef::Name("corp-jwt".to_owned())],
            ..RouteEntry::default()
        };
        assert!(displaced_plugin_chain(ENTITY_TOOL, &route).is_empty());
    }

    #[test]
    fn warn_if_response_at_unsupported_scope_is_a_safe_noop() {
        use super::warn_if_response_at_unsupported_scope;
        // The helper only emits a tracing event; it must never panic whether
        // `response:` is present or absent at a scope that can't render it.
        let with_response = yaml("policy:\n  - \"deny\"\nresponse:\n  status: 403\n");
        let without = yaml("policy:\n  - \"deny\"\n");
        warn_if_response_at_unsupported_scope(&with_response, "global.defaults.tool");
        warn_if_response_at_unsupported_scope(&with_response, "groups.some-tag");
        warn_if_response_at_unsupported_scope(&without, "global.defaults.tool");
    }

    #[test]
    fn a_policy_term_on_the_section_is_collected() {
        let v = yaml("tool: get_weather\nauthorization:\n  pre_invocation:\n    - \"deny\"\n");
        let block = apl_subblock(&v).expect("authorization recognized");
        assert!(
            block.get("authorization").is_some(),
            "the `authorization:` block is lifted into the synthetic block"
        );
        assert!(
            block.get("tool").is_none(),
            "structural keys must not leak into the apl block",
        );
    }

    #[test]
    fn a_session_store_on_the_section_is_collected() {
        // `session_store:` on `global:` is lifted into the block so
        // `visit_global` can act on it, the same way `pdp:` is.
        let v = yaml("session_store:\n  kind: valkey\n  endpoint: localhost:6379\n");
        let block = apl_subblock(&v).expect("session_store recognized");
        let ss = block
            .get("session_store")
            .expect("session_store lifted into the block");
        assert_eq!(
            ss.get("kind").and_then(|k| k.as_str()),
            Some("valkey"),
            "the session_store mapping is preserved intact",
        );
    }

    /// `attribute_files:` has no wrapper to hide behind any more, so the block
    /// is the only path by which `visit_global` can reach it.
    #[test]
    fn attribute_files_on_the_section_is_collected() {
        let v = yaml("attribute_files:\n  - attrs.yaml\n");
        let block = apl_subblock(&v).expect("attribute_files recognized");
        assert_eq!(
            block
                .get("attribute_files")
                .and_then(|f| f.as_sequence())
                .map(Vec::len),
            Some(1),
            "the attribute_files list is preserved intact",
        );
    }

    /// The wiring keys reach `visit_global` through the block but must never
    /// reach the policy compiler.
    #[test]
    fn the_wiring_keys_are_stripped_before_compilation() {
        use super::strip_wiring_keys;
        let block = yaml(
            "authorization:\n  pre_invocation:\n    - \"deny\"\npdp:\n  - kind: cel\nsession_store:\n  kind: valkey\nattribute_files:\n  - attrs.yaml\n",
        );
        let stripped = strip_wiring_keys(&block);
        for key in ["pdp", "session_store", "attribute_files"] {
            assert!(
                stripped.get(key).is_none(),
                "`{key}` must not reach the policy compiler"
            );
        }
        assert!(
            stripped.get("authorization").is_some(),
            "the policy terms survive the strip"
        );
    }

    #[test]
    fn flat_plugins_map_included_but_list_excluded() {
        // Map shape is the apl-override form → kept.
        let m = yaml("plugins:\n  audit:\n    on_error: ignore\n");
        let block = apl_subblock(&m).expect("plugins map is an apl term");
        assert!(block.get("plugins").is_some(), "plugins map is kept");

        // List shape is structural plugin-refs → not an apl block; with no
        // other APL keys present, the section contributes nothing.
        let l = yaml("plugins:\n  - audit\n");
        assert!(
            apl_subblock(&l).is_none(),
            "structural plugins list must not be treated as an apl block",
        );
    }

    #[test]
    fn section_without_apl_terms_is_none() {
        let v = yaml("tool: get_weather\n");
        assert!(
            apl_subblock(&v).is_none(),
            "no APL terms => no contribution"
        );
    }

    /// A stale `apl:` wrapper contributes nothing: it is not a policy term, so
    /// the block is assembled from the section's own terms and the wrapper's
    /// contents are the loader's to reject.
    #[test]
    fn a_stale_apl_wrapper_is_not_a_policy_term() {
        let v = yaml("apl:\n  authorization:\n    pre_invocation:\n      - \"allow\"\n");
        assert!(
            apl_subblock(&v).is_none(),
            "`apl:` is no longer a key the block is built from"
        );
    }

    /// Assertions layers as `global` and the route would write them.
    fn credential_layers() -> Vec<super::AssertionsConfig> {
        let global = "request:\n  credential:\n    mapping:\n      - ref: { kubernetes_secret: \
                      { name: openai-provider, namespace: grid, key: token } }\n        secret: \
                      openai_default\n        clusters: [openai]\n        present: bearer\n";
        let route = "request:\n  credential: { allow: [openai_default, openai_daybreak] }\n";
        [global, route]
            .into_iter()
            .map(|text| serde_yaml::from_str(text).expect("an assertions block"))
            .collect()
    }

    fn narrowing(steps: &str) -> CompiledRoute {
        let block = yaml(&format!("authorization:\n  pre_invocation:\n{steps}"));
        super::compile_policy_block_value("test", &block).expect("compiles")
    }

    /// A literal name no `allow:` lists is reported; listed names and
    /// references are not.
    #[test]
    fn a_literal_credential_outside_every_allow_is_reported() {
        let layers = credential_layers();
        let refs: Vec<&super::AssertionsConfig> = layers.iter().collect();
        let route = narrowing(
            "    - restrict: { allow_credentials: [openai_default, openai_daybrake] }\n\
             \x20   - restrict: { allow_credentials: metadata.entitlement.alias }\n",
        );

        let outside = super::credentials_outside_allow(&refs, &route);

        assert_eq!(outside, ["openai_daybrake"]);
    }

    /// Nested under `when:`, a literal is still read; a route with no literal
    /// set reports nothing.
    #[test]
    fn credential_literals_are_read_through_nesting() {
        let layers = credential_layers();
        let refs: Vec<&super::AssertionsConfig> = layers.iter().collect();
        let nested = narrowing(
            "    - when: \"subject.id == 'a'\"\n      do:\n        - restrict: { \
             allow_credentials: [openai_daybreak, nope] }\n",
        );
        let plain = narrowing("    - allow\n");

        assert_eq!(super::credentials_outside_allow(&refs, &nested), ["nope"]);
        assert!(super::credentials_outside_allow(&refs, &plain).is_empty());
    }

    #[test]
    fn unreferenced_plugin_override_is_detectable_and_lint_is_safe() {
        use super::{compile_policy_block_value, warn_unreferenced_plugin_overrides};
        // A route configures two plugins but its pre_invocation only activates one:
        // `used` is referenced by a `run(...)` step, `unused` is only
        // configured. The lint relies on `collect_plugin_names` seeing the
        // referenced set; verify that linkage, then that the helper runs.
        let block = yaml(
            "authorization:\n  pre_invocation:\n    - \"run(used)\"\n\
             plugins:\n  used:\n    on_error: ignore\n  unused:\n    on_error: ignore\n",
        );
        let route = compile_policy_block_value("test", &block).expect("compiles");

        let referenced = crate::dispatch_plan::collect_plugin_names(&route);
        assert!(
            referenced.contains(&"used".to_owned()),
            "pre_invocation step is referenced"
        );
        assert!(
            !referenced.contains(&"unused".to_owned()),
            "config-only override is not a reference",
        );
        assert!(
            route.plugin_overrides.contains_key("unused"),
            "override was compiled in"
        );

        // Must not panic; it warns on `unused` and stays silent on `used`.
        warn_unreferenced_plugin_overrides(&route);
    }

    /// A route naming no selector has no name to annotate under, so the visitor
    /// reports it and moves on rather than installing a handler nothing can
    /// reach. Observed through the engine generation, which only an annotation
    /// bumps.
    #[test]
    fn a_route_with_no_selector_is_skipped_rather_than_annotated() {
        let engine = Arc::new(PolicyEngine::default());
        let visitor = AplConfigVisitor::new(
            Arc::new(DispatchCache::new()),
            Arc::new(MemorySessionStore::new()),
            Arc::downgrade(&engine),
        );
        let before = engine.config_generation();

        visitor
            .visit_route(
                &engine,
                &yaml("authorization:\n  pre_invocation:\n    - \"deny\"\n"),
                &RouteEntry::default(),
            )
            .expect("a selector-less route is skipped, not a load failure");

        assert_eq!(
            engine.config_generation(),
            before,
            "nothing may be annotated for a route with no name"
        );
    }

    // -- Dispatch end to end --
    //
    // A compiled policy body reaches a request through the annotation the
    // visitor installed, so these drive a real engine rather than inspecting
    // the visitor's own state. Every fixture sets
    // `engine_settings.dispatch: policy` explicitly, which the `http:`
    // selector requires and which is also the default.

    /// A plugin that denies whatever reaches it, so a structural chain that
    /// runs when it should not is visible as a denial with this code.
    const CHAIN_VIOLATION: &str = "test.structural.chain.fired";

    struct ChainDeny {
        cfg: PluginConfig,
    }

    #[async_trait::async_trait]
    impl praxis_policy_core::plugin::Plugin for ChainDeny {
        fn config(&self) -> &PluginConfig {
            &self.cfg
        }
    }

    impl HookHandler<HttpHook> for ChainDeny {
        async fn handle(
            &self,
            _payload: &HttpPayload,
            _extensions: &praxis_policy_core::extensions::Extensions,
            _ctx: &mut praxis_policy_core::context::PluginContext,
        ) -> PluginResult<HttpPayload> {
            PluginResult::deny(PluginViolation::new(
                CHAIN_VIOLATION,
                "the route's plugin chain ran",
            ))
        }
    }

    struct ChainDenyFactory;

    impl PluginFactory for ChainDenyFactory {
        fn create(
            &self,
            config: &PluginConfig,
        ) -> Result<PluginInstance, Box<praxis_policy_core::error::PluginError>> {
            let plugin = Arc::new(ChainDeny {
                cfg: config.clone(),
            });
            let handler: Arc<dyn praxis_policy_core::registry::AnyHookHandler> =
                Arc::new(TypedHandlerAdapter::<HttpHook, _>::new(Arc::clone(&plugin)));
            Ok(PluginInstance {
                plugin,
                handlers: vec![(HOOK_HTTP_REQUEST, handler)],
            })
        }
    }

    /// An initialized engine with the APL visitor walked over `yaml`.
    async fn engine_with(yaml: &str) -> Arc<PolicyEngine> {
        let mgr = Arc::new(PolicyEngine::default());
        mgr.register_factory("test/chain-deny", Box::new(ChainDenyFactory));
        crate::register_apl(&mgr, crate::AplOptions::in_process());
        mgr.load_config_yaml(yaml).expect("the fixture must load");
        mgr.initialize().await.expect("initialize");
        mgr
    }

    fn payload() -> MessagePayload {
        MessagePayload {
            message: Message::text(Role::User, "hi"),
        }
    }

    /// A generic HTTP request as a host presents one: the reserved entity
    /// coordinates plus the request line on its own slot.
    fn http_request(method: &str, path: Option<&str>) -> Extensions {
        Extensions {
            meta: Some(Arc::new(MetaExtension {
                entity_type: Some(ENTITY_HTTP.to_owned()),
                entity_name: Some(ENTITY_NAME_GLOBAL.to_owned()),
                ..Default::default()
            })),
            http: Some(Arc::new(HttpExtension {
                method: Some(method.to_owned()),
                path: path.map(str::to_owned),
                ..Default::default()
            })),
            ..Default::default()
        }
    }

    fn tool_request(name: &str) -> Extensions {
        Extensions {
            meta: Some(Arc::new(MetaExtension {
                entity_type: Some(ENTITY_TOOL.to_owned()),
                entity_name: Some(name.to_owned()),
                ..Default::default()
            })),
            ..Default::default()
        }
    }

    /// Two `http:` routes, one carrying a body and one carrying nothing.
    const HTTP_ROUTE_BODIES: &str = r#"
engine_settings:
  dispatch: policy
routes:
  - http:
      path_prefix: /v1/files
    authorization:
      pre_invocation:
        - "http.method == 'DELETE': deny"
  - http: /healthz
"#;

    #[tokio::test]
    async fn secret_reload_preserves_apl_policy_and_inherited_assertions() {
        use praxis_policy_core::config::PolicyConfig;
        use praxis_policy_core::secrets::SecretProviderRegistry;

        let dir = std::env::temp_dir().join(format!(
            "ppe-policy-secret-reload-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("first.key"), "first-secret").unwrap();
        std::fs::write(dir.join("second.key"), "second-secret").unwrap();
        let yaml = format!(
            r#"
engine_settings:
  dispatch: policy
secrets:
  providers:
    local: {{ kind: file, base_dir: {} }}
  values:
    key: {{ provider: local, ref: first.key }}
global:
  assertions:
    request:
      headers:
        - name: X-API-Key
          from: secret.key
routes:
  - http: /protected
    authorization:
      pre_invocation:
        - "http.method == 'DELETE': deny"
"#,
            dir.display()
        );
        let engine = Arc::new(PolicyEngine::default());
        assert!(engine.set_secret_providers(SecretProviderRegistry::with_builtin_backends()));
        crate::register_apl(&engine, crate::AplOptions::in_process());
        engine.load_config_yaml(&yaml).unwrap();
        engine.initialize().await.unwrap();
        for method in ["GET", "DELETE"] {
            let (result, _) = engine
                .invoke_named::<HttpHook>(
                    HOOK_HTTP_REQUEST,
                    HttpPayload,
                    http_request(method, Some("/protected")),
                    None,
                )
                .await;
            assert_eq!(
                result.continue_processing,
                method == "GET",
                "the original APL body decides {method}"
            );
            if method == "GET" {
                let headers = &result
                    .modified_extensions
                    .as_ref()
                    .unwrap()
                    .http
                    .as_ref()
                    .unwrap()
                    .request_headers;
                assert_eq!(
                    headers.get("X-API-Key").map(String::as_str),
                    Some("first-secret")
                );
            }
        }
        let replacement: PolicyConfig =
            serde_yaml::from_str(&yaml.replace("ref: first.key", "ref: second.key")).unwrap();
        engine
            .reload_secrets(replacement.secrets.clone())
            .await
            .unwrap();
        for method in ["GET", "DELETE"] {
            let (result, _) = engine
                .invoke_named::<HttpHook>(
                    HOOK_HTTP_REQUEST,
                    HttpPayload,
                    http_request(method, Some("/protected")),
                    None,
                )
                .await;
            assert_eq!(
                result.continue_processing,
                method == "GET",
                "secret reload must preserve the compiled APL body for {method}"
            );
            if method == "GET" {
                let headers = &result
                    .modified_extensions
                    .as_ref()
                    .unwrap()
                    .http
                    .as_ref()
                    .unwrap()
                    .request_headers;
                assert_eq!(
                    headers.get("X-API-Key").map(String::as_str),
                    Some("second-secret")
                );
            }
        }
        let mut invalid = replacement.secrets;
        invalid.values.remove("key");
        let error = engine.reload_secrets(invalid).await.unwrap_err();
        assert!(
            matches!(
                *error,
                praxis_policy_core::error::PluginError::Config { .. }
            ),
            "{error}"
        );
        let (result, _) = engine
            .invoke_named::<HttpHook>(
                HOOK_HTTP_REQUEST,
                HttpPayload,
                http_request("GET", Some("/protected")),
                None,
            )
            .await;
        assert!(
            result.continue_processing,
            "failed removal retains the allow outcome"
        );
        assert_eq!(
            result
                .modified_extensions
                .as_ref()
                .unwrap()
                .http
                .as_ref()
                .unwrap()
                .request_headers
                .get("X-API-Key")
                .map(String::as_str),
            Some("second-secret")
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn an_http_prefix_route_evaluates_its_policy_body() {
        let mgr = engine_with(HTTP_ROUTE_BODIES).await;

        let (denied, _bg) = mgr
            .invoke_named::<HttpHook>(
                HOOK_HTTP_REQUEST,
                HttpPayload,
                http_request("DELETE", Some("/v1/files/q3.pdf")),
                None,
            )
            .await;
        assert!(
            !denied.continue_processing,
            "the route's body must evaluate for a path its prefix matches"
        );

        let (allowed, _bg) = mgr
            .invoke_named::<HttpHook>(
                HOOK_HTTP_REQUEST,
                HttpPayload,
                http_request("GET", Some("/v1/files/q3.pdf")),
                None,
            )
            .await;
        assert!(
            allowed.continue_processing,
            "the body allows a GET; violation = {:?}",
            allowed.violation
        );
    }

    #[tokio::test]
    async fn an_exact_http_route_with_no_body_inherits_nothing() {
        let mgr = engine_with(HTTP_ROUTE_BODIES).await;

        let (result, _bg) = mgr
            .invoke_named::<HttpHook>(
                HOOK_HTTP_REQUEST,
                HttpPayload,
                http_request("DELETE", Some("/healthz")),
                None,
            )
            .await;
        assert!(
            result.continue_processing,
            "the exact route resolved and carries nothing, so the sibling \
             route's body must not reach it; violation = {:?}",
            result.violation
        );
    }

    /// A declared plugin no route names. Under policy dispatch this no longer
    /// loads at all, which is a stronger guarantee than the request-time one it
    /// used to carry: nothing has to run for the gap to be reported.
    const HTTP_ROUTE_WITHOUT_A_STEP: &str = "
engine_settings:
  dispatch: policy
plugins:
  - name: chain-deny
    kind: test/chain-deny
    hooks: [http.request]
    mode: sequential
routes:
  - http:
      path_prefix: /v1/files
";

    /// The same plugin, invoked by the route's own policy body.
    const HTTP_ROUTE_WITH_A_RUN_STEP: &str = r#"
engine_settings:
  dispatch: policy
plugins:
  - name: chain-deny
    kind: test/chain-deny
    hooks: [http.request]
    mode: sequential
routes:
  - http:
      path_prefix: /v1/files
    authorization:
      pre_invocation:
        - "run(chain-deny)"
"#;

    /// A declared plugin runs because a policy step names it, and a config where
    /// nothing names it does not load.
    ///
    /// The unreached half used to be asserted at request time, by observing that
    /// a deny-always plugin let the request through. It is a load error now, so
    /// the assertion moved to the load: an operator finds the gap without
    /// serving a request against it first.
    #[tokio::test]
    async fn a_route_reaches_a_plugin_only_through_a_run_step() {
        let mgr = Arc::new(PolicyEngine::default());
        mgr.register_factory("test/chain-deny", Box::new(ChainDenyFactory));
        crate::register_apl(&mgr, crate::AplOptions::in_process());
        let message = mgr
            .load_config_yaml(HTTP_ROUTE_WITHOUT_A_STEP)
            .expect_err("no step names the plugin, so the config cannot dispatch it")
            .to_string();
        assert!(
            message.contains("chain-deny"),
            "the load error must name the plugin nothing reaches: {message}"
        );

        let with = engine_with(HTTP_ROUTE_WITH_A_RUN_STEP).await;
        let (denied, _bg) = with
            .invoke_named::<HttpHook>(
                HOOK_HTTP_REQUEST,
                HttpPayload,
                http_request("GET", Some("/v1/files/q3.pdf")),
                None,
            )
            .await;
        let violation = denied.violation.expect("the step's plugin denies");
        assert_eq!(
            violation.code, CHAIN_VIOLATION,
            "a `run(name)` step is what activates a plugin in policy mode"
        );
    }

    /// A glob route's annotation is keyed by its pattern, not the request name.
    const GLOB_TOOL_ROUTE: &str = r#"
engine_settings:
  dispatch: policy
routes:
  - tool: "hr-*"
    authorization:
      pre_invocation:
        - "deny"
"#;

    #[tokio::test]
    async fn a_glob_tool_route_evaluates_its_policy_body() {
        let mgr = engine_with(GLOB_TOOL_ROUTE).await;

        let (denied, _bg) = mgr
            .invoke_named::<CmfHook>(
                HOOK_CMF_TOOL_PRE_INVOKE,
                payload(),
                tool_request("hr-lookup"),
                None,
            )
            .await;
        assert!(
            !denied.continue_processing,
            "the route denies and the name the glob covers is governed by it"
        );

        // A name outside the pattern reaches no route body.
        let (allowed, _bg) = mgr
            .invoke_named::<CmfHook>(
                HOOK_CMF_TOOL_PRE_INVOKE,
                payload(),
                tool_request("finance-close"),
                None,
            )
            .await;
        assert!(
            allowed.continue_processing,
            "a name outside the pattern reaches no body; violation = {:?}",
            allowed.violation
        );
    }

    /// A list selector contributes one name per element.
    const LIST_TOOL_ROUTE: &str = r#"
engine_settings:
  dispatch: policy
routes:
  - tool: [alpha, beta]
    authorization:
      pre_invocation:
        - "deny"
"#;

    #[tokio::test]
    async fn a_list_tool_route_dispatches_for_every_element() {
        let mgr = engine_with(LIST_TOOL_ROUTE).await;

        for name in ["alpha", "beta"] {
            let (denied, _bg) = mgr
                .invoke_named::<CmfHook>(
                    HOOK_CMF_TOOL_PRE_INVOKE,
                    payload(),
                    tool_request(name),
                    None,
                )
                .await;
            assert!(
                !denied.continue_processing,
                "{name} is one of the names the list contributes"
            );
        }

        let (allowed, _bg) = mgr
            .invoke_named::<CmfHook>(
                HOOK_CMF_TOOL_PRE_INVOKE,
                payload(),
                tool_request("gamma"),
                None,
            )
            .await;
        assert!(
            allowed.continue_processing,
            "a name the list does not contain reaches no handler; violation = {:?}",
            allowed.violation
        );
    }

    /// Whether a tool pre hook allows `name` in `scope`.
    async fn scoped_tool_allows(mgr: &Arc<PolicyEngine>, name: &str, scope: &str) -> bool {
        let ext = Extensions {
            meta: Some(Arc::new(MetaExtension {
                entity_type: Some(ENTITY_TOOL.to_owned()),
                entity_name: Some(name.to_owned()),
                scope: Some(scope.to_owned()),
                ..Default::default()
            })),
            ..Default::default()
        };
        let (result, _bg) = mgr
            .invoke_named::<CmfHook>(HOOK_CMF_TOOL_PRE_INVOKE, payload(), ext, None)
            .await;
        result.continue_processing
    }

    /// An unscoped exact name outranks a scoped list in `resolve_route`, so
    /// authorization runs the exact route's body too, in either order.
    #[tokio::test]
    async fn a_scoped_list_route_does_not_outrank_an_unscoped_exact_route() {
        let exact = "  - tool: delete_records\n    authorization:\n      \
                     pre_invocation: [\"deny\"]\n";
        let list = "  - tool: [delete_records, list_records]\n    meta:\n      \
                    scope: tenant-a\n    authorization:\n      pre_invocation: [\"allow\"]\n";
        for routes in [[exact, list], [list, exact]] {
            let yaml = format!(
                "engine_settings:\n  dispatch: policy\nroutes:\n{}{}",
                routes[0], routes[1]
            );
            let parsed = praxis_policy_core::config::parse_config(&yaml).expect("parse");
            let matched = praxis_policy_core::config::resolve_route(
                &parsed,
                praxis_policy_core::config::RouteQuery::named(ENTITY_TOOL, "delete_records")
                    .with_scope(Some("tenant-a")),
            )
            .expect("a route matches");
            assert!(
                matched
                    .route
                    .meta
                    .as_ref()
                    .and_then(|m| m.scope.as_deref())
                    .is_none(),
                "the route matcher picks the unscoped exact route"
            );

            let mgr = engine_with(&yaml).await;
            assert!(
                !scoped_tool_allows(&mgr, "delete_records", "tenant-a").await,
                "the exact route won, so its deny runs"
            );
            assert!(
                scoped_tool_allows(&mgr, "list_records", "tenant-a").await,
                "only the scoped list names list_records"
            );
        }
    }

    /// A scoped exact route wins its scope even when it declares nothing for
    /// the hook: the unscoped route for the same name does not run in its place.
    #[tokio::test]
    async fn a_scoped_exact_route_replaces_the_unscoped_one_in_its_scope() {
        let mgr = engine_with(
            r#"
engine_settings:
  dispatch: policy
routes:
  - tool: export
    authorization:
      pre_invocation: ["deny"]
  - tool: export
    meta:
      scope: tenant-a
    authorization:
      post_invocation: ["allow"]
"#,
        )
        .await;
        assert!(scoped_tool_allows(&mgr, "export", "tenant-a").await);
        assert!(!scoped_tool_allows(&mgr, "export", "tenant-b").await);
    }

    /// One `http:` route declaring both halves.
    const HTTP_ROUTE_BOTH_HALVES: &str = r#"
engine_settings:
  dispatch: policy
routes:
  - http:
      path_prefix: /v1/files
    authorization:
      pre_invocation:
        - "http.method == 'DELETE': deny"
      post_invocation:
        - "http.method == 'TRACE': deny"
"#;

    #[tokio::test]
    async fn both_http_halves_resolve_the_same_route() {
        let mgr = engine_with(HTTP_ROUTE_BOTH_HALVES).await;
        assert!(
            mgr.has_hooks_for(HOOK_HTTP_REQUEST) && mgr.has_hooks_for(HOOK_HTTP_RESPONSE),
            "a route declaring both halves installs both"
        );

        let (denied_in, _bg) = mgr
            .invoke_named::<HttpHook>(
                HOOK_HTTP_REQUEST,
                HttpPayload,
                http_request("DELETE", Some("/v1/files/q3.pdf")),
                None,
            )
            .await;
        assert!(!denied_in.continue_processing, "the request half enforces");

        let (denied_out, _bg) = mgr
            .invoke_named::<HttpHook>(
                HOOK_HTTP_RESPONSE,
                HttpPayload,
                http_request("TRACE", Some("/v1/files/q3.pdf")),
                None,
            )
            .await;
        assert!(
            !denied_out.continue_processing,
            "the response half resolves the same route given the request line"
        );
    }

    #[tokio::test]
    async fn a_response_invocation_without_the_request_line_behaves_as_before() {
        let mgr = engine_with(HTTP_ROUTE_BOTH_HALVES).await;

        let (result, _bg) = mgr
            .invoke_named::<HttpHook>(
                HOOK_HTTP_RESPONSE,
                HttpPayload,
                http_request("TRACE", None),
                None,
            )
            .await;
        assert!(
            result.continue_processing,
            "with no request line nothing resolves and the global policy \
             governs, which is what a host that never set it gets today; \
             violation = {:?}",
            result.violation
        );
    }

    /// A global HTTP policy alongside an explicit catch-all route. The two
    /// occupy different annotation keys, and each rule below belongs to only
    /// one of them.
    const GLOBAL_PLUS_CATCHALL_ROUTE: &str = r#"
engine_settings:
  dispatch: policy
global:
  authorization:
    pre_invocation:
      - "http.method == 'PATCH': deny"
routes:
  - http:
      path_prefix: /
    authorization:
      pre_invocation:
        - "http.method == 'DELETE': deny"
"#;

    #[tokio::test]
    async fn an_explicit_catchall_route_and_the_global_policy_both_survive() {
        let mgr = engine_with(GLOBAL_PLUS_CATCHALL_ROUTE).await;

        let (denied, _bg) = mgr
            .invoke_named::<HttpHook>(
                HOOK_HTTP_REQUEST,
                HttpPayload,
                http_request("DELETE", Some("/anything/at/all")),
                None,
            )
            .await;
        assert!(
            !denied.continue_processing,
            "the route governs every path it resolves"
        );

        // Nothing resolves without a request line, which is where the
        // implicit install under the reserved name applies. Its own rule
        // still fires there, so the route did not replace its handler.
        let (denied_global, _bg) = mgr
            .invoke_named::<HttpHook>(
                HOOK_HTTP_REQUEST,
                HttpPayload,
                http_request("PATCH", None),
                None,
            )
            .await;
        assert!(
            !denied_global.continue_processing,
            "the implicit catch-all still governs what resolves nothing"
        );

        let (allowed, _bg) = mgr
            .invoke_named::<HttpHook>(
                HOOK_HTTP_REQUEST,
                HttpPayload,
                http_request("DELETE", None),
                None,
            )
            .await;
        assert!(
            allowed.continue_processing,
            "the route's rule is the route's alone; violation = {:?}",
            allowed.violation
        );
    }

    struct LabeledPdp {
        dialect: PdpDialect,
        label: String,
    }

    #[async_trait::async_trait]
    impl PdpResolver for LabeledPdp {
        fn dialect(&self) -> PdpDialect {
            self.dialect.clone()
        }

        async fn evaluate(
            &self,
            _call: &PdpCall,
            _bag: &AttributeBag,
        ) -> Result<PdpDecision, PdpError> {
            Ok(PdpDecision {
                cacheable: true,
                decision: Decision::Deny {
                    reason: Some(self.label.clone()),
                    rule_source: "test".to_owned(),
                },
                diagnostics: Vec::new(),
            })
        }
    }

    struct LabeledFactory {
        kind: &'static str,
        dialect: PdpDialect,
    }

    impl PdpFactory for LabeledFactory {
        fn kind(&self) -> &str {
            self.kind
        }

        fn build(
            &self,
            config: &serde_yaml::Value,
            _services: &PdpHostServices,
        ) -> Result<Arc<dyn PdpResolver>, Box<dyn std::error::Error + Send + Sync>> {
            let label = config
                .get("label")
                .and_then(serde_yaml::Value::as_str)
                .ok_or("labeled factory requires `label`")?
                .to_owned();
            Ok(Arc::new(LabeledPdp {
                dialect: self.dialect.clone(),
                label,
            }))
        }
    }

    struct HttpNeedingFactory;

    impl PdpFactory for HttpNeedingFactory {
        fn kind(&self) -> &str {
            "needs-http"
        }

        fn build(
            &self,
            _config: &serde_yaml::Value,
            services: &PdpHostServices,
        ) -> Result<Arc<dyn PdpResolver>, Box<dyn std::error::Error + Send + Sync>> {
            services
                .http
                .as_ref()
                .ok_or("no HTTP transport installed")?;
            Ok(Arc::new(LabeledPdp {
                dialect: PdpDialect::Custom("needs-http".to_owned()),
                label: "has-http".to_owned(),
            }))
        }
    }

    /// An engine with the APL visitor registered, for loading documents that
    /// declare `global.pdp`.
    fn engine_with_apl() -> Arc<PolicyEngine> {
        let engine = Arc::new(PolicyEngine::default());
        crate::register_apl(&engine, crate::AplOptions::in_process());
        engine
    }

    async fn resolver_label(
        engine: &PolicyEngine,
        dialect: PdpDialect,
    ) -> Result<String, PdpError> {
        let decision = engine
            .pdp_router()
            .evaluate(
                &PdpCall {
                    dialect,
                    args: serde_yaml::Value::Null,
                },
                &AttributeBag::default(),
            )
            .await?
            .decision;
        match decision {
            Decision::Deny { reason, .. } => Ok(reason.expect("label")),
            Decision::Allow => panic!("labeled resolvers deny"),
        }
    }

    #[tokio::test]
    async fn pdp_factory_receives_the_engine_http_transport() {
        let engine = engine_with_apl();
        engine.register_pdp_factory(Arc::new(HttpNeedingFactory));
        let config = "global:\n  pdp:\n    - kind: needs-http\n";

        let without = engine
            .load_config_yaml(config)
            .expect_err("a factory needing HTTP must fail the load without a transport");
        assert!(
            without.to_string().contains("no HTTP transport installed"),
            "the factory's own error must reach the operator: {without}"
        );

        engine.set_http_transport(Arc::new(
            praxis_policy_core::http_testing::FakeTransport::new(),
        ));
        engine
            .load_config_yaml(config)
            .expect("the installed transport must reach the factory");
        assert_eq!(
            resolver_label(&engine, PdpDialect::Custom("needs-http".to_owned()))
                .await
                .unwrap(),
            "has-http",
            "the resolver the factory built must be installed"
        );
    }

    /// Code-supplied resolvers stay across reloads. Config-owned ones are
    /// rebuilt as a set: a duplicate keeps the first entry, a removed dialect
    /// is gone, and a document without `global.pdp` clears the config layer.
    #[tokio::test]
    async fn config_pdps_reload_without_replacing_a_code_supplied_resolver() {
        let engine = engine_with_apl();
        engine.register_pdp_factory(Arc::new(LabeledFactory {
            kind: "marked",
            dialect: PdpDialect::Cedar,
        }));
        engine.register_pdp_factory(Arc::new(LabeledFactory {
            kind: "other",
            dialect: PdpDialect::Opa,
        }));
        engine.register_pdp_resolver(Arc::new(LabeledPdp {
            dialect: PdpDialect::Cedar,
            label: "from-code".to_owned(),
        }));

        engine
            .load_config_yaml(
                "global:\n  pdp:\n    - kind: marked\n      label: from-config\n    - kind: other\n      label: opa-a\n    - kind: other\n      label: opa-b\n",
            )
            .expect("first load");
        assert_eq!(
            resolver_label(&engine, PdpDialect::Cedar).await.unwrap(),
            "from-code"
        );
        assert_eq!(
            resolver_label(&engine, PdpDialect::Opa).await.unwrap(),
            "opa-a",
            "duplicate config entries keep the first"
        );

        engine
            .load_config_yaml("global:\n  pdp:\n    - kind: other\n      label: opa-c\n")
            .expect("reload");
        assert_eq!(
            resolver_label(&engine, PdpDialect::Cedar).await.unwrap(),
            "from-code",
            "reload must not replace the code-supplied resolver"
        );
        assert_eq!(
            resolver_label(&engine, PdpDialect::Opa).await.unwrap(),
            "opa-c"
        );

        engine
            .load_config_yaml("global:\n  attribute_files: []\n")
            .expect("a document with no pdp key clears config resolvers");
        assert_eq!(
            resolver_label(&engine, PdpDialect::Cedar).await.unwrap(),
            "from-code"
        );
        let missing = resolver_label(&engine, PdpDialect::Opa)
            .await
            .expect_err("opa was removed with the pdp key");
        assert!(matches!(missing, PdpError::NoResolver(_)));

        engine
            .load_config_yaml("global:\n  pdp:\n    - kind: other\n      label: opa-d\n")
            .expect("config layer can be installed again");
        assert_eq!(
            resolver_label(&engine, PdpDialect::Opa).await.unwrap(),
            "opa-d"
        );

        engine
            .load_config_yaml("routes: []\n")
            .expect("no global block");
        let missing = resolver_label(&engine, PdpDialect::Opa)
            .await
            .expect_err("a document without global.pdp drops config resolvers");
        assert!(matches!(missing, PdpError::NoResolver(_)));
        assert_eq!(
            resolver_label(&engine, PdpDialect::Cedar).await.unwrap(),
            "from-code"
        );
    }

    /// A `global.pdp` entry that fails to build fails the load before
    /// anything is committed, so the running config and its decision points
    /// stay as they were.
    #[tokio::test]
    async fn a_pdp_entry_that_fails_to_build_leaves_the_running_config_live() {
        let engine = engine_with_apl();
        engine.register_pdp_factory(Arc::new(LabeledFactory {
            kind: "other",
            dialect: PdpDialect::Opa,
        }));
        engine
            .load_config_yaml(
                "global:\n  pdp:\n    - kind: other\n      label: running\n  \
                 authorization:\n    pre_invocation:\n      - \"require(role.first)\"\n",
            )
            .expect("first load");
        let generation = engine.config_generation();

        let refused = engine
            .load_config_yaml(
                "global:\n  pdp:\n    - kind: other\n  authorization:\n    pre_invocation:\n      \
                 - \"require(role.second)\"\n",
            )
            .expect_err("an entry its factory refuses must fail the load");
        assert!(
            refused
                .to_string()
                .contains("labeled factory requires `label`"),
            "{refused}"
        );
        assert_eq!(
            engine.config_generation(),
            generation,
            "nothing may be committed when a decision point fails to build"
        );
        assert_eq!(
            resolver_label(&engine, PdpDialect::Opa).await.unwrap(),
            "running",
            "the running config's decision points stay in place"
        );
    }

    #[test]
    fn a_new_load_clears_every_compiled_hierarchy_layer() {
        let engine = Arc::new(PolicyEngine::default());
        let visitor = AplConfigVisitor::new(
            Arc::new(DispatchCache::new()),
            Arc::new(MemorySessionStore::new()),
            Arc::downgrade(&engine),
        );
        {
            let mut state = visitor
                .state
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            state.global_layer = Some(CompiledRoute::new("global"));
            state
                .default_layers
                .insert("tool".to_owned(), CompiledRoute::new("default:tool"));
            state
                .tag_layers
                .insert("sensitive".to_owned(), CompiledRoute::new("tag:sensitive"));
        }

        visitor
            .visit_plugins(&engine, &[])
            .expect("a reload with no plugins starts cleanly");

        let state = visitor
            .state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        assert!(
            state.global_layer.is_none(),
            "the old global layer is stale"
        );
        assert!(
            state.default_layers.is_empty(),
            "old entity defaults must not survive reload"
        );
        assert!(
            state.tag_layers.is_empty(),
            "old policy bundles must not survive reload"
        );
    }

    #[derive(Default)]
    struct SecretHeaderPdp {
        calls: std::sync::atomic::AtomicUsize,
    }

    #[async_trait::async_trait]
    impl PdpResolver for SecretHeaderPdp {
        fn dialect(&self) -> PdpDialect {
            PdpDialect::Cel
        }

        async fn evaluate(
            &self,
            _call: &PdpCall,
            bag: &AttributeBag,
        ) -> Result<PdpDecision, PdpError> {
            assert_eq!(
                bag.get_string("http.request_headers.x-api-key"),
                Some("<redacted secret.key>")
            );
            assert_eq!(
                bag.get_string("http.request_headers.x-client"),
                Some("visible")
            );
            self.calls
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            Ok(PdpDecision {
                cacheable: true,
                decision: Decision::Allow,
                diagnostics: Vec::new(),
            })
        }
    }

    #[tokio::test]
    async fn response_pdp_cannot_read_an_asserted_secret() {
        use praxis_policy_core::secrets::SecretProviderRegistry;
        let file = std::env::temp_dir().join(format!(
            "ppe-apl-secret-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::write(&file, "test-credential").unwrap();
        let mgr = Arc::new(PolicyEngine::default());
        mgr.set_secret_providers(SecretProviderRegistry::with_builtin_backends());
        let pdp = Arc::new(SecretHeaderPdp::default());
        let mut options = crate::AplOptions::in_process();
        options.pdps.push(pdp.clone());
        crate::register_apl(&mgr, options);
        mgr.load_config_yaml(&format!(
            "
engine_settings:
  dispatch: policy
secrets:
  providers:
    local: {{ kind: file }}
  values:
    key: {{ provider: local, ref: {} }}
routes:
  - http: /tool
    assertions:
      request:
        headers:
          - name: X-API-Key
            from: secret.key
    authorization:
      post_invocation:
        - cel: {{ expr: 'true' }}
",
            file.display()
        ))
        .unwrap();
        mgr.initialize().await.unwrap();
        std::fs::remove_file(file).unwrap();
        let mut ext = http_request("POST", Some("/tool"));
        Arc::make_mut(ext.http.as_mut().unwrap()).set_request_header("x-client", "visible");
        let (request, _) = mgr
            .invoke_named::<HttpHook>(HOOK_HTTP_REQUEST, HttpPayload, ext, None)
            .await;
        assert!(request.continue_processing);
        let (response, _) = mgr
            .invoke_named::<HttpHook>(
                HOOK_HTTP_RESPONSE,
                HttpPayload,
                request.modified_extensions.unwrap(),
                None,
            )
            .await;
        assert!(response.continue_processing, "{:?}", response.violation);
        assert_eq!(pdp.calls.load(std::sync::atomic::Ordering::Relaxed), 1);
        assert_eq!(
            response
                .modified_extensions
                .unwrap()
                .http
                .unwrap()
                .get_request_header("x-api-key"),
            Some("test-credential")
        );
    }

    /// A CEL stand-in whose load-time check rejects any `forbidden` key.
    struct StrictPdp;

    #[async_trait::async_trait]
    impl PdpResolver for StrictPdp {
        fn dialect(&self) -> PdpDialect {
            PdpDialect::Cel
        }

        async fn evaluate(
            &self,
            _call: &PdpCall,
            _bag: &AttributeBag,
        ) -> Result<PdpDecision, PdpError> {
            Ok(PdpDecision {
                cacheable: true,
                decision: Decision::Allow,
                diagnostics: Vec::new(),
            })
        }

        fn validate_call(&self, call: &PdpCall) -> Result<(), String> {
            if call.args.get("forbidden").is_some() {
                Err("`forbidden` is not allowed".to_owned())
            } else {
                Ok(())
            }
        }
    }

    fn load_with_strict_pdp(yaml: &str) -> Result<(), String> {
        let mgr = Arc::new(PolicyEngine::default());
        let mut options = crate::AplOptions::in_process();
        options.pdps.push(Arc::new(StrictPdp));
        crate::register_apl(&mgr, options);
        mgr.load_config_yaml(yaml).map_err(|e| e.to_string())
    }

    fn route_with_steps(steps: &str) -> String {
        format!(
            "engine_settings:\n  dispatch: policy\nroutes:\n  - tool: t\n    authorization:\n      \
             pre_invocation:\n{steps}"
        )
    }

    #[test]
    fn a_valid_pdp_step_loads() {
        let yaml = route_with_steps("        - cel: { expr: 'true' }\n");
        assert_eq!(load_with_strict_pdp(&yaml), Ok(()));
    }

    #[test]
    fn a_rejected_pdp_step_fails_load_in_a_reaction_too() {
        let cases = [
            "        - cel: { expr: 'true', forbidden: 1 }\n",
            "        - cel:\n            expr: 'true'\n            on_allow:\n              \
             - cel: { expr: 'true', forbidden: 1 }\n",
            "        - cel:\n            expr: 'true'\n            on_deny:\n              \
             - cel: { expr: 'true', forbidden: 1 }\n",
        ];
        for steps in cases {
            let err = load_with_strict_pdp(&route_with_steps(steps))
                .expect_err("a rejected step must fail load");
            assert!(err.contains("routes.tool:t"), "{err}");
            assert!(err.contains("pre_invocation"), "{err}");
            assert!(err.contains("`forbidden` is not allowed"), "{err}");
        }
    }

    #[test]
    fn a_rejected_pdp_step_fails_load_in_every_layer() {
        let step = "      - cel: { expr: 'true', forbidden: 1 }\n";
        let global = format!(
            "engine_settings:\n  dispatch: policy\nglobal:\n  authorization:\n    \
             pre_invocation:\n  {step}"
        );
        let err = load_with_strict_pdp(&global).expect_err("global");
        assert!(err.contains("global: pre_invocation"), "{err}");

        let group = format!(
            "engine_settings:\n  dispatch: policy\ngroups:\n  g:\n    authorization:\n      \
             post_invocation:\n  {step}"
        );
        let err = load_with_strict_pdp(&group).expect_err("group");
        assert!(err.contains("groups.g: post_invocation"), "{err}");
    }

    fn named_request(entity_type: &str, name: &str) -> Extensions {
        Extensions {
            meta: Some(Arc::new(MetaExtension {
                entity_type: Some(entity_type.to_owned()),
                entity_name: Some(name.to_owned()),
                ..Default::default()
            })),
            ..Default::default()
        }
    }

    /// Whether the pre hook of `entity_type` allows a call to `name`.
    async fn pre_allows(mgr: &Arc<PolicyEngine>, entity_type: &str, name: &str) -> bool {
        let (hook, _) = super::hook_pair_for_entity(entity_type).expect("an entity family");
        let (result, _bg) = mgr
            .invoke_named::<CmfHook>(hook, payload(), named_request(entity_type, name), None)
            .await;
        result.continue_processing
    }

    const NAMED_ENTITIES: [&str; 4] = [
        ENTITY_TOOL,
        super::ENTITY_PROMPT,
        super::ENTITY_RESOURCE,
        super::ENTITY_LLM,
    ];

    /// `global` governs every request, so a name no route matches gets it too,
    /// whether or not its entity type has routes.
    #[tokio::test]
    async fn an_unrouted_entity_call_runs_the_global_policy() {
        for routes in ["", "routes:\n  - tool: known\n  - prompt: known\n"] {
            let mgr = engine_with(&format!(
                "engine_settings:\n  dispatch: policy\nglobal:\n  authorization:\n    \
                 pre_invocation:\n      - \"deny\"\n{routes}"
            ))
            .await;
            for entity_type in NAMED_ENTITIES {
                assert!(
                    !pre_allows(&mgr, entity_type, "delete_records").await,
                    "an unrouted {entity_type} must run global (routes: {routes:?})"
                );
            }
        }
    }

    /// An unrouted name stacks its own entity default and no other.
    #[tokio::test]
    async fn an_unrouted_entity_call_runs_its_own_entity_default() {
        let mgr = engine_with(
            r#"
engine_settings:
  dispatch: policy
global:
  defaults:
    tool:
      authorization:
        pre_invocation:
          - "deny"
routes:
  - prompt: known
"#,
        )
        .await;
        assert!(!pre_allows(&mgr, ENTITY_TOOL, "delete_records").await);
        assert!(pre_allows(&mgr, super::ENTITY_PROMPT, "other").await);
    }

    /// An explicit `<entity>: "*"` route outranks the implicit catch-all,
    /// which still covers the entity types the route does not name.
    #[tokio::test]
    async fn an_explicit_wildcard_route_outranks_the_entity_catchall() {
        let mgr = engine_with(
            r#"
engine_settings:
  dispatch: policy
global:
  authorization:
    pre_invocation:
      - "http.method == 'PATCH': deny"
routes:
  - tool: "*"
    authorization:
      pre_invocation:
        - "deny"
"#,
        )
        .await;
        assert!(
            !pre_allows(&mgr, ENTITY_TOOL, "anything").await,
            "the explicit route governs every tool"
        );
        assert!(
            pre_allows(&mgr, super::ENTITY_PROMPT, "anything").await,
            "global alone governs an unrouted prompt"
        );
    }

    /// The catch-all re-applies `global`, so it must not change how a host
    /// reads the dispatch shape: a global-only policy still wires no entity hook.
    #[tokio::test]
    async fn the_entity_catchall_is_not_reported_as_a_wired_hook() {
        let mgr = engine_with(
            r#"
engine_settings:
  dispatch: policy
global:
  authorization:
    pre_invocation:
      - "deny"
"#,
        )
        .await;
        assert!(mgr.has_hooks_for(HOOK_HTTP_REQUEST));
        assert!(!mgr.has_hooks_for(HOOK_CMF_TOOL_PRE_INVOKE));
        assert!(!mgr.has_hooks_for(super::HOOK_CMF_LLM_INPUT));
        assert!(!pre_allows(&mgr, ENTITY_TOOL, "anything").await);
    }

    /// Whether the post hook of `entity_type` lets the response to `name` through.
    async fn post_allows(mgr: &Arc<PolicyEngine>, entity_type: &str, name: &str) -> bool {
        let (_, hook) = super::hook_pair_for_entity(entity_type).expect("an entity family");
        let (result, _bg) = mgr
            .invoke_named::<CmfHook>(hook, payload(), named_request(entity_type, name), None)
            .await;
        result.continue_processing
    }

    /// A host that buffers a response only where a hook is wired must learn
    /// that an unrouted name's catch-all has response steps.
    #[tokio::test]
    async fn an_unrouted_entity_reports_its_catchall_response_steps() {
        let mgr = engine_with(
            r#"
engine_settings:
  dispatch: policy
global:
  defaults:
    tool:
      authorization:
        post_invocation:
          - "deny"
routes:
  - prompt: known
"#,
        )
        .await;
        assert!(
            mgr.has_hooks_for(super::HOOK_CMF_TOOL_POST_INVOKE),
            "the tool default runs nowhere else, so its hook is wired"
        );
        assert!(mgr.has_entity_catchall_for(super::HOOK_CMF_TOOL_POST_INVOKE));
        assert!(!mgr.has_entity_catchall_for(HOOK_CMF_TOOL_PRE_INVOKE));
        assert!(!mgr.has_entity_catchall_for(super::HOOK_CMF_PROMPT_POST_INVOKE));
        assert!(
            !post_allows(&mgr, ENTITY_TOOL, "delete_records").await,
            "the response of an unrouted tool runs its entity default"
        );
        assert!(post_allows(&mgr, super::ENTITY_PROMPT, "known").await);
    }

    /// An entity default runs only through its entity's hooks, so a host that
    /// dispatches from `has_hooks_for` alone must see them wired, whatever
    /// routes the other entity types have. Every hook of that entity counts,
    /// as for a `<entity>: "*"` route; another entity's `global`-only
    /// catch-all does not.
    #[tokio::test]
    async fn an_entity_default_is_reported_as_a_wired_hook() {
        let policy = "engine_settings:\n  dispatch: policy\nglobal:\n  authorization:\n    \
                      pre_invocation:\n      - \"http.method == 'PATCH': deny\"\n  defaults:\n    \
                      tool:\n      authorization:\n        pre_invocation:\n          - \"deny\"\n    \
                      llm:\n      authorization:\n        post_invocation:\n          - \"deny\"\n";
        for routes in [
            "",
            "routes:\n  - llm: known\n",
            "routes:\n  - prompt: known\n",
        ] {
            let mgr = engine_with(&format!("{policy}{routes}")).await;
            for wired in [
                HOOK_CMF_TOOL_PRE_INVOKE,
                super::HOOK_CMF_LLM_INPUT,
                super::HOOK_CMF_LLM_OUTPUT,
            ] {
                assert!(mgr.has_hooks_for(wired), "{wired} (routes: {routes:?})");
            }
            for unwired in [
                super::HOOK_CMF_TOOL_POST_INVOKE,
                super::HOOK_CMF_RESOURCE_PRE_FETCH,
            ] {
                assert!(
                    !mgr.has_hooks_for(unwired),
                    "{unwired} (routes: {routes:?})"
                );
            }
            assert!(
                !pre_allows(&mgr, ENTITY_TOOL, "unrouted").await,
                "{routes:?}"
            );
            assert!(
                !post_allows(&mgr, super::ENTITY_LLM, "unrouted").await,
                "{routes:?}"
            );
        }
    }

    /// A `global` layer that cannot apply to an entity type with no routes
    /// still loads, and a call of that type is denied rather than run with no
    /// policy. The types the layer fits keep running it.
    #[tokio::test]
    async fn an_entity_type_global_cannot_apply_to_is_refused() {
        let mgr = engine_with(
            r#"
engine_settings:
  dispatch: policy
global:
  authorization:
    post_invocation:
      - "result.ssn == 'x': deny"
routes:
  - tool: known
"#,
        )
        .await;
        assert!(
            post_allows(&mgr, ENTITY_TOOL, "unrouted").await,
            "a tool result may hold `ssn`"
        );
        for hook in [
            super::HOOK_CMF_RESOURCE_PRE_FETCH,
            super::HOOK_CMF_RESOURCE_POST_FETCH,
        ] {
            let (result, _bg) = mgr
                .invoke_named::<CmfHook>(
                    hook,
                    payload(),
                    named_request(super::ENTITY_RESOURCE, "file:///srv/readme"),
                    None,
                )
                .await;
            assert!(
                !result.continue_processing,
                "{hook}: an unrouted resource is refused"
            );
            let violation = result.violation.expect("a refusal carries a violation");
            assert_eq!(
                violation.code,
                super::VIOLATION_ENTITY_POLICY_UNAVAILABLE,
                "{hook}"
            );
            assert!(mgr.has_entity_catchall_for(hook), "{hook}");
        }
        assert!(
            !mgr.has_hooks_for(super::HOOK_CMF_RESOURCE_PRE_FETCH),
            "`global` alone still leaves the dispatch shape to the routes"
        );
    }

    /// How many response steps the handler found for `name` in `scope` runs.
    fn found_response_steps(
        mgr: &PolicyEngine,
        entity_type: &str,
        name: &str,
        scope: Option<&str>,
    ) -> Option<usize> {
        let (_, post) = super::hook_pair_for_entity(entity_type).expect("an entity family");
        let entry = mgr
            .find_entity_handler(entity_type, name, scope, post)
            .expect("the entity type is not refused")?;
        let handler = entry
            .handler
            .as_any()
            .and_then(|handler| handler.downcast_ref::<crate::AplRouteHandler>())
            .expect("the visitor installs its own handlers");
        Some(handler.compiled_route().post_invocation.len())
    }

    #[tokio::test]
    async fn a_host_finds_the_policy_a_dispatch_would_run() {
        let mgr = engine_with(
            r#"
engine_settings:
  dispatch: policy
global:
  defaults:
    llm:
      authorization:
        post_invocation: ["allow"]
groups:
  checked:
    authorization:
      post_invocation: ["allow"]
routes:
  - llm: "grouped-*"
    groups: checked
  - llm: exact
    authorization:
      post_invocation: ["allow", "allow", "allow"]
  - llm: [exact, listed]
    meta: { scope: tenant-a }
  - tool: known
"#,
        )
        .await;
        for (entity_type, name, scope, steps) in [
            (super::ENTITY_LLM, "unrouted", None, Some(1)),
            (super::ENTITY_LLM, "grouped-one", None, Some(2)),
            (super::ENTITY_LLM, "exact", None, Some(4)),
            (super::ENTITY_LLM, "exact", Some("tenant-a"), Some(4)),
            (super::ENTITY_LLM, "listed", Some("tenant-a"), Some(1)),
            (ENTITY_TOOL, "known", None, None),
            (ENTITY_TOOL, "unrouted", None, None),
        ] {
            assert_eq!(
                found_response_steps(&mgr, entity_type, name, scope),
                steps,
                "{entity_type} {name} in {scope:?}"
            );
        }
    }

    #[tokio::test]
    async fn a_host_is_told_when_a_dispatch_would_be_refused() {
        let mgr = engine_with(
            r#"
engine_settings:
  dispatch: policy
global:
  authorization:
    post_invocation: ["result.ssn == 'x': deny"]
routes:
  - tool: known
"#,
        )
        .await;
        let find = |entity_type, hook| {
            mgr.find_entity_handler(entity_type, "anything", None, hook)
                .map(|entry| entry.is_some())
        };
        assert_eq!(
            find(ENTITY_TOOL, super::HOOK_CMF_TOOL_POST_INVOKE),
            Ok(true)
        );
        assert_eq!(
            find(super::ENTITY_RESOURCE, super::HOOK_CMF_RESOURCE_POST_FETCH),
            Err(praxis_policy_core::engine::RouteResolutionError::EntityPolicyUnavailable)
        );
        assert_eq!(
            find(ENTITY_HTTP, HOOK_HTTP_RESPONSE),
            Err(praxis_policy_core::engine::RouteResolutionError::UnidentifiedRequest)
        );

        let mgr = engine_with(
            "engine_settings:\n  dispatch: policy\nroutes:\n  - resource: \"public/*\"\n",
        )
        .await;
        assert_eq!(
            mgr.find_entity_handler(
                super::ENTITY_RESOURCE,
                "public/x/../secret",
                None,
                super::HOOK_CMF_RESOURCE_POST_FETCH
            )
            .map(|entry| entry.is_some()),
            Err(praxis_policy_core::engine::RouteResolutionError::ResourceDotSegment)
        );
    }

    /// `global` response steps reach every entity family's catch-all, and an
    /// authorization-only `global` gives a host no response to judge.
    #[tokio::test]
    async fn global_response_steps_reach_every_entity_catchall() {
        let mgr = engine_with(
            "engine_settings:\n  dispatch: policy\nglobal:\n  authorization:\n    \
             post_invocation:\n      - \"deny\"\n",
        )
        .await;
        assert!(mgr.has_hooks_for(HOOK_HTTP_RESPONSE));
        for entity_type in NAMED_ENTITIES {
            let (pre, post) = super::hook_pair_for_entity(entity_type).expect("an entity family");
            assert!(!mgr.has_hooks_for(post), "{post} stays unwired");
            assert!(mgr.has_entity_catchall_for(post), "{post}");
            assert!(!mgr.has_entity_catchall_for(pre), "{pre}");
            assert!(!post_allows(&mgr, entity_type, "anything").await, "{post}");
        }

        let mgr = engine_with(
            "engine_settings:\n  dispatch: policy\nglobal:\n  authorization:\n    \
             pre_invocation:\n      - \"deny\"\n",
        )
        .await;
        for entity_type in NAMED_ENTITIES {
            let (pre, post) = super::hook_pair_for_entity(entity_type).expect("an entity family");
            assert!(mgr.has_entity_catchall_for(pre), "{pre}");
            assert!(!mgr.has_entity_catchall_for(post), "{post}");
        }
    }

    /// `*` crosses `/`, so a broad resource glob also matches a URI that
    /// climbs out of its subtree. A backend that resolves dot segments would
    /// serve the deeper file under the broader route's policy.
    #[tokio::test]
    async fn a_resource_uri_with_dot_segments_is_denied_before_a_glob_matches() {
        let mgr = engine_with(
            r#"
engine_settings:
  dispatch: policy
routes:
  - resource: "file:///srv/public/secret/*"
    authorization:
      pre_invocation:
        - "deny"
  - resource: "file:///srv/public/*"
  - resource: "*"
    authorization:
      pre_invocation:
        - "deny"
"#,
        )
        .await;
        let resource = super::ENTITY_RESOURCE;
        assert!(!pre_allows(&mgr, resource, "file:///srv/public/secret/key").await);
        assert!(!pre_allows(&mgr, resource, "file:///etc/passwd").await);
        for allowed in [
            "file:///srv/public/readme",
            "file:///srv/public/v1.2/..notes",
            "file:///srv/public/a%2Fb",
        ] {
            assert!(pre_allows(&mgr, resource, allowed).await, "{allowed}");
        }
        for uri in [
            "file:///srv/public/x/../secret/key",
            "file:///srv/public/x/%2e%2e/secret/key",
            "file:///srv/public/x/.%2E/secret/key",
            "file:///srv/public/./secret/key",
            "file:///srv/public/../../etc/passwd",
            "file:///srv/public/x/..",
            "file:///srv/public/x\\..\\secret\\key",
        ] {
            let (result, _bg) = mgr
                .invoke_named::<CmfHook>(
                    super::HOOK_CMF_RESOURCE_PRE_FETCH,
                    payload(),
                    named_request(resource, uri),
                    None,
                )
                .await;
            assert!(!result.continue_processing, "{uri} must deny");
            let violation = result.violation.expect("a denial carries a violation");
            assert_eq!(violation.code, VIOLATION_RESOURCE_DOT_SEGMENT, "{uri}");
        }
    }

    /// A route with only an `assertions:` contract leaves the hook nothing to
    /// run, so the engine returns before route filtering. The name is refused
    /// there too, or the contract would resolve from the route it climbs out of.
    #[tokio::test]
    async fn a_resource_dot_segment_is_denied_when_only_a_contract_applies() {
        let mgr = engine_with(
            r#"
engine_settings:
  dispatch: policy
routes:
  - resource: "file:///srv/public/*"
    assertions:
      request:
        headers:
          - name: x-public-reader
            from: subject.id
"#,
        )
        .await;
        let resource = super::ENTITY_RESOURCE;
        assert!(pre_allows(&mgr, resource, "file:///srv/public/readme").await);
        let (result, _bg) = mgr
            .invoke_named::<CmfHook>(
                super::HOOK_CMF_RESOURCE_PRE_FETCH,
                payload(),
                named_request(resource, "file:///srv/public/..?x"),
                None,
            )
            .await;
        assert!(!result.continue_processing, "a dot segment must deny");
        let violation = result.violation.expect("a denial carries a violation");
        assert_eq!(violation.code, VIOLATION_RESOURCE_DOT_SEGMENT);
    }

    /// Without a `resource:` route every resource name runs `global`, so a dot
    /// segment selects nothing and is not refused.
    #[tokio::test]
    async fn a_resource_dot_segment_is_not_refused_without_a_resource_route() {
        let mgr =
            engine_with("engine_settings:\n  dispatch: policy\nroutes:\n  - tool: known\n").await;
        assert!(pre_allows(&mgr, super::ENTITY_RESOURCE, "file:///srv/x/../y").await);
    }

    async fn pay_allows(mgr: &Arc<PolicyEngine>, order: &str) -> bool {
        let order: serde_json::Value = serde_json::from_str(order).expect("order JSON");
        let call = MessagePayload {
            message: Message::with_content(
                Role::User,
                vec![praxis_policy_core::cmf::ContentPart::ToolCall {
                    content: praxis_policy_core::cmf::ToolCall {
                        tool_call_id: "tc".to_owned(),
                        name: "pay".to_owned(),
                        arguments: [("order".to_owned(), order)].into_iter().collect(),
                        namespace: None,
                    },
                }],
            ),
        };
        let (result, _bg) = mgr
            .invoke_named::<CmfHook>(HOOK_CMF_TOOL_PRE_INVOKE, call, tool_request("pay"), None)
            .await;
        result.continue_processing
    }

    #[tokio::test]
    async fn a_dotted_argument_key_cannot_shadow_a_nested_argument() {
        let mgr = engine_with(
            r#"
engine_settings:
  dispatch: policy
routes:
  - tool: pay
    authorization:
      pre_invocation:
        - "args.order.payment.amount > 10000: deny"
"#,
        )
        .await;
        assert!(
            !pay_allows(&mgr, r#"{"payment":{"amount":1000000}}"#).await,
            "the nested amount alone must be denied"
        );
        for order in [
            r#"{"payment":{"amount":1000000},"payment.amount":5}"#,
            r#"{"payment.amount":5,"payment":{"amount":1000000}}"#,
        ] {
            assert!(
                !pay_allows(&mgr, order).await,
                "a colliding dotted key must not skip the deny: {order}"
            );
        }
        assert!(
            pay_allows(&mgr, r#"{"payment.amount":5}"#).await,
            "a dotted key that collides with nothing stays allowed"
        );
        assert!(
            !pay_allows(&mgr, r#"{"payment.amount":1000000}"#).await,
            "a lone dotted key is still read at its dotted path"
        );
    }

    #[tokio::test]
    async fn a_dotted_result_key_cannot_shadow_a_nested_result() {
        let mgr = engine_with(
            r#"
engine_settings:
  dispatch: policy
routes:
  - tool: lookup
    authorization:
      post_invocation:
        - "result.a.b == 'secret': deny"
"#,
        )
        .await;
        let respond = |content: &str| {
            let content: serde_json::Value = serde_json::from_str(content).expect("result JSON");
            MessagePayload {
                message: Message::with_content(
                    Role::Assistant,
                    vec![praxis_policy_core::cmf::ContentPart::ToolResult {
                        content: praxis_policy_core::cmf::ToolResult {
                            tool_call_id: "tc".to_owned(),
                            tool_name: "lookup".to_owned(),
                            content,
                            is_error: false,
                        },
                    }],
                ),
            }
        };
        let (plain, _bg) = mgr
            .invoke_named::<CmfHook>(
                super::HOOK_CMF_TOOL_POST_INVOKE,
                respond(r#"{"a":{"b":"secret"}}"#),
                tool_request("lookup"),
                None,
            )
            .await;
        assert!(
            !plain.continue_processing,
            "the nested value alone must be denied"
        );
        let (shadowed, _bg) = mgr
            .invoke_named::<CmfHook>(
                super::HOOK_CMF_TOOL_POST_INVOKE,
                respond(r#"{"a":{"b":"secret"},"a.b":"decoy"}"#),
                tool_request("lookup"),
                None,
            )
            .await;
        assert_eq!(
            shadowed.violation.map(|v| v.code),
            Some("result.ambiguous_key".to_owned()),
            "a colliding dotted result key must deny the response"
        );
    }

    #[tokio::test]
    async fn a_redacted_result_field_cannot_hide_under_a_dotted_name() {
        let mgr = engine_with(
            r#"
engine_settings:
  dispatch: policy
routes:
  - tool: lookup
    result:
      user.ssn: "redact"
"#,
        )
        .await;
        let respond = |content: &str| {
            let content: serde_json::Value = serde_json::from_str(content).expect("result JSON");
            MessagePayload {
                message: Message::with_content(
                    Role::Assistant,
                    vec![praxis_policy_core::cmf::ContentPart::ToolResult {
                        content: praxis_policy_core::cmf::ToolResult {
                            tool_call_id: "tc".to_owned(),
                            tool_name: "lookup".to_owned(),
                            content,
                            is_error: false,
                        },
                    }],
                ),
            }
        };
        let (dotted, _bg) = mgr
            .invoke_named::<CmfHook>(
                super::HOOK_CMF_TOOL_POST_INVOKE,
                respond(r#"{"user.ssn":"123-45-6789"}"#),
                tool_request("lookup"),
                None,
            )
            .await;
        assert_eq!(
            dotted.violation.map(|v| v.code),
            Some(praxis_policy_apl_core::RESULT_DOTTED_FIELD_CODE.to_owned()),
            "a dotted spelling of a redacted field must deny the response"
        );
        for content in [r#"{"user":{"ssn":"123-45-6789"}}"#, r#"{"report.pdf":1}"#] {
            let (result, _bg) = mgr
                .invoke_named::<CmfHook>(
                    super::HOOK_CMF_TOOL_POST_INVOKE,
                    respond(content),
                    tool_request("lookup"),
                    None,
                )
                .await;
            assert!(
                result.continue_processing,
                "{content} passes: {:?}",
                result.violation
            );
        }
    }
}
