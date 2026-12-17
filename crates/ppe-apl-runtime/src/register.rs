// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

// `register_apl` — sugar function that bundles "construct
// `AplConfigVisitor` + register it with the engine" into one call.
//
// Hosts that just want APL governance with sensible defaults call this
// instead of building the visitor by hand. The lower-level
// `PolicyEngine::register_visitor` API stays available for custom
// orchestrators (future Rego, Cedar-direct, hand-rolled audit visitors)
// that don't fit the APL setup.
//
// # Two ways to supply PDPs
//
// PDP resolvers can reach the visitor's internal `PdpRouter` via two
// channels, and `AplOptions` exposes both:
//
//   * `pdps`           — code-supplied resolvers. The host built them
//                        in Rust (e.g. a hand-rolled audit resolver,
//                        a test fake) and hands them in directly.
//   * `pdp_factories`  — factories the visitor consults when it sees a
//                        `global.pdp[]` entry in the unified
//                        config. Each factory advertises a `kind()`
//                        string that matches the YAML block's `kind:`
//                        field.
//
// Both channels feed the same `PdpRouter` inside the visitor. Code-supplied
// resolvers are registered first and win for their dialect. Config-supplied
// resolvers are rebuilt as a set on every load, so a reload can replace or
// remove them without touching the code-supplied ones. A host can mix the
// two — code-supplied Cedar plus a config-declared OPA, say.

use std::collections::HashSet;
use std::sync::Arc;

use praxis_policy_core::engine::PolicyEngine;
use praxis_policy_core::visitor::ConfigVisitor;

use praxis_policy_apl_core::step::PdpResolver;

use crate::dispatch_plan::DispatchCache;
use crate::pdp_factory::PdpFactory;
use crate::session_store::{SessionStore, SessionStoreFactory};
use crate::visitor::AplConfigVisitor;

/// Configuration for [`register_apl`]. All runtime collaborators APL
/// needs to do its work are funneled through here so the call site
/// reads as a single block instead of a multi-step builder.
pub struct AplOptions {
    /// Shared dispatch-plan cache. One `Arc<DispatchCache>` per host
    /// instance — clones are cheap (refcount bump) and the cache is
    /// internally synchronized.
    pub dispatch_cache: Arc<DispatchCache>,

    /// Pluggable session-scoped state. `MemorySessionStore` is the
    /// default in-process backend; production hosts swap in Redis /
    /// DynamoDB-backed impls.
    pub session_store: Arc<dyn SessionStore>,

    /// Zero or more code-supplied PDP resolvers. Each is registered on the
    /// engine (`PolicyEngine::register_pdp_resolver`), so `pdp(...)` steps
    /// dispatch by dialect across this list **and** any resolvers the
    /// engine builds from `global.pdp[]` config entries. An empty
    /// list combined with empty `pdp_factories` means no PDP is wired
    /// — routes that call `pdp(...)` surface `PdpError::NoResolver` at
    /// evaluation time, which is the correct behavior for "you forgot
    /// to configure your policy decision point."
    pub pdps: Vec<Arc<dyn PdpResolver>>,

    /// PDP factories, registered on the engine
    /// (`PolicyEngine::register_pdp_factory`), which builds each
    /// `global.pdp[]` entry through one. Each factory advertises a `kind()`
    /// string that matches the YAML block's `kind:` field — e.g.
    /// `cedar-direct`, `opa`. An empty list disables
    /// config-driven PDP wiring; hosts can still supply resolvers via
    /// `pdps`.
    pub pdp_factories: Vec<Arc<dyn PdpFactory>>,

    /// Session-store factories the visitor consults when it encounters a
    /// `global.session_store` block. Each factory advertises a
    /// `kind()` string matching the block's `kind:` field — e.g.
    /// `valkey`. An empty list keeps the constructor-supplied
    /// `session_store` (the `MemorySessionStore` default) active, so
    /// existing deployments are unaffected.
    pub session_store_factories: Vec<Arc<dyn SessionStoreFactory>>,

    /// Override the visitor's baseline capabilities for installed
    /// `AplRouteHandler`s. `None` uses the visitor's default
    /// (read-only across the common attribute namespaces); `Some(set)`
    /// replaces it entirely. The per-route plugin capability union is
    /// added on top regardless — this only controls the baseline.
    ///
    /// Set to `Some(HashSet::new())` for strict deployments where
    /// only plugin-declared caps should be granted.
    pub base_capabilities: Option<HashSet<String>>,
}

impl AplOptions {
    /// Minimal options — in-process dispatch cache + memory session
    /// store, no PDP, default baseline capabilities. Useful for tests
    /// and single-process demos.
    pub fn in_process() -> Self {
        Self {
            dispatch_cache: Arc::new(DispatchCache::new()),
            session_store: Arc::new(crate::session_store::MemorySessionStore::new()),
            pdps: Vec::new(),
            pdp_factories: Vec::new(),
            session_store_factories: Vec::new(),
            base_capabilities: None,
        }
    }
}

/// Build an [`AplConfigVisitor`] from the supplied options and register
/// it on the engine. Returns the `Arc<AplConfigVisitor>` so the caller
/// can stash it for later inspection (or call `register_pdp` on it
/// after the fact for late-bound resolvers) — but in the typical case
/// the return value is dropped and the visitor lives inside the
/// engine's visitor list.
///
/// The PDP options are registered on the engine, which builds `global.pdp[]`
/// through `pdp_factories` at each load before committing the config.
///
/// After this call, the next `mgr.load_config_yaml(yaml)` invocation
/// will walk the visitor: praxis-policy-core's [`visit_plugins`][vp] populates
/// the APL plugin registry from `&[PluginConfig]`; the hierarchy walk stacks `global:` /
/// `global.defaults.<entity>:` / `groups.<tag>:` / the route's own
/// policy terms into compiled routes; one `AplRouteHandler` is installed
/// per route per phase via [`PolicyEngine::annotate_route`][ar].
///
/// [vp]: praxis_policy_core::visitor::ConfigVisitor::visit_plugins
/// [ar]: praxis_policy_core::engine::PolicyEngine::annotate_route
///
/// # Example
///
/// ```ignore
/// use std::sync::Arc;
/// use praxis_policy_core::engine::PolicyEngine;
/// use praxis_policy_apl_runtime::{register_apl, AplOptions};
/// use praxis_policy_builtins::pdps::cedar_direct::CedarDirectPdpFactory;
///
/// let mgr = Arc::new(PolicyEngine::default());
/// mgr.register_factory("scope-gate", Box::new(ScopeGateFactory));
///
/// praxis_policy_apl_runtime::register_apl(&mgr, AplOptions {
///     dispatch_cache: dispatch_cache.clone(),
///     session_store: session_store.clone(),
///     pdps: vec![],                                       // none code-supplied
///     pdp_factories: vec![Arc::new(CedarDirectPdpFactory::new())],
///     base_capabilities: None,
/// });
///
/// mgr.load_config_yaml(&yaml_string)?;
/// mgr.initialize().await?;
/// ```
pub fn register_apl(mgr: &Arc<PolicyEngine>, opts: AplOptions) -> Arc<AplConfigVisitor> {
    let AplOptions {
        dispatch_cache,
        session_store,
        pdps,
        pdp_factories,
        session_store_factories,
        base_capabilities,
    } = opts;

    // Build the visitor and apply consuming builders first (these take
    // `self` by value), then mutating registrations (`&mut self` for
    // factories), and finally wrap in `Arc` so we can hand the shared
    // handle to the engine. Code-supplied PDPs go through
    // `register_pdp(&self, ...)` which uses interior mutability, so
    // they're registered after the `Arc` wrap.
    let mut visitor = AplConfigVisitor::new(dispatch_cache, session_store, Arc::downgrade(mgr));

    if let Some(caps) = base_capabilities {
        visitor = visitor.with_base_capabilities(caps);
    }

    for factory in pdp_factories {
        visitor.register_pdp_factory(factory);
    }

    for factory in session_store_factories {
        visitor.register_session_store_factory(factory);
    }

    let arc = Arc::new(visitor);

    for pdp in pdps {
        arc.register_pdp(pdp);
    }

    // Annotated binding rather than a cast: `Arc::clone` infers the concrete
    // type, so the unsizing coercion needs a site that names the trait object.
    let visitor: Arc<dyn ConfigVisitor> = arc.clone();
    mgr.register_visitor(visitor);
    arc
}
