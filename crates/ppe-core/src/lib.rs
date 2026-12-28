// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

// PPE Core library root.
//
// Pure Rust plugin runtime.
// Provides the PolicyEngine, 5-phase executor, hook registry,
// unified config parser, and all core types.
//
// # Modules
//
// - [`plugin`] — Plugin trait, PluginRef, PluginMetadata, PluginConfig
// - [`hooks`]  — HookType (open string registry), payload/result traits
// - [`executor`] — 5-phase execution engine (sequential → transform → audit → concurrent → fire_and_forget)
// - [`engine`] — PolicyEngine lifecycle and hook dispatch
// - [`registry`] — PluginInstanceRegistry and HookRegistry
// - [`config`] — Unified YAML configuration parsing
// - [`factory`] — Plugin factory registry for config-driven instantiation
// - [`context`] — PluginContext (local_state + global_state)
// - [`audit`] — AuditHandler, the observation-only verdict sink
// - [`decision`] — DecisionLog, the executor's record of a pipeline run
// - [`effect`] — irreversible external acts, recorded write-ahead
// - [`cmf`] — Common Message Format (Message, ContentPart, enums)
// - [`identity`] — IdentityResolve hook family (subject / client /
//                   workload resolution from raw credentials)
// - [`delegation`] — TokenDelegate hook family (outbound credential
//                     minting for downstream calls)
// - [`elicitation`] — Elicitation hook family (human-in-the-loop:
//                     approval, confirmation, step-up, …)
// - [`metadata`] — named policy-information source dispatch
// - [`error`] — Error types, violations, and result types

//! The plugin runtime: engine, executor, hook registry, and config parser.
//!
//! Pure Rust plugin runtime. Plugins register against named hooks and the
//! executor dispatches them in five phases, reading every scheduling decision
//! from trusted config rather than from the plugin.

// Verus attaches loop invariants to the loop itself, which needs an unstable
// feature. Only its own pinned toolchain ever sets this cfg.
#![cfg_attr(verus, feature(allocator_api, proc_macro_hygiene, sized_hierarchy))]

#[cfg(all(feature = "crypto-rustcrypto", feature = "fips"))]
compile_error!("select one Policy crypto backend: crypto-rustcrypto or fips");
#[cfg(not(any(feature = "crypto-rustcrypto", feature = "fips")))]
compile_error!("select a Policy crypto backend: crypto-rustcrypto or fips");

/// What the engine asserts on a request and a response, as headers.
pub mod assertions;
/// Observation-only sinks that see each pipeline verdict.
pub mod audit;
/// The Common Message Format: messages, content parts, and read-only views.
pub mod cmf;
/// YAML configuration parsing for plugins, routes, and policies.
pub mod config;
/// The configuration a load is still building, kept from every request.
mod config_staging;
/// Per-plugin state carried across hook invocations.
pub mod context;
/// The sealed plan for a routed provider credential, and binding it.
pub mod credential_plan;
/// Feature-selected SHA-256 and HMAC operations shared by Policy crates.
#[doc(hidden)]
pub mod crypto;
/// What each plugin did to a request, and how the pipeline ruled on it.
pub mod decision;
/// The token delegation hook and its payload.
pub mod delegation;
/// Irreversible external effects and the write-ahead log that records them.
pub mod effect;
/// The elicitation hook, for out-of-band human approval.
pub mod elicitation;
/// Plugin lifecycle and hook dispatch.
pub mod engine;
/// Plugin errors and policy violations.
pub mod error;
/// Five-phase plugin dispatch.
pub mod executor;
/// Typed request attributes that plugins read and write.
pub mod extensions;
/// Config-driven plugin construction.
pub mod factory;
/// A plugin that panics, errors, or hangs on demand. Requires `test-util`.
#[cfg(any(test, feature = "test-util"))]
pub mod fault_testing;
/// Hook types, payloads, and the handler traits.
pub mod hooks;
/// Host-provided services and the carriers that lend them to a plugin.
pub mod host;
/// The outbound-HTTP seam. Types and a trait; PPE performs no HTTP itself.
pub mod http;
/// Which IP addresses an outbound policy call must not reach. The shared
/// range table; a transport enforces it where it dials.
pub mod http_addr;
/// Parse raw cookie headers and query strings for credentials.
pub mod http_credential;
/// The private destinations a host permits its transport to reach.
pub mod http_destination;
/// The generic-HTTP hook family: its two names, its payload, and its hook type.
pub mod http_hook;
/// The path a route matches on, normalized the way the gateway's own
/// router normalizes it and never percent-decoded.
pub mod http_path;
/// Retry policy for outbound HTTP, keyed to whether a repeat is safe.
pub mod http_retry;
/// A scripted `HttpTransport` for tests, including the failure paths a
/// mock server cannot produce. Requires the `test-util` feature.
#[cfg(any(test, feature = "test-util"))]
pub mod http_testing;
/// The identity resolution hook and its payload.
pub mod identity;
/// JSON read as its sender wrote it, whatever features `serde_json` is built
/// with.
pub mod json;
/// The plugins of one loaded configuration, for the routes it installed.
pub mod loaded_plugins;
/// Typed metadata-source hook and request/result contract.
pub mod metadata;
/// Stable errors and value-free observations for metadata callouts.
pub mod metadata_callout;
/// Decision points built from `global.pdp`, the router that dispatches to
/// them, and the optional decision cache.
pub mod pdp;
/// The `Plugin` trait and its trusted configuration.
pub mod plugin;
/// Curated re-exports for plugin authors.
pub mod prelude;
/// The four rate-limit hook names: pre/post-identity and LLM input/output.
pub mod ratelimit_hook;
/// Plugin instance and hook registries.
pub mod registry;
/// Refusing a resource name whose path climbs out of a route's subtree.
mod resource_uri;
/// The revocation hook: checkers report revoked identities and vouch for
/// the ones they verified.
pub mod revocation;
/// Secret material: providers, the declared values bound to them, and the
/// handles consumers read through.
pub mod secrets;
/// Captures emitted diagnostics for tests that assert on them.
#[cfg(test)]
mod trace_capture;
/// Config visitors, which let a dialect compile its own route blocks at load time.
pub mod visitor;

pub use crypto::{
    CRYPTO_FAILED_CODE, CryptoBackend, CryptoError, crypto_backend, validate_crypto_backend,
};
