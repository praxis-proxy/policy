// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

// `AplRouteHandler` — synthetic plugin that drives APL evaluation when
// praxis-policy-core's `filter_entries_by_route` matches an annotated route. Each
// instance is bound to ONE phase (Pre or Post) so the unified-config
// `cmf.tool_pre_invoke` and `cmf.tool_post_invoke` hooks can carry
// distinct handler logic without an in-handler hook-name discriminator.
//
// # Why a phase-bound handler
//
// The PPE engine's annotation table is keyed on
// `(entity_type, entity_name, scope, hook_name)`. The visitor registers
// one handler per route per phase; the engine picks the right one based
// on the dispatching hook name. Inside `invoke`, no hook-name plumbing is
// needed — the handler already knows which phase it's running.
//
// # Why the family is fixed at install too
//
// The route's entity type decides which hook family its handler is
// annotated under, and the family decides the payload the executor hands
// it: a CMF message for the MCP and A2A entities, `HttpPayload` for
// generic HTTP. So the family is recorded at install alongside the phase,
// and it selects both the payload `invoke` accepts and the typed invoker
// the request's plugins are dispatched through.
//
// # Lifetime / weak engine handle
//
// The handler holds `Weak<PolicyEngine>` because the engine owns the
// snapshot that owns the annotation that owns the handler — a strong
// reference would create a cycle. Each `invoke` upgrades to `Arc` for
// the duration of the call. If the upgrade fails (engine has been
// dropped) the call returns a configuration error.

use std::collections::HashSet;
use std::sync::{Arc, Weak};

use async_trait::async_trait;
use serde_json::Value;

use praxis_policy_core::cmf::constants::{
    ENTITY_HTTP, ENTITY_LLM, ENTITY_PROMPT, ENTITY_RESOURCE, ENTITY_TOOL,
};
use praxis_policy_core::cmf::part_identity::{ENVELOPE_REPLACED_CODE, EnvelopeReplaced};
use praxis_policy_core::cmf::{CmfHook, Message, MessagePayload};
use praxis_policy_core::context::PluginContext;
use praxis_policy_core::elicitation::STORE_UNAVAILABLE_CODE;
use praxis_policy_core::engine::PolicyEngine;
use praxis_policy_core::error::{PluginError, PluginViolation};
use praxis_policy_core::executor::ErasedResultFields;
use praxis_policy_core::extensions::{Extensions, filter_extensions};
use praxis_policy_core::hooks::PluginPayload;
use praxis_policy_core::hooks::trait_def::HookTypeDef;
use praxis_policy_core::http_hook::HttpHook;
use praxis_policy_core::identity::{ExtractionError, single_header_ci};
use praxis_policy_core::loaded_plugins::LoadedPlugins;
use praxis_policy_core::plugin::{Plugin, PluginConfig};
use praxis_policy_core::registry::AnyHookHandler;

use praxis_policy_apl_cmf::constants::{DETAIL_HTTP_BODY, DETAIL_HTTP_HEADERS, DETAIL_HTTP_STATUS};
use praxis_policy_apl_cmf::{BagBuilder, FlattenError, extract_args, extract_result};
use praxis_policy_apl_core::AttributeTree;
use praxis_policy_apl_core::evaluator::Decision;
use praxis_policy_apl_core::plugin_decl::PluginRegistry;

use crate::candidate_constraint::{fold_credential_constraints, narrow_candidate_constraint};
use praxis_policy_apl_core::route::{RoutePayload, StructuredInput, evaluate_post, evaluate_pre};
use praxis_policy_apl_core::rules::{CompiledRoute, DenyResponse};
use praxis_policy_apl_core::step::PdpResolver;

use crate::cmf_invoker::HookPluginInvoker;
use crate::delegation_invoker::DelegationPluginInvoker;
use crate::dispatch_plan::DispatchCache;
use crate::elicitation_invoker::ElicitationPluginInvoker;
use crate::message_projection::{
    Projection, apply_written_paths, envelope_reason, extract_args_by_identity,
    extract_args_from_message, extract_result_by_identity, extract_result_from_message,
    write_args_by_identity, write_result_back_to_message,
};
use crate::payload_fields::PayloadFields;
use crate::pdp_router::PdpRouter;
use crate::session_store::{SessionStore, SessionStoreError};

/// JSON-RPC error code the host emits when a phase suspends on a pending
/// elicitation: "request not complete — retry echoing the elicitation id."
/// In the application-reserved JSON-RPC range; carried via
/// `PluginViolation::proto_error_code` for the host to put on the wire.
/// The agent SDK keys its pause/resume loop on this code.
pub const ELICITATION_PENDING_CODE: i64 = -32120;

/// Violation code when two argument fields flatten to one attribute key.
pub(crate) const ARGS_AMBIGUOUS_KEY_CODE: &str = "args.ambiguous_key";

/// Violation code when the attribute keys of the arguments are too long.
pub(crate) const ARGS_KEYS_TOO_LONG_CODE: &str = "args.keys_too_long";

/// Violation code when the attribute keys of the result are too long.
pub(crate) const RESULT_KEYS_TOO_LONG_CODE: &str = "result.keys_too_long";

/// Violation code when two result fields flatten to one attribute key.
pub(crate) const RESULT_AMBIGUOUS_KEY_CODE: &str = "result.ambiguous_key";

const KEYS_COLLIDE: &str = "payload fields collide on one attribute key";
const KEYS_TOO_LONG: &str = "the attribute keys of the payload are too long";

/// Header an agent echoes on retry to continue a suspended elicitation —
/// its value is the `elicitation_id` from a prior `-32120`. The handler
/// seeds it into the bag (`elicitation.id`) before evaluation so the
/// runtime *checks* the existing elicitation instead of dispatching a new
/// one. Mirrors how `X-User-Token` carries request-scoped context.
pub const ELICITATION_ID_HEADER: &str = "X-Policy-Elicitation-Id";

/// JSON-RPC error code emitted when an agent re-checks an approval in
/// *peek* mode and it has resolved approved: "approved — confirm to apply."
/// The phase does NOT forward to the tool; the agent confirms with the
/// requester and re-sends *without* the peek header to actually run it.
/// Lets a human authorize while the requester separately commits execution.
pub const ELICITATION_APPROVED_CODE: i64 = -32121;

/// JSON-RPC error code for approval state that could not be read or written.
/// Responses echo an elicitation id in `details` when dispatch produced one or
/// the request supplied one. A write may have taken effect before the error,
/// so the id does not guarantee that a retry can complete the approval.
pub const ELICITATION_UNAVAILABLE_CODE: i64 = -32122;

/// Header an agent sets (alongside `X-Policy-Elicitation-Id`) to *peek* at an
/// approval — resolve its status without committing the action. Truthy
/// value ("1"/"true"/anything non-empty) enables it.
pub const ELICITATION_PEEK_HEADER: &str = "X-Policy-Elicitation-Peek";

/// Which APL phase this handler runs. Pre covers `args` + `pre_invocation`; Post
/// covers `result` + `post_invocation`. Set once at construction and never
/// changes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    /// Before the call, addressing arguments.
    Pre,
    /// After the call, addressing the result.
    Post,
}

/// Which hook family this handler was installed for, and so which payload
/// the executor hands it. One handler type serves both families, so the
/// answer is fixed at install from the route's entity type rather than
/// discovered per request.
///
/// `#[non_exhaustive]`: a third family is a payload shape this crate does
/// not yet hand out, and adding one must not silently fall into a
/// downstream `match` arm written for two.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum HookFamily {
    /// The CMF family, carrying a chat message.
    Cmf,
    /// The generic-HTTP family, whose payload carries no fields.
    Http,
}

impl HookFamily {
    /// The family a route's entity type belongs to, or `None` for an entity
    /// type with no family. The mapped entity types other than `http` name
    /// MCP or A2A entities carrying a CMF message.
    ///
    /// The mapped set is the same one [`crate::visitor::hook_pair_for_entity`]
    /// covers, so a new entity type is unmapped in both places and the visitor
    /// logs and skips rather than installing a handler on a guessed payload.
    pub fn for_entity(entity_type: &str) -> Option<Self> {
        match entity_type {
            ENTITY_HTTP => Some(Self::Http),
            ENTITY_TOOL | ENTITY_LLM | ENTITY_PROMPT | ENTITY_RESOURCE => Some(Self::Cmf),
            _ => None,
        }
    }

    /// The registered hook type's name, read off the type so this cannot
    /// drift from what the executor sees on the handler.
    pub fn hook_type_name(self) -> &'static str {
        match self {
            Self::Cmf => CmfHook::NAME,
            Self::Http => HttpHook::NAME,
        }
    }
}

/// Synthetic plugin that drives APL evaluation for one route + one phase.
///
/// Implements `Plugin` (so praxis-policy-core treats it like any other plugin —
/// `mode/capabilities/on_error` come from the `PluginConfig` the visitor
/// supplied at `annotate_route` time) and `AnyHookHandler` (so the
/// executor dispatches into it through the normal type-erased path).
pub struct AplRouteHandler {
    config: PluginConfig,
    route: Arc<CompiledRoute>,
    phase: Phase,
    /// The hook family this handler dispatches. Decides which payload
    /// `invoke` expects and which typed invoker a request builds.
    family: HookFamily,
    /// The capabilities that decide which identity fields policy and plugins
    /// see. `None` shows them everything the handler was given.
    policy_view: Option<HashSet<String>>,
    /// Which content parts `args.*` / `result.*` read, from the route's
    /// entity type. Shared with the plugin invoker so a field stage's
    /// readback reads the same part.
    projection: Projection,
    plugin_registry: Arc<PluginRegistry>,
    dispatch_cache: Arc<DispatchCache>,
    session_store: Arc<dyn SessionStore>,
    /// Weak handle to the engine so we can resolve plugin entries +
    /// dispatch into them by-name. `Weak` avoids the
    /// engine↔snapshot↔annotation↔handler cycle.
    engine: Weak<PolicyEngine>,
    /// The plugins of the configuration that installed this handler. `None`
    /// uses those of the configuration in force.
    plugins: Option<LoadedPlugins>,
    /// PDP resolver. APL routes that don't use `pdp(...)` steps never
    /// touch this. Default is an empty [`PdpRouter`] — any `pdp(...)`
    /// step against an unregistered dialect returns
    /// `PdpError::NoResolver`. Hosts that need Cedar, OPA, `NeMo`, etc.
    /// install resolvers via [`Self::with_pdp`].
    pdp: Arc<dyn PdpResolver>,
    /// Static `data.*` attribute tree, flattened into every request's
    /// bag. Shared `Arc` (the visitor hands the same tree to every
    /// handler); empty by default when no source was configured.
    attribute_tree: Arc<AttributeTree>,
    /// Whether PDPs receive the tool-call arguments as structured JSON.
    /// Set for `tool:` routes only, so a tool call replayed inside an LLM
    /// message never fills it.
    structured_args: bool,
    /// Whether this phase contains a PDP effect that can read structured input.
    structured_input: bool,
}

impl AplRouteHandler {
    /// Build a handler. Visitor calls this twice per route — once for
    /// each phase — and passes the resulting `Arc` to `annotate_route`.
    ///
    /// `family` comes from the route's entity type via
    /// [`HookFamily::for_entity`] and decides which payload the handler
    /// accepts, so it has to agree with the hook name the handler is
    /// annotated under. An entity type that maps to no family gets no
    /// handler at all.
    pub fn new(
        config: PluginConfig,
        route: Arc<CompiledRoute>,
        phase: Phase,
        family: HookFamily,
        plugin_registry: Arc<PluginRegistry>,
        dispatch_cache: Arc<DispatchCache>,
        session_store: Arc<dyn SessionStore>,
        engine: Weak<PolicyEngine>,
    ) -> Self {
        Self {
            config,
            route,
            phase,
            family,
            policy_view: None,
            projection: Projection::default(),
            plugin_registry,
            dispatch_cache,
            session_store,
            engine,
            plugins: None,
            pdp: Arc::new(PdpRouter::new()),
            attribute_tree: Arc::new(praxis_policy_apl_core::AttributeTree::empty()),
            structured_args: false,
            structured_input: false,
        }
    }

    /// The policy this handler evaluates, with every inherited layer applied.
    ///
    /// A host reaches it from
    /// [`PolicyEngine::find_entity_handler`](PolicyEngine::find_entity_handler)
    /// through [`AnyHookHandler::as_any`].
    pub fn compiled_route(&self) -> &CompiledRoute {
        &self.route
    }

    /// Limit the identity fields that policy and plugins see to what `view` may
    /// read. The session key still covers all of them. `None` hides nothing.
    pub(crate) fn with_policy_view(mut self, view: Option<HashSet<String>>) -> Self {
        self.policy_view = view;
        self
    }

    /// Run only `plugins`, also for a request that is still running when another
    /// configuration is loaded.
    pub(crate) fn with_plugins(mut self, plugins: LoadedPlugins) -> Self {
        self.plugins = Some(plugins);
        self
    }

    /// Hand PDPs the pre-pipeline call arguments as structured JSON. The
    /// visitor enables it on `tool:` routes. Off by default.
    pub fn with_structured_args(mut self, enabled: bool) -> Self {
        self.structured_args = enabled;
        self
    }

    /// Read `args.*` / `result.*` from the content parts `projection` names.
    /// The visitor sets it from the route's entity type. Defaults to
    /// [`Projection::Tool`].
    ///
    /// [`Projection::Tool`]: Projection::Tool
    pub fn with_projection(mut self, projection: Projection) -> Self {
        self.projection = projection;
        self
    }

    /// Build structured input only for a phase that contains a PDP effect.
    pub fn with_structured_input(mut self, enabled: bool) -> Self {
        self.structured_input = enabled;
        self
    }

    /// Install the static `data.*` attribute tree flattened into every
    /// request's bag. Defaults to empty; the visitor sets it from the
    /// configured [`AttributeSource`](praxis_policy_apl_core::AttributeSource).
    pub fn with_attribute_tree(mut self, tree: Arc<AttributeTree>) -> Self {
        self.attribute_tree = tree;
        self
    }

    /// Install a `PdpResolver`. Pass a [`PdpRouter`] when the host needs
    /// to support multiple dialects (Cedar + OPA + `NeMo`) on the same
    /// route — the router dispatches each `pdp(...)` step by dialect.
    /// Pass a single resolver when only one dialect is in use; APL
    /// steps for any other dialect will then return
    /// `PdpError::NoResolver` at evaluation time.
    pub fn with_pdp(mut self, pdp: Arc<dyn PdpResolver>) -> Self {
        self.pdp = pdp;
        self
    }
}

#[async_trait]
impl Plugin for AplRouteHandler {
    fn config(&self) -> &PluginConfig {
        &self.config
    }
}

#[async_trait]
impl AnyHookHandler for AplRouteHandler {
    async fn invoke(
        &self,
        payload: &dyn PluginPayload,
        extensions: &Extensions,
        _ctx: &mut PluginContext,
    ) -> Result<Box<dyn std::any::Any + Send + Sync>, Box<PluginError>> {
        // The route's entity type decided the family at install, and the
        // family decides the payload. Two monomorphizations of the same
        // evaluation, one trait object out of each.
        match self.family {
            HookFamily::Cmf => self.evaluate::<CmfHook>(payload, extensions).await,
            HookFamily::Http => self.evaluate::<HttpHook>(payload, extensions).await,
        }
    }

    fn hook_type_name(&self) -> &'static str {
        self.family.hook_type_name()
    }

    fn as_any(&self) -> Option<&dyn std::any::Any> {
        Some(self)
    }
}

impl AplRouteHandler {
    /// Evaluate this route for one invocation of hook family `H`.
    ///
    /// Generic so the plugins a policy step names are dispatched through
    /// `H`, which is what hands an HTTP route's plugins an `HttpPayload`
    /// instead of a chat message nothing filled. The message-shaped work
    /// (projecting `args:` / `result:`, folding a pipeline's edits back) is
    /// gated on the payload actually being a message, which an HTTP route
    /// is not and cannot become: a field stage on one is refused at load.
    async fn evaluate<H: HookTypeDef>(
        &self,
        payload: &dyn PluginPayload,
        extensions: &Extensions,
    ) -> Result<Box<dyn std::any::Any + Send + Sync>, Box<PluginError>>
    where
        H::Payload: PayloadFields,
    {
        // The executor resolves the handler off the hook name, and the
        // family this handler was installed for fixes the payload that name
        // carries. A mismatch indicates a framework wiring bug.
        let typed_payload = payload
            .as_any()
            .downcast_ref::<H::Payload>()
            .ok_or_else(|| {
                Box::new(PluginError::Config {
                    message: format!(
                        "AplRouteHandler '{}': the '{}' family expects {}, \
                         which is not what this invocation carried",
                        self.route.route_key,
                        H::NAME,
                        std::any::type_name::<H::Payload>(),
                    ),
                })
            })?;

        // The message a field pipeline addresses, when this family carries
        // one. `None` for a payload with no fields, which is what makes
        // every projection and write-back below a no-op there.
        let message: Option<&Message> = typed_payload
            .as_any()
            .downcast_ref::<MessagePayload>()
            .map(|msg| &msg.message);

        let engine = self.engine.upgrade().ok_or_else(|| {
            Box::new(PluginError::Config {
                message: format!(
                    "AplRouteHandler '{}': PolicyEngine dropped before invoke",
                    self.route.route_key
                ),
            })
        })?;

        let plugins = self
            .plugins
            .clone()
            .unwrap_or_else(|| engine.loaded_plugins());
        let plan = self
            .dispatch_cache
            .get_or_build_from(&self.route, &self.plugin_registry, &engine, &plugins)
            .await;

        // The invoker carries the request-scoped payload + extensions
        // under interior mutability so successive plugin calls accumulate
        // mutations. It is bound to `H`, so the plugins a policy step names
        // are dispatched through this route's own family.
        // Hydration + persistence are no-ops when there's no
        // session id (the common case for the first request in a session).
        // Wrapped in Arc so it can be erased to `Arc<dyn PluginInvoker>`
        // for the praxis-policy-apl-core entry points (which take `&Arc<dyn PluginInvoker>`
        // so `dispatch_parallel` can clone an owned, 'static reference into
        // each spawned branch). Inherent-method calls on the invoker
        // (e.g. `extensions_arc`, `persist_session`) deref through the Arc.
        // Hydration loads accumulated session labels. A store failure
        // here happens *before* any policy decision, so we fail the
        // request closed immediately: deny with a
        // distinguished violation rather than proceeding as if the
        // session carried no taint. Sessionless traffic never reaches
        // the store, so this only denies session-bearing requests.
        let identified = extensions;
        let shown = self.policy_view.as_ref().map(|view| {
            let narrowed = filter_extensions(identified, view);
            Extensions {
                agent: narrowed.agent,
                security: narrowed.security,
                ..identified.clone()
            }
        });
        let extensions = shown.as_ref().unwrap_or(identified);
        let invoker = match HookPluginInvoker::<H>::for_identified_request(
            Arc::clone(&engine),
            identified,
            extensions.clone(),
            typed_payload.clone(),
            plan,
            Arc::clone(&self.session_store),
        )
        .await
        {
            Ok(inv) => Arc::new(
                inv.with_structured_metadata_projection(self.structured_input)
                    .with_projection(self.projection),
            ),
            Err(e) => {
                tracing::error!(
                    alarm = "session_store_failure",
                    op = "load",
                    route = %self.route.route_key,
                    error = %e,
                    "session label load failed; failing request closed"
                );
                let mut v = PluginViolation::new(
                    "session.load_failed",
                    "session state could not be loaded",
                );
                decorate_denial_response(&mut v, self.route.response.as_ref());
                return Ok(Box::new(ErasedResultFields {
                    continue_processing: false,
                    modified_payload: None,
                    modified_extensions: None,
                    violation: Some(v),
                    published_session: None,
                }));
            },
        };

        // Build the attribute bag. APL predicates read flat keys; the
        // BagBuilder bridges typed PPE extensions into that namespace.
        // `route.key` lets default/policy-bundle predicates branch on
        // which route they're attached to.
        let post_extensions = invoker.current_extensions().await;
        let builder = match BagBuilder::new().with_extensions(&post_extensions) {
            Ok(builder) => builder,
            Err(error) => {
                tracing::error!(
                    alarm = "policy_crypto_failure",
                    op = "attribute_bag",
                    route = %self.route.route_key,
                    %error,
                    "attribute bag hashing failed; failing request closed"
                );
                let mut v = PluginViolation::new(
                    praxis_policy_core::CRYPTO_FAILED_CODE,
                    "the request could not be hashed",
                );
                decorate_denial_response(&mut v, self.route.response.as_ref());
                return Ok(Box::new(ErasedResultFields {
                    continue_processing: false,
                    modified_payload: None,
                    modified_extensions: None,
                    violation: Some(v),
                    published_session: invoker.resolved_session().cloned(),
                }));
            },
        };
        // `session.source` last, so no other source can name it.
        let mut bag = builder
            .with_route_key(&self.route.route_key)
            .with_data(&self.attribute_tree)
            .with_session_source(invoker.resolved_session().map(|s| s.source))
            .build();

        // Retry seeding: if the agent echoed an elicitation id (from
        // a prior `-32120`) in the `X-Policy-Elicitation-Id` header, seed it
        // into the bag *before* evaluation. `dispatch_elicitation` then takes
        // the "id present → check" path (poll the existing approval) instead
        // of dispatching a fresh one. Without this, every retry would open a
        // new approval and the loop would never resolve.
        match elicitation_id_from_headers(&post_extensions) {
            PresentedId::One(id) => {
                bag.set(praxis_policy_apl_core::step::elicitation_bag_keys::ID, id);
            },
            PresentedId::Several => {
                bag.set_ambiguous(praxis_policy_apl_core::step::elicitation_bag_keys::ID);
            },
            PresentedId::Absent => {},
        }

        // Build `RoutePayload.args` from the message. Per-content shape:
        //   * ToolCall      → arguments map (JSON Object)
        //   * PromptRequest → arguments map (JSON Object)
        //   * Text-only     → JSON String of concatenated text content
        //
        // Field pipelines operate on `args.<name>` paths. Result starts
        // as Null on Pre (no upstream response yet); the Post phase
        // would extract from a ToolResult / PromptResult — deferred
        // until result-side handling lands.
        //
        // A payload carrying no message projects `Null` on both sides. That
        // is the whole of what a field stage could read there, and a field
        // stage on such a route is refused at load rather than left to read
        // it.
        let args_value = message.map_or(Value::Null, |m| {
            extract_args_from_message(m, self.projection)
        });
        // Structured input for PDPs, captured before any pipeline runs so it
        // matches the bag. The request body comes from this handler's
        // filtered view and shares the host's `Arc`. Arguments count only
        // on tool routes and only as an object, the shape a tool call has.
        // A phase without a PDP skips the clone and depth walk. Otherwise,
        // depth is measured once and shared by every PDP step in the phase.
        let structured = if self.structured_input {
            let structured = StructuredInput::new(
                post_extensions
                    .llm_request
                    .as_ref()
                    .and_then(|request| request.body_shared().map(Arc::clone)),
                (self.structured_args && args_value.is_object())
                    .then(|| Arc::new(args_value.clone())),
            );
            let (metadata, cedar_metadata, provenance) =
                praxis_policy_apl_cmf::project_structured_metadata(
                    post_extensions.metadata.as_deref(),
                );
            structured.with_metadata(
                Arc::new(metadata),
                Arc::new(cedar_metadata),
                Arc::new(provenance),
            )
        } else {
            StructuredInput::default()
        };
        let mut route_payload = match self.phase {
            Phase::Pre => RoutePayload::new(args_value),
            Phase::Post => {
                // Pull the upstream result out of the message so APL
                // `result.<field>` predicates and the `result:`
                // pipeline have something to operate on. Falls back to
                // `Value::Null` when the message has no ToolResult /
                // PromptResult / Resource content (e.g. for hooks that
                // fire on entities without a structured result).
                let result_value = message.map_or(Value::Null, |m| {
                    extract_result_from_message(m, self.projection).0
                });
                RoutePayload::with_result(args_value, result_value)
            },
        }
        .with_structured(structured);

        // Flatten the call args into the bag under `args.<path>`. APL's
        // own args pipelines read from `route_payload.args` directly,
        // but PDP steps and predicates that reference `${args.X}` /
        // `args.X` resolve through the bag. Mirroring the args here
        // makes both consumers see the same vocabulary the
        // `MessageView` exposes. (Bag-mutation via redact during the
        // args pipeline isn't reflected back into the bag; that's fine
        // — args predicates today read from `route_payload.args`, and
        // the cedar substitution snapshots the pre-args view, which is
        // what an author writing `cedar:(resource.id: ${args.X})` would
        // expect.)
        //
        // Post phase: also project the upstream result into the bag
        // under `result.<path>`. This is what enables predicates like
        // `redact(result.ssn) when !perm.view_ssn` and `require(...)`
        // gates that branch on the result. Pre phases skip this — the
        // result is `None` by construction.
        //
        // Two fields that flatten to one key would leave the bag holding
        // only one of them, and keys past the limit could take all memory, so
        // the phase fails closed instead.
        // The colliding key is caller-chosen, so it is not logged.
        let flattened = extract_args(&route_payload.args, &mut bag)
            .map_err(|e| match e {
                FlattenError::KeysTooLong => (ARGS_KEYS_TOO_LONG_CODE, KEYS_TOO_LONG),
                _ => (ARGS_AMBIGUOUS_KEY_CODE, KEYS_COLLIDE),
            })
            .and_then(|()| match (self.phase, route_payload.result.as_ref()) {
                (Phase::Post, Some(result_value)) => extract_result(result_value, &mut bag)
                    .map_err(|e| match e {
                        FlattenError::KeysTooLong => (RESULT_KEYS_TOO_LONG_CODE, KEYS_TOO_LONG),
                        _ => (RESULT_AMBIGUOUS_KEY_CODE, KEYS_COLLIDE),
                    }),
                _ => Ok(()),
            });
        if let Err((code, reason)) = flattened {
            tracing::warn!(route = %self.route.route_key, code, "{reason}; failing closed");
            let mut v = PluginViolation::new(code, reason);
            decorate_denial_response(&mut v, self.route.response.as_ref());
            return Ok(Box::new(ErasedResultFields {
                continue_processing: false,
                modified_payload: None,
                modified_extensions: None,
                violation: Some(v),
                published_session: invoker.resolved_session().cloned(),
            }));
        }

        // Real delegation invoker, sharing the CMF invoker's
        // extensions Mutex so a `delegate(...)` step's writes to
        // raw_credentials / delegation are visible to downstream CMF
        // plugins and to the post phase. Routes that don't declare
        // any `Step::Delegate` won't have entries in the plan's
        // `delegation_entries` map; if such a route accidentally hits
        // `delegate(...)`, the invoker returns `NotFound` and the
        // evaluator translates it via the step's `on_error`.
        let delegations = Arc::new(DelegationPluginInvoker::new(
            Arc::clone(&engine),
            invoker.extensions_arc(),
            invoker.plan_arc(),
        ));

        // Unsized coercion: `Arc<ConcreteType>` → `Arc<dyn Trait>`. The
        // erased forms get borrowed into `evaluate_pre`/`evaluate_post`;
        // `dispatch_parallel` can then `Arc::clone` an owned 'static
        // reference into each branch closure.
        // Elicitation bridge — resolves `require_approval(...)` /
        // `confirm(...)` steps to `ElicitationHook` plugins by name off
        // the same plan, sharing the request's Extensions so the handler
        // reads the same identity. Routes with no elicitation steps have
        // an empty `elicitation_entries` map; an accidental `Effect::Elicit`
        // then denies, whatever the step's `on_error` says.
        let tool = message
            .and_then(|msg| msg.get_tool_calls().first().map(|call| call.name.clone()))
            .unwrap_or_else(|| self.route.route_key.clone());
        let requester = post_extensions
            .security
            .as_ref()
            .and_then(|security| security.subject.as_ref())
            .and_then(|subject| subject.id.clone())
            .unwrap_or_default();
        let peek = elicitation_peek_from_headers(&post_extensions);
        let elicitations = Arc::new(
            ElicitationPluginInvoker::new(
                Arc::clone(&engine),
                invoker.extensions_arc(),
                invoker.plan_arc(),
            )
            .with_context(self.route.route_key.clone(), tool, requester, peek),
        );

        let invoker_dyn: Arc<dyn praxis_policy_apl_core::step::PluginInvoker> = invoker.clone();
        let delegations_dyn: Arc<dyn praxis_policy_apl_core::step::DelegationInvoker> =
            delegations.clone();
        let elicitations_dyn: Arc<dyn praxis_policy_apl_core::step::ElicitationInvoker> =
            elicitations.clone();

        let decision = match self.phase {
            Phase::Pre => {
                evaluate_pre(
                    &self.route,
                    &mut bag,
                    &mut route_payload,
                    &self.pdp,
                    &invoker_dyn,
                    &delegations_dyn,
                    &elicitations_dyn,
                )
                .await
            },
            Phase::Post => {
                evaluate_post(
                    &self.route,
                    &mut bag,
                    &mut route_payload,
                    &self.pdp,
                    &invoker_dyn,
                    &delegations_dyn,
                    &elicitations_dyn,
                )
                .await
            },
        };

        // Drain Session-scoped taints (from `taint(label, session)` /
        // pipeline `Stage::Taint`) into `extensions.security.labels`
        // so the existing label-diff flow inside `persist_session`
        // picks them up. Message-scoped taints are filtered out by
        // `apply_session_taints` — they need their own destination.
        // No-op when no taints emitted.
        invoker.apply_session_taints(&decision.taints).await;

        // Commit any session-scoped labels accumulated during this
        // request. No-op when there was no session id. The result is
        // folded into the decision below — captured here because
        // `continue_processing`/`violation` are computed after persist.
        let persist_result = invoker.persist_session().await;

        // Surface the final mutated payload + extensions back into the
        // PipelineResult the executor returns to the host. The host's
        // body re-serialization picks up edits made by APL pipelines
        // (e.g. a redact stage that rewrote args.text).
        let final_payload = invoker.current_payload().await;
        let final_extensions = invoker.current_extensions().await;

        // Fold this request's `restrict` constraints into one typed
        // `CandidateConstraintExtension`, on top of any constraint a plugin
        // or an earlier handler left in the slot. A custom-label contradiction
        // (two restricts requiring the same label to differ) cannot be
        // honored by any backend, so it fails closed below (mirrors the
        // persist-failure handling). `Ok(None)` = no restrict fired.
        let existing_constraint = final_extensions.candidate_constraint.as_deref();
        let (folded_constraint, constraint_conflict) =
            match narrow_candidate_constraint(existing_constraint, &decision.constraints) {
                Ok(folded) => (folded, None),
                Err(e) => (None, Some(e)),
            };

        // Write events retain policy edits even when their output equals the input.
        let mut envelope_replaced: Option<(&'static str, EnvelopeReplaced)> = None;
        // Which of the three sources changed the payload, in precedence
        // order. Each condition is a signal from the code that performed
        // the change: the decision's flags are set when a pipeline's
        // `set_dotted` / `remove_dotted` actually writes, and the
        // invoker's flag is set when a plugin's payload is accepted.
        // Nothing here infers a change by comparing values.
        let modified_payload: Option<Box<dyn PluginPayload>> = if decision.args_modified {
            // Replacing the entire projection would discard independent plugin edits.
            let mut updated = final_payload.clone();
            if let Some(target) = updated.as_any_mut().downcast_mut::<MessagePayload>() {
                let identity = invoker.identity(praxis_policy_apl_core::step::DispatchPhase::Pre);
                let paths = invoker
                    .field_writes(praxis_policy_apl_core::step::DispatchPhase::Pre)
                    .await;
                let write_args = extract_args_by_identity(
                    &target.message,
                    self.projection,
                    identity,
                )
                .and_then(|mut merged| {
                    apply_written_paths(&mut merged, paths, self.projection, true)?;
                    write_args_by_identity(&mut target.message, &merged, self.projection, identity)
                });
                if let Err(e) = write_args {
                    envelope_replaced = Some(("args", e));
                }
            }
            Some::<Box<dyn PluginPayload>>(Box::new(updated))
        } else if decision.result_modified {
            let mut updated = final_payload.clone();
            if route_payload.result.is_some()
                && let Some(target) = updated.as_any_mut().downcast_mut::<MessagePayload>()
            {
                let identity = invoker.identity(praxis_policy_apl_core::step::DispatchPhase::Post);
                let paths = invoker
                    .field_writes(praxis_policy_apl_core::step::DispatchPhase::Post)
                    .await;
                let write_result =
                    extract_result_by_identity(&target.message, self.projection, identity)
                        .and_then(|mut merged| {
                            apply_written_paths(&mut merged, paths, self.projection, false)?;
                            write_result_back_to_message(
                                &mut target.message,
                                &merged,
                                self.projection,
                                identity,
                            )
                        });
                if let Err(error) = write_result {
                    envelope_replaced = Some(("result", error));
                }
            }
            Some::<Box<dyn PluginPayload>>(Box::new(updated))
        } else if invoker.payload_was_modified() {
            // A plugin mutated the message directly via `modify_payload`
            // (not through a field pipeline). Pass the invoker's view
            // through unchanged.
            //
            // The invoker records this when it accepts the mutation,
            // which is the only point it can be known. Comparing message
            // content here instead would read text parts only, so a
            // redacted tool result, a rewritten tool call, or an edited
            // thinking block would look identical to no mutation and get
            // dropped.
            tracing::debug!(
                route = %self.route.route_key,
                "plugin mutated the payload directly; forwarding the mutated view"
            );
            Some::<Box<dyn PluginPayload>>(Box::new(final_payload))
        } else {
            None
        };

        let mut modified_extensions =
            extensions_changed(extensions, &final_extensions).then(|| final_extensions.cow_copy());

        // Write the folded constraint into the typed
        // `candidate_constraint` extension slot so the host router reads
        // it TYPED off `PipelineResult.modified_extensions` — the same
        // in-process, type-shared channel `raw_credentials.delegated_tokens`
        // rides. The fold is not part of `final_extensions`, so
        // `extensions_changed` cannot see it: force
        // `modified_extensions` to `Some` here to guarantee the
        // constraint reaches the executor's merge.
        if let Some(constraint) = folded_constraint {
            let mut owned = modified_extensions
                .take()
                .unwrap_or_else(|| final_extensions.cow_copy());
            owned.candidate_constraint = Some(constraint);
            modified_extensions = Some(owned);
        }

        // Only a request-phase handler may narrow: a credential is bound on the
        // way to the upstream, and the executor rejects the write from a
        // response-phase one.
        if self.phase == Phase::Pre
            && let Some(credentials) = fold_credential_constraints(&decision.constraints)
        {
            let mut owned = modified_extensions
                .take()
                .unwrap_or_else(|| final_extensions.cow_copy());
            owned.credential_constraint = Some(credentials);
            modified_extensions = Some(owned);
        }

        // A suspended phase reports `Allow` with a pending bundle — it
        // must NOT forward. Fail closed with a distinguished violation that
        // carries the elicitation id (mapped to JSON-RPC `-32120`) so the
        // suspend is visible and the unapproved call never proceeds.
        let pending_elicitation = decision.pending.clone();

        // Attach the route's transpiled `denyWith` to a violation at each
        // genuine-denial site (below) via `decorate_denial_response`, rather
        // than blanket-decorating whatever `violation` is set. This keeps the
        // custom response off any future non-denial signal (e.g. an
        // elicitation/retry/confirm violation) that must reach the host with
        // its own wire shape intact.
        let (mut continue_processing, mut violation) = match decision.decision {
            Decision::Allow => (true, None),
            Decision::Deny {
                reason,
                rule_source,
            } => {
                let code = if rule_source.is_empty() {
                    "policy.deny".to_owned()
                } else {
                    rule_source
                };
                let reason = reason.unwrap_or_else(|| "access denied".to_owned());
                // A retry signal, like a pending elicitation, keeps its own
                // wire shape rather than the route's `denyWith`.
                let v = if code == STORE_UNAVAILABLE_CODE {
                    unavailable_violation(reason, unavailable_id(&bag, &post_extensions))
                } else {
                    let mut v = PluginViolation::new(code, reason);
                    decorate_denial_response(&mut v, self.route.response.as_ref());
                    v
                };
                (false, Some(v))
            },
        };

        if let Some(p) = &pending_elicitation {
            tracing::info!(
                route = %self.route.route_key,
                elicitation_id = %p.id,
                plugin = %p.plugin_name,
                "policy suspended on pending elicitation; emitting -32120 (retry)"
            );
            // The phase suspended awaiting a human. Do NOT forward. Surface
            // a structured "request not complete — retry echoing this id"
            // via the protocol error code the host maps to the wire
            // (JSON-RPC `-32120`). Left undecorated by `denyWith` — it is a
            // retry signal, not a denial.
            continue_processing = false;
            violation = Some(pending_violation(p));
        }

        // Peek (confirm-then-apply): the agent re-checked an approval but
        // asked NOT to commit yet (the `X-Policy-Elicitation-Peek` header). If
        // the elicitation resolved approved (Allow, not pending), report
        // "approved — confirm to apply" (-32121) and do NOT forward. The
        // agent then asks the requester, who re-sends without the peek header
        // to actually run the tool (the plugin replays the cached approval).
        if continue_processing
            && elicitation_peek_from_headers(&post_extensions)
            && bag.get_string(praxis_policy_apl_core::step::elicitation_bag_keys::OUTCOME)
                == Some("approved")
        {
            continue_processing = false;
            violation = Some(approved_peek_violation(&bag));
        }

        // Append fail-closed with merge precedence:
        //   - decision Allow + append Err → flip to Deny with a
        //     distinguished `session.persist_failed` violation, or
        //     `session.capacity_exceeded` when a full store refused a new
        //     session.
        //   - decision Deny + append Err → keep the original policy
        //     violation (preserve attribution); the request is already
        //     denied. The append failure surfaces only as the alarm.
        // The alarm/metric fires on every append failure regardless of
        // decision, since the dangerous residual is a *selective*
        // failure (append rejected while reads still succeed).
        if let Err(e) = persist_result {
            tracing::error!(
                alarm = "session_store_failure",
                op = "append",
                route = %self.route.route_key,
                decision_was_allow = continue_processing,
                error = %e,
                "session label persist failed; failing request closed"
            );
            if continue_processing {
                continue_processing = false;
                let mut v = match e {
                    SessionStoreError::CapacityExceeded => PluginViolation::new(
                        "session.capacity_exceeded",
                        "session store is full; no new session can be started",
                    ),
                    SessionStoreError::Backend(_) => PluginViolation::new(
                        "session.persist_failed",
                        "session state could not be persisted",
                    ),
                };
                decorate_denial_response(&mut v, self.route.response.as_ref());
                violation = Some(v);
            }
        }

        // Fail closed: a pipeline replaced a whole resource or prompt
        // envelope, so the change cannot be written back. Forwarding the
        // original would send what the pipeline meant to change, such as an
        // unredacted body. An already-denied request keeps its own
        // attribution, as above.
        if let Some((block, replaced)) = envelope_replaced {
            tracing::warn!(
                route = %self.route.route_key,
                block,
                part = %replaced.part,
                error = ?replaced.error,
                "pipeline result cannot be written back; failing request closed"
            );
            if continue_processing {
                continue_processing = false;
                let reason = envelope_reason(replaced, block);
                let mut v = PluginViolation::new(ENVELOPE_REPLACED_CODE, reason);
                decorate_denial_response(&mut v, self.route.response.as_ref());
                violation = Some(v);
            }
        }

        // Fail closed: a `restrict` custom-label contradiction means no
        // backend can satisfy the request's routing constraints. Deny
        // rather than emit an unhonorable constraint. On an already-denied
        // request, keep the original policy attribution (same precedence
        // as the persist-failure block above).
        if let Some(conflict) = constraint_conflict {
            tracing::warn!(
                route = %self.route.route_key,
                error = %conflict,
                "restrict constraints conflict; failing request closed"
            );
            if continue_processing {
                continue_processing = false;
                violation = Some(PluginViolation::new(
                    "policy.restrict_conflict",
                    conflict.to_string(),
                ));
            }
        }

        // The resolved session rides its own field rather than the
        // extensions, so publishing it does not mark the step modified. The
        // executor honors it only from a framework handler holding
        // `CAP_FRAMEWORK_PUBLISH_SESSION`, which the visitor grants.
        Ok(Box::new(ErasedResultFields {
            continue_processing,
            modified_payload,
            modified_extensions,
            violation,
            published_session: invoker.resolved_session().cloned(),
        }))
    }
}

/// Attach a route's transpiled `denyWith` (status/body/headers) to a
/// denial `violation`'s `details` map so the host can render a custom HTTP
/// denial response. Carried via `details` (not new violation fields) to
/// keep the violation type stable. `None` response leaves the host default.
///
/// Call this only from genuine-denial sites — never blanket-apply it to
/// whatever violation happens to be set, or a non-denial signal (e.g. an
/// elicitation/retry/confirm) would get stamped with a `403`-shaped
/// response the host would render instead of the intended wire signal.
fn decorate_denial_response(violation: &mut PluginViolation, response: Option<&DenyResponse>) {
    let Some(resp) = response else {
        return;
    };
    if let Some(status) = resp.status {
        violation
            .details
            .insert(DETAIL_HTTP_STATUS.to_owned(), serde_json::json!(status));
    }
    if let Some(body) = &resp.body {
        violation
            .details
            .insert(DETAIL_HTTP_BODY.to_owned(), serde_json::json!(body));
    }
    if !resp.headers.is_empty() {
        violation.details.insert(
            DETAIL_HTTP_HEADERS.to_owned(),
            serde_json::json!(resp.headers),
        );
    }
}

/// Cheap pointer-equality check across the few mutable extension slots
/// the executor would care about. False positives (claiming a change
/// when there isn't one) are cheap — the executor re-validates anyway.
fn extensions_changed(before: &Extensions, after: &Extensions) -> bool {
    let metadata_changed = match (before.metadata.as_ref(), after.metadata.as_ref()) {
        (Some(a), Some(b)) => !Arc::ptr_eq(a, b),
        (None, None) => false,
        _ => true,
    };
    let security_changed = match (before.security.as_ref(), after.security.as_ref()) {
        (Some(a), Some(b)) => !Arc::ptr_eq(a, b),
        (None, None) => false,
        _ => true,
    };
    let delegation_changed = match (before.delegation.as_ref(), after.delegation.as_ref()) {
        (Some(a), Some(b)) => !Arc::ptr_eq(a, b),
        (None, None) => false,
        _ => true,
    };
    // `delegate(...)` steps write minted tokens into
    // `raw_credentials.delegated_tokens` via the shared Mutex —
    // without this check, a route whose only Extensions mutation is
    // a delegate (no security / delegation chain edit) looks
    // unchanged, so the executor never merges the minted token back
    // and downstream readers (our HttpFilter attaching the token to
    // the upstream request) see nothing.
    let raw_creds_changed = match (
        before.raw_credentials.as_ref(),
        after.raw_credentials.as_ref(),
    ) {
        (Some(a), Some(b)) => !Arc::ptr_eq(a, b),
        (None, None) => false,
        _ => true,
    };
    // A plugin holding `write_candidate_constraint` may narrow the backends and
    // change nothing else. Missing it would let the request route unrestricted.
    let constraint_changed = match (
        before.candidate_constraint.as_ref(),
        after.candidate_constraint.as_ref(),
    ) {
        (Some(a), Some(b)) => !Arc::ptr_eq(a, b),
        (None, None) => false,
        _ => true,
    };
    let http_changed = match (before.http.as_ref(), after.http.as_ref()) {
        (Some(a), Some(b)) => !Arc::ptr_eq(a, b),
        (None, None) => false,
        _ => true,
    };
    let custom_changed = match (before.custom.as_ref(), after.custom.as_ref()) {
        (Some(a), Some(b)) => !Arc::ptr_eq(a, b),
        (None, None) => false,
        _ => true,
    };
    metadata_changed
        || security_changed
        || delegation_changed
        || raw_creds_changed
        || constraint_changed
        || http_changed
        || custom_changed
}

/// What an agent sends in the `X-Policy-Elicitation-Id` request header.
#[derive(Debug, PartialEq, Eq)]
enum PresentedId {
    /// No header, or an empty one: the first arrival.
    Absent,
    /// The id echoed on a retry.
    One(String),
    /// The header under two spellings. Neither value counts.
    Several,
}

/// Extract the elicitation id an agent echoes on retry.
/// Pure so it's unit-testable without the full handler path.
fn elicitation_id_from_headers(ext: &Extensions) -> PresentedId {
    let Some(http) = ext.http.as_ref() else {
        return PresentedId::Absent;
    };
    match single_header_ci(&http.request_headers, ELICITATION_ID_HEADER) {
        Ok(id) if !id.is_empty() => PresentedId::One(id.to_owned()),
        Err(ExtractionError::Ambiguous) => PresentedId::Several,
        _ => PresentedId::Absent,
    }
}

fn unavailable_id(
    bag: &praxis_policy_apl_core::attributes::AttributeBag,
    ext: &Extensions,
) -> Option<String> {
    bag.get_string(praxis_policy_apl_core::step::elicitation_bag_keys::ID)
        .map(str::to_owned)
        .or_else(|| match elicitation_id_from_headers(ext) {
            PresentedId::One(id) => Some(id),
            PresentedId::Absent | PresentedId::Several => None,
        })
}

/// True when the agent set `X-Policy-Elicitation-Peek` to a truthy value —
/// it wants to resolve the approval's status without committing the action. If
/// it sends the header under two spellings, one truthy value is enough, since a
/// peek is the answer that commits nothing.
fn elicitation_peek_from_headers(ext: &Extensions) -> bool {
    let is_truthy = |v: &str| !v.is_empty() && !v.eq_ignore_ascii_case("false") && v != "0";
    ext.http.as_ref().is_some_and(|http| {
        http.request_headers.iter().any(|(name, value)| {
            name.eq_ignore_ascii_case(ELICITATION_PEEK_HEADER) && is_truthy(value)
        })
    })
}

/// Build the `-32121` "approved — confirm to apply" violation for a peek
/// that resolved approved. Carries the elicitation id + approver in
/// `details` so the agent can ask the requester and then re-send (without
/// the peek header) to actually run the tool.
fn approved_peek_violation(
    bag: &praxis_policy_apl_core::attributes::AttributeBag,
) -> PluginViolation {
    use praxis_policy_apl_core::step::elicitation_bag_keys as bk;
    let mut details: std::collections::HashMap<String, Value> = std::collections::HashMap::new();
    if let Some(id) = bag.get_string(bk::ID) {
        details.insert("elicitation_id".into(), Value::String(id.to_owned()));
    }
    if let Some(approver) = bag.get_string(bk::APPROVER) {
        details.insert("approver".into(), Value::String(approver.to_owned()));
    }
    PluginViolation::new(
        "elicitation.approved",
        "approved — confirm to apply (re-send without the peek header)".to_owned(),
    )
    .with_proto_error_code(ELICITATION_APPROVED_CODE)
    .with_details(details)
}

/// Build the `-32122` violation, echoing the elicitation id when available.
fn unavailable_violation(reason: String, id: Option<String>) -> PluginViolation {
    let mut details: std::collections::HashMap<String, Value> = std::collections::HashMap::new();
    if let Some(id) = id {
        details.insert("elicitation_id".into(), Value::String(id));
    }
    PluginViolation::new(STORE_UNAVAILABLE_CODE, reason)
        .with_proto_error_code(ELICITATION_UNAVAILABLE_CODE)
        .with_details(details)
}

/// Build the `-32120` violation for a suspended phase: a distinguished
/// code, the protocol error code the host maps to the wire, and the
/// elicitation bundle in `details` so the agent can show who's approving /
/// when it expires and retry by re-sending the id.
fn pending_violation(p: &praxis_policy_apl_core::step::PendingElicitation) -> PluginViolation {
    let mut details: std::collections::HashMap<String, Value> = std::collections::HashMap::new();
    details.insert("elicitation_id".into(), Value::String(p.id.clone()));
    details.insert("plugin".into(), Value::String(p.plugin_name.clone()));
    for (key, val) in [
        ("approver", &p.approver),
        ("channel", &p.channel),
        ("expires_at", &p.expires_at),
        ("intent_id", &p.intent_id),
    ] {
        if let Some(v) = val {
            details.insert(key.into(), Value::String(v.clone()));
        }
    }
    PluginViolation::new(
        "elicitation.pending",
        format!(
            "awaiting approval `{}` via `{}` — retry with this id",
            p.id, p.plugin_name
        ),
    )
    .with_proto_error_code(ELICITATION_PENDING_CODE)
    .with_details(details)
}

#[cfg(test)]
#[allow(
    clippy::expect_used,
    clippy::get_unwrap,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::print_stderr,
    clippy::print_stdout,
    clippy::unwrap_used,
    reason = "tests"
)]
mod tests {
    use super::*;
    use praxis_policy_core::extensions::HttpExtension;

    fn handler_for(entity_type: &str) -> AplRouteHandler {
        AplRouteHandler::new(
            PluginConfig::default(),
            Arc::new(CompiledRoute::new("k")),
            Phase::Pre,
            HookFamily::for_entity(entity_type).expect("mapped entity type"),
            Arc::new(PluginRegistry::default()),
            Arc::new(DispatchCache::new()),
            Arc::new(crate::session_store::MemorySessionStore::new()),
            Weak::new(),
        )
    }

    /// The handler a route installs reports the family it was built for, so a
    /// registry check reads the truth rather than a literal that was right for
    /// one family only.
    #[test]
    fn a_handler_reports_the_family_its_entity_type_belongs_to() {
        assert_eq!(handler_for(ENTITY_HTTP).hook_type_name(), HttpHook::NAME);
        for entity_type in ["tool", "resource", "prompt", "llm"] {
            assert_eq!(handler_for(entity_type).hook_type_name(), CmfHook::NAME);
        }
    }

    /// An entity type this does not map gets no family rather than the CMF
    /// one, so a route on a new entity type cannot be handed a chat message
    /// by omission.
    #[test]
    fn an_unmapped_entity_type_has_no_family() {
        for entity_type in ["webhook", "agent", ""] {
            assert_eq!(HookFamily::for_entity(entity_type), None);
        }
    }

    /// The handler carries the `PluginConfig` the route installed it with, so
    /// a registry that reads it back sees the route's own name rather than a
    /// default.
    #[test]
    fn a_handler_reports_the_config_it_was_installed_with() {
        let config = PluginConfig {
            name: "route.payroll.policy".to_owned(),
            ..PluginConfig::default()
        };
        let handler = AplRouteHandler::new(
            config,
            Arc::new(CompiledRoute::new("payroll")),
            Phase::Pre,
            HookFamily::for_entity("tool").expect("mapped entity type"),
            Arc::new(PluginRegistry::default()),
            Arc::new(DispatchCache::new()),
            Arc::new(crate::session_store::MemorySessionStore::new()),
            Weak::new(),
        );
        assert_eq!(Plugin::config(&handler).name, "route.payroll.policy");
    }

    /// The family fixes the payload the hook name carries, so a payload of
    /// another shape is a wiring bug in the host rather than something to
    /// evaluate against an empty view. Refuse loudly, naming the route and
    /// the type that was expected.
    #[tokio::test]
    async fn a_payload_of_the_wrong_shape_is_refused() {
        let handler = handler_for(ENTITY_HTTP);
        let mut ctx = PluginContext::new();
        let payload = MessagePayload {
            message: Message::text(praxis_policy_core::cmf::enums::Role::User, "hi"),
        };
        let err = handler
            .invoke(&payload, &Extensions::default(), &mut ctx)
            .await
            .expect_err("an HTTP route cannot evaluate a chat message");
        let msg = format!("{err}");
        assert!(
            msg.contains("which is not what this invocation carried"),
            "got {msg}"
        );
        assert!(msg.contains('k'), "the route key names the offender: {msg}");
    }

    /// The handler holds the engine weakly, because the engine owns the
    /// registry that owns the handler. If the engine is gone the invocation
    /// cannot be evaluated at all, and saying so beats treating an absent
    /// policy as an allow.
    #[tokio::test]
    async fn an_invocation_after_the_engine_dropped_is_refused() {
        let handler = handler_for("tool");
        let mut ctx = PluginContext::new();
        let payload = MessagePayload {
            message: Message::text(praxis_policy_core::cmf::enums::Role::User, "hi"),
        };
        let err = handler
            .invoke(&payload, &Extensions::default(), &mut ctx)
            .await
            .expect_err("no engine, no evaluation");
        assert!(
            format!("{err}").contains("PolicyEngine dropped before invoke"),
            "got {err}"
        );
    }

    fn pending(id: &str) -> praxis_policy_apl_core::step::PendingElicitation {
        praxis_policy_apl_core::step::PendingElicitation {
            id: id.to_owned(),
            plugin_name: "manager-approver".to_owned(),
            approver: Some("alice".to_owned()),
            intent_id: None,
            channel: Some("ciba".to_owned()),
            expires_at: Some("2026-12-31T00:00:00Z".to_owned()),
            source: "route.payroll.policy[0]".to_owned(),
        }
    }

    #[test]
    fn pending_violation_carries_minus32120_and_bundle() {
        let v = pending_violation(&pending("elic-1"));
        assert_eq!(v.proto_error_code, Some(ELICITATION_PENDING_CODE));
        assert_eq!(v.code, "elicitation.pending");
        assert_eq!(v.details.get("elicitation_id").unwrap(), "elic-1");
        assert_eq!(v.details.get("approver").unwrap(), "alice");
        assert_eq!(v.details.get("channel").unwrap(), "ciba");
        assert_eq!(v.details.get("expires_at").unwrap(), "2026-12-31T00:00:00Z");
        // Absent optional → not in details.
        assert!(!v.details.contains_key("intent_id"));
    }

    #[test]
    fn elicitation_id_extracted_from_header_case_insensitively() {
        let mut http = HttpExtension::default();
        http.set_request_header("x-policy-elicitation-id", "elic-42");
        let ext = Extensions {
            http: Some(Arc::new(http)),
            ..Extensions::default()
        };
        assert_eq!(
            elicitation_id_from_headers(&ext),
            PresentedId::One("elic-42".to_owned())
        );
    }

    #[test]
    fn no_header_yields_none() {
        // No http extension at all.
        assert_eq!(
            elicitation_id_from_headers(&Extensions::default()),
            PresentedId::Absent
        );
        // Header present but empty → treated as absent.
        let mut http = HttpExtension::default();
        http.set_request_header(ELICITATION_ID_HEADER, "");
        let ext = Extensions {
            http: Some(Arc::new(http)),
            ..Extensions::default()
        };
        assert_eq!(elicitation_id_from_headers(&ext), PresentedId::Absent);
    }

    /// A header map lists its names in any order, so each case runs many times.
    #[test]
    fn elicitation_headers_under_two_spellings_do_not_depend_on_their_order() {
        for _ in 0..50 {
            let mut http = HttpExtension::default();
            for (name, id, peek) in [("X-Policy-", "elic-1", "1"), ("x-policy-", "elic-2", "0")] {
                http.set_request_header(format!("{name}Elicitation-Id"), id);
                http.set_request_header(format!("{name}Elicitation-Peek"), peek);
            }
            let ext = Extensions {
                http: Some(Arc::new(http)),
                ..Extensions::default()
            };
            assert_eq!(elicitation_id_from_headers(&ext), PresentedId::Several);
            assert!(elicitation_peek_from_headers(&ext));
            let bag = praxis_policy_apl_core::attributes::AttributeBag::new();
            assert_eq!(unavailable_id(&bag, &ext), None);
        }
    }

    #[test]
    fn unavailable_violation_echoes_the_id_under_its_own_code() {
        let v = unavailable_violation("down".to_owned(), Some("elic-9".to_owned()));
        assert_eq!(v.code, "elicitation.store_unavailable");
        assert_eq!(v.proto_error_code, Some(ELICITATION_UNAVAILABLE_CODE));
        assert_eq!(
            v.details.get("elicitation_id").and_then(Value::as_str),
            Some("elic-9"),
            "the failed flow retains its elicitation id"
        );
        assert!(
            ![ELICITATION_PENDING_CODE, ELICITATION_APPROVED_CODE]
                .contains(&ELICITATION_UNAVAILABLE_CODE),
            "unknown state must not read as pending or approved"
        );
    }

    #[test]
    fn first_visit_unavailable_uses_the_dispatched_id() {
        let mut bag = praxis_policy_apl_core::attributes::AttributeBag::new();
        bag.set(
            praxis_policy_apl_core::step::elicitation_bag_keys::ID,
            "dispatched-1",
        );
        let id = unavailable_id(&bag, &Extensions::default());
        let violation = unavailable_violation("down".to_owned(), id);
        assert_eq!(
            violation
                .details
                .get("elicitation_id")
                .and_then(Value::as_str),
            Some("dispatched-1")
        );
    }

    #[test]
    fn unavailable_violation_without_an_id_carries_none() {
        let v = unavailable_violation("down".to_owned(), None);
        assert!(
            !v.details.contains_key("elicitation_id"),
            "a dispatch has no id yet"
        );
    }

    // ---- the approved-peek violation --------------------------------------

    /// The peek response is a distinct code from pending, and the distinction is
    /// load-bearing: `-32120` means retry later, `-32121` means the approval
    /// landed and the caller must re-send without the peek header to apply it.
    /// Collapsing them would either loop the agent forever or apply an effect
    /// the caller only asked to inspect.
    #[test]
    fn approved_peek_violation_is_a_distinct_code_from_pending() {
        use praxis_policy_apl_core::attributes::AttributeBag;
        use praxis_policy_apl_core::step::elicitation_bag_keys as bk;

        let mut bag = AttributeBag::new();
        bag.set(bk::ID, "elic-7");
        bag.set(bk::APPROVER, "alice");
        let v = approved_peek_violation(&bag);

        assert_eq!(v.code, "elicitation.approved");
        assert_eq!(v.proto_error_code, Some(ELICITATION_APPROVED_CODE));
        assert_ne!(
            ELICITATION_APPROVED_CODE, ELICITATION_PENDING_CODE,
            "peek and pending must not share a wire code"
        );
        assert_eq!(v.details.get("elicitation_id").unwrap(), "elic-7");
        assert_eq!(v.details.get("approver").unwrap(), "alice");
        assert!(
            v.reason.contains("re-send"),
            "the reason must tell the caller what to do next: {}",
            v.reason
        );
    }

    /// The bag may carry neither key, and the violation still has to be
    /// well-formed rather than fabricate values.
    #[test]
    fn approved_peek_violation_omits_details_it_has_no_value_for() {
        use praxis_policy_apl_core::attributes::AttributeBag;
        let v = approved_peek_violation(&AttributeBag::new());
        assert_eq!(v.code, "elicitation.approved");
        assert!(
            v.details.is_empty(),
            "no keys in the bag, no details invented"
        );
    }

    // ---- extensions_changed ------------------------------------------------
    //
    // This decides whether the executor merges a phase's Extensions mutations
    // back. A false negative silently drops them, which is how a minted
    // delegation token would fail to reach the upstream request.

    fn with_security(sec: praxis_policy_core::extensions::SecurityExtension) -> Extensions {
        Extensions {
            security: Some(Arc::new(sec)),
            ..Extensions::default()
        }
    }

    #[test]
    fn identical_extensions_report_unchanged() {
        let a = Extensions::default();
        assert!(
            !extensions_changed(&a, &a),
            "nothing was touched, so nothing to merge"
        );
    }

    /// Comparison is by `Arc` identity, not by value, so a fresh `Arc` counts as
    /// changed even when the contents match. That is deliberate: cloning to
    /// mutate is exactly what a phase does.
    #[test]
    fn a_replaced_arc_reports_changed_even_when_the_value_matches() {
        use praxis_policy_core::extensions::SecurityExtension;
        let before = with_security(SecurityExtension::default());
        let after = with_security(SecurityExtension::default());
        assert!(
            extensions_changed(&before, &after),
            "a new Arc is a change, since a phase clones to mutate"
        );
    }

    #[test]
    fn a_shared_arc_reports_unchanged() {
        use praxis_policy_core::extensions::SecurityExtension;
        let shared = Arc::new(SecurityExtension::default());
        let before = Extensions {
            security: Some(Arc::clone(&shared)),
            ..Extensions::default()
        };
        let after = Extensions {
            security: Some(shared),
            ..Extensions::default()
        };
        assert!(!extensions_changed(&before, &after));
    }

    /// Appearing or disappearing is a change. Both directions, because only one
    /// of them is the `_ => true` arm.
    #[test]
    fn a_slot_appearing_or_disappearing_is_a_change() {
        use praxis_policy_core::extensions::SecurityExtension;
        let none = Extensions::default();
        let some = with_security(SecurityExtension::default());
        assert!(extensions_changed(&none, &some), "absent to present");
        assert!(extensions_changed(&some, &none), "present to absent");
    }

    /// The case the check exists for. A route whose only mutation is a
    /// `delegate(...)` touches neither security nor the delegation chain, so
    /// without watching `raw_credentials` the minted token would look like no
    /// change and never reach the upstream request.
    #[test]
    fn a_raw_credentials_change_alone_is_detected() {
        use praxis_policy_core::extensions::raw_credentials::RawCredentialsExtension;
        let before = Extensions::default();
        let after = Extensions {
            raw_credentials: Some(Arc::new(RawCredentialsExtension::default())),
            ..Extensions::default()
        };
        assert!(
            extensions_changed(&before, &after),
            "a minted token must not be mistaken for no change"
        );
    }

    #[test]
    fn a_delegation_chain_change_alone_is_detected() {
        use praxis_policy_core::extensions::DelegationExtension;
        let before = Extensions::default();
        let after = Extensions {
            delegation: Some(Arc::new(DelegationExtension::default())),
            ..Extensions::default()
        };
        assert!(extensions_changed(&before, &after));
    }

    #[test]
    fn an_http_change_alone_is_detected() {
        use praxis_policy_core::extensions::HttpExtension;
        let before = Extensions::default();
        let after = Extensions {
            http: Some(Arc::new(HttpExtension::default())),
            ..Extensions::default()
        };
        assert!(
            extensions_changed(&before, &after),
            "a header write must not be mistaken for no change"
        );
    }

    #[test]
    fn a_custom_change_alone_is_detected() {
        let before = Extensions::default();
        let after = Extensions {
            custom: Some(Arc::new(std::collections::HashMap::new())),
            ..Extensions::default()
        };
        assert!(extensions_changed(&before, &after));
    }

    /// The arm that actually runs in production, for both slots that a route can
    /// mutate without touching security.
    ///
    /// The tests above cover absent-to-present. But by the time a route runs, a
    /// JWT resolver has usually already stashed the inbound token, so
    /// `raw_credentials` is `Some` before the pipeline starts and the comparison
    /// that decides whether to merge is the pointer check between two present
    /// values. If that arm answered "unchanged", a `delegate(...)` step would
    /// mint a token the upstream request never receives, and the route would
    /// report success while the downstream call went out unauthenticated.
    ///
    /// Both directions are asserted per slot: a replaced `Arc` is a change, and
    /// the same `Arc` on both sides is not. Without the second, an
    /// always-changed answer would pass.
    #[test]
    fn a_replaced_slot_is_a_change_and_the_same_arc_is_not() {
        use praxis_policy_core::extensions::DelegationExtension;
        use praxis_policy_core::extensions::raw_credentials::RawCredentialsExtension;

        let creds = Arc::new(RawCredentialsExtension::default());
        let with_creds = |c: &Arc<RawCredentialsExtension>| Extensions {
            raw_credentials: Some(Arc::clone(c)),
            ..Extensions::default()
        };
        assert!(
            !extensions_changed(&with_creds(&creds), &with_creds(&creds)),
            "the same raw_credentials Arc on both sides is not a change"
        );
        assert!(
            extensions_changed(
                &with_creds(&creds),
                &with_creds(&Arc::new(RawCredentialsExtension::default()))
            ),
            "a replaced raw_credentials Arc carries the minted token and must \
             be detected"
        );

        let chain = Arc::new(DelegationExtension::default());
        let with_chain = |c: &Arc<DelegationExtension>| Extensions {
            delegation: Some(Arc::clone(c)),
            ..Extensions::default()
        };
        assert!(
            !extensions_changed(&with_chain(&chain), &with_chain(&chain)),
            "the same delegation Arc on both sides is not a change"
        );
        assert!(
            extensions_changed(
                &with_chain(&chain),
                &with_chain(&Arc::new(DelegationExtension::default()))
            ),
            "a replaced delegation chain must be detected"
        );

        // Cover replacement of an existing mutable slot, not only `None -> Some`.
        use praxis_policy_core::extensions::HttpExtension;
        let http = Arc::new(HttpExtension::default());
        let with_http = |c: &Arc<HttpExtension>| Extensions {
            http: Some(Arc::clone(c)),
            ..Extensions::default()
        };
        assert!(
            !extensions_changed(&with_http(&http), &with_http(&http)),
            "the same http Arc on both sides is not a change"
        );
        assert!(
            extensions_changed(
                &with_http(&http),
                &with_http(&Arc::new(HttpExtension::default()))
            ),
            "a replaced http slot (a header rewrite) must be detected"
        );

        type CustomMap = std::collections::HashMap<String, serde_json::Value>;
        let custom: Arc<CustomMap> = Arc::new(CustomMap::new());
        let with_custom = |c: &Arc<CustomMap>| Extensions {
            custom: Some(Arc::clone(c)),
            ..Extensions::default()
        };
        assert!(
            !extensions_changed(&with_custom(&custom), &with_custom(&custom)),
            "the same custom Arc on both sides is not a change"
        );
        assert!(
            extensions_changed(
                &with_custom(&custom),
                &with_custom(&Arc::new(CustomMap::new()))
            ),
            "a replaced custom slot must be detected"
        );

        use praxis_policy_core::extensions::CandidateConstraintExtension;
        let constraint = Arc::new(CandidateConstraintExtension::default());
        let with_constraint = |c: &Arc<CandidateConstraintExtension>| Extensions {
            candidate_constraint: Some(Arc::clone(c)),
            ..Extensions::default()
        };
        assert!(
            !extensions_changed(&with_constraint(&constraint), &with_constraint(&constraint)),
            "the same constraint Arc on both sides is not a change"
        );
        assert!(
            extensions_changed(
                &with_constraint(&constraint),
                &with_constraint(&Arc::new(CandidateConstraintExtension::default()))
            ),
            "a replaced candidate constraint must be detected"
        );
    }
}
